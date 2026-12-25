"""OpenShift Namespace Compliance Auditor (oc-audit) — pure UBI 9 stdlib.

Scores Deployments, Routes, PDBs, and NetworkPolicies in its own namespace
against Red Hat / OpenShift security and resilience best practices, returning
a live HTML scorecard or JSON report with copy-paste remediation hints.
"""

from __future__ import annotations

import html
import json
import os
import signal
import ssl
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

SA_DIR = "/var/run/secrets/kubernetes.io/serviceaccount"
API_SERVER = os.getenv("KUBERNETES_API_SERVER", "https://kubernetes.default.svc")


def _read_sa_file(name: str) -> str:
    with open(os.path.join(SA_DIR, name), encoding="utf-8") as f:
        return f.read().strip()


def fetch_k8s_json(path: str) -> dict[str, Any]:
    token = _read_sa_file("token")
    ca_path = os.path.join(SA_DIR, "ca.crt")
    ctx = ssl.create_default_context(cafile=ca_path)
    req = urllib.request.Request(
        f"{API_SERVER}{path}",
        headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
    )
    with urllib.request.urlopen(req, context=ctx, timeout=5) as resp:
        return json.loads(resp.read().decode("utf-8"))


def evaluate_namespace(
    namespace: str,
    deployments: list[dict[str, Any]],
    routes: list[dict[str, Any]],
    pdbs: list[dict[str, Any]],
    netpols: list[dict[str, Any]],
) -> dict[str, Any]:
    checks: list[dict[str, Any]] = []

    def add(target: str, control: str, passed: bool, detail: str, remediation: str = "") -> None:
        checks.append(
            {
                "target": target,
                "control": control,
                "status": "PASS" if passed else "FAIL",
                "detail": detail,
                "remediation": "" if passed else remediation,
            }
        )

    for dep in deployments:
        name = dep.get("metadata", {}).get("name", "unknown")
        spec = dep.get("spec", {})
        pod_spec = spec.get("template", {}).get("spec", {})
        replicas = spec.get("replicas", 1)
        containers = pod_spec.get("containers", [])
        pod_labels = spec.get("template", {}).get("metadata", {}).get("labels", {})

        # 1. restricted-v3 user namespace
        host_users = pod_spec.get("hostUsers")
        add(
            f"deploy/{name}",
            "user_namespace (restricted-v3)",
            host_users is False,
            f"hostUsers={host_users}",
            "Set spec.template.spec.hostUsers: false and runAsUser in 1000-65534.",
        )

        # 2. SA token automount
        automount = pod_spec.get("automountServiceAccountToken")
        sa_name = pod_spec.get("serviceAccountName", "default")
        add(
            f"deploy/{name}",
            "sa_token_disabled_or_dedicated",
            automount is False or (sa_name not in ("", "default")),
            f"serviceAccount={sa_name}, automount={automount}",
            "Set automountServiceAccountToken: false or assign a dedicated least-privilege ServiceAccount.",
        )

        for c in containers:
            cname = c.get("name", "container")
            sc = c.get("securityContext", {})
            res = c.get("resources", {})
            image = c.get("image", "")
            tgt = f"deploy/{name}/{cname}"

            add(
                tgt,
                "read_only_root_fs",
                sc.get("readOnlyRootFilesystem") is True,
                f"readOnlyRootFilesystem={sc.get('readOnlyRootFilesystem')}",
                "Set securityContext.readOnlyRootFilesystem: true (mount emptyDir for writable dirs like /tmp).",
            )
            add(
                tgt,
                "run_as_non_root",
                sc.get("runAsNonRoot") is True,
                f"runAsNonRoot={sc.get('runAsNonRoot')}",
                "Set securityContext.runAsNonRoot: true.",
            )
            drops = [d.upper() for d in sc.get("capabilities", {}).get("drop", [])]
            add(
                tgt,
                "drop_all_caps",
                "ALL" in drops,
                f"capabilities.drop={drops}",
                "Set securityContext.capabilities.drop: [ALL].",
            )
            add(
                tgt,
                "resources_requests_limits",
                bool(res.get("requests")) and bool(res.get("limits")),
                f"requests={bool(res.get('requests'))}, limits={bool(res.get('limits'))}",
                "Define both resources.requests and resources.limits (cpu & memory).",
            )
            add(
                tgt,
                "probes_configured",
                bool(c.get("readinessProbe")) and bool(c.get("livenessProbe")),
                f"readiness={bool(c.get('readinessProbe'))}, liveness={bool(c.get('livenessProbe'))}",
                "Configure both readinessProbe and livenessProbe.",
            )
            is_internal_or_ubi = ("ubi" in image.lower()) or (
                "image-registry.openshift-image-registry.svc" in image.lower()
            )
            add(
                tgt,
                "ubi_or_internal_registry",
                is_internal_or_ubi,
                f"image={image}",
                "Build from Red Hat UBI 9 or internal OpenShift ImageStream.",
            )

        # PDB check for multi-replica workloads
        if replicas >= 2:
            has_pdb = any(
                all(
                    pod_labels.get(k) == v
                    for k, v in p.get("spec", {}).get("selector", {}).get("matchLabels", {}).items()
                )
                for p in pdbs
                if p.get("spec", {}).get("selector", {}).get("matchLabels")
            )
            add(
                f"deploy/{name}",
                "pdb_for_ha",
                has_pdb,
                f"replicas={replicas}, matching_pdb={has_pdb}",
                "Add a PodDisruptionBudget with minAvailable: 1.",
            )

        # NetworkPolicy check
        has_np = any(
            all(
                pod_labels.get(k) == v
                for k, v in np.get("spec", {}).get("podSelector", {}).get("matchLabels", {}).items()
            )
            for np in netpols
            if np.get("spec", {}).get("podSelector", {}).get("matchLabels")
        )
        add(
            f"deploy/{name}",
            "networkpolicy_selector",
            has_np,
            f"explicit_matching_netpol={has_np}",
            "Add a least-privilege NetworkPolicy selecting this Deployment's labels.",
        )

    for rt in routes:
        rname = rt.get("metadata", {}).get("name", "route")
        tls = rt.get("spec", {}).get("tls") or {}
        term = tls.get("termination", "")
        policy = tls.get("insecureEdgeTerminationPolicy", "")
        add(
            f"route/{rname}",
            "route_tls_redirect",
            term in ("edge", "reencrypt", "passthrough") and policy == "Redirect",
            f"termination={term or 'none'}, insecurePolicy={policy or 'none'}",
            "Set spec.tls.termination: edge (or reencrypt) and insecureEdgeTerminationPolicy: Redirect.",
        )

    total = len(checks)
    passed = sum(1 for c in checks if c["status"] == "PASS")
    score = round((passed / total) * 100.0, 1) if total else 100.0
    return {
        "namespace": namespace,
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "summary": {"total": total, "passed": passed, "failed": total - passed, "score_pct": score},
        "checks": checks,
    }


def collect_live_report() -> dict[str, Any]:
    ns = os.getenv("WATCH_NAMESPACE") or _read_sa_file("namespace")
    deployments = fetch_k8s_json(f"/apis/apps/v1/namespaces/{ns}/deployments").get("items", [])
    pdbs = fetch_k8s_json(f"/apis/policy/v1/namespaces/{ns}/poddisruptionbudgets").get("items", [])
    netpols = fetch_k8s_json(f"/apis/networking.k8s.io/v1/namespaces/{ns}/networkpolicies").get("items", [])
    try:
        routes = fetch_k8s_json(f"/apis/route.openshift.io/v1/namespaces/{ns}/routes").get("items", [])
    except urllib.error.URLError:
        routes = []
    return evaluate_namespace(ns, deployments, routes, pdbs, netpols)


def render_html(report: dict[str, Any]) -> str:
    s = report["summary"]
    rows = []
    for c in report["checks"]:
        color = "#16a34a" if c["status"] == "PASS" else "#dc2626"
        rem = html.escape(c["remediation"]) or "&mdash;"
        rows.append(
            f"<tr><td><code>{html.escape(c['target'])}</code></td>"
            f"<td><code>{html.escape(c['control'])}</code></td>"
            f"<td style='font-weight:700;color:{color}'>{c['status']}</td>"
            f"<td>{html.escape(c['detail'])}</td>"
            f"<td>{rem}</td></tr>"
        )
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>oc-audit — {html.escape(report['namespace'])}</title>
<style>
body{{font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;margin:0;padding:2rem}}
h1{{margin:0 0 .25rem}} .meta{{color:#94a3b8;margin-bottom:1.5rem}}
.score{{display:inline-block;padding:.35rem .8rem;border-radius:999px;background:#1e293b;font-weight:700;margin-left:.5rem}}
table{{width:100%;border-collapse:collapse;background:#1e293b;border-radius:8px;overflow:hidden}}
th,td{{padding:.6rem .75rem;border-bottom:1px solid #334155;text-align:left;font-size:.9rem;vertical-align:top}}
th{{background:#0b1120;color:#94a3b8}} code{{color:#bae6fd}}
a{{color:#38bdf8}}
</style>
</head>
<body>
<h1>OpenShift Compliance Audit <span class="score">{s['score_pct']}% ({s['passed']}/{s['total']} PASS)</span></h1>
<div class="meta">Namespace: <code>{html.escape(report['namespace'])}</code> &middot; {html.escape(report['generated_at'])} &middot; <a href="/api/audit">JSON</a> &middot; <a href="/metrics">Prometheus</a></div>
<table>
<thead><tr><th>Target</th><th>Control</th><th>Status</th><th>Observed</th><th>Remediation</th></tr></thead>
<tbody>{''.join(rows)}</tbody>
</table>
</body></html>"""


def render_metrics(report: dict[str, Any]) -> str:
    s = report["summary"]
    ns = report["namespace"]
    return (
        "# HELP oc_audit_score_pct Namespace compliance score percentage.\n"
        "# TYPE oc_audit_score_pct gauge\n"
        f'oc_audit_score_pct{{namespace="{ns}"}} {s["score_pct"]}\n'
        "# HELP oc_audit_checks_passed Passing compliance checks.\n"
        "# TYPE oc_audit_checks_passed gauge\n"
        f'oc_audit_checks_passed{{namespace="{ns}"}} {s["passed"]}\n'
        "# HELP oc_audit_checks_failed Failing compliance checks.\n"
        "# TYPE oc_audit_checks_failed gauge\n"
        f'oc_audit_checks_failed{{namespace="{ns}"}} {s["failed"]}\n'
    )


class AuditHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:
        return

    def _send(self, code: int, ctype: str, body: str) -> None:
        raw = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:
        if self.path == "/healthz":
            self._send(200, "text/plain", "ok\n")
            return
        try:
            report = collect_live_report()
        except Exception as exc:
            self._send(500, "application/json", json.dumps({"error": str(exc)}))
            return
        if self.path == "/api/audit":
            self._send(200, "application/json", json.dumps(report, indent=2))
        elif self.path == "/metrics":
            self._send(200, "text/plain; version=0.0.4", render_metrics(report))
        elif self.path == "/":
            self._send(200, "text/html; charset=utf-8", render_html(report))
        else:
            self._send(404, "application/json", '{"error":"not found"}')


def main() -> None:
    port = int(os.getenv("PORT", "8080"))
    server = ThreadingHTTPServer(("0.0.0.0", port), AuditHandler)

    def _stop(signum: int, frame: Any) -> None:
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    server.serve_forever()


if __name__ == "__main__":
    main()
