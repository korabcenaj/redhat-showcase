"""Unit tests for OpenShift Namespace Compliance Auditor (oc-audit)."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "oc-audit" / "app"))
import audit  # noqa: E402


def test_hardened_deployment_scores_100():
    dep = {
        "metadata": {"name": "orderflow-api"},
        "spec": {
            "replicas": 2,
            "template": {
                "metadata": {"labels": {"app": "orderflow-api"}},
                "spec": {
                    "hostUsers": False,
                    "automountServiceAccountToken": False,
                    "containers": [
                        {
                            "name": "api",
                            "image": "image-registry.openshift-image-registry.svc:5000/ns/orderflow-api:latest",
                            "securityContext": {
                                "readOnlyRootFilesystem": True,
                                "runAsNonRoot": True,
                                "capabilities": {"drop": ["ALL"]},
                            },
                            "resources": {
                                "requests": {"cpu": "50m", "memory": "64Mi"},
                                "limits": {"cpu": "200m", "memory": "128Mi"},
                            },
                            "readinessProbe": {"httpGet": {"path": "/readyz", "port": 8080}},
                            "livenessProbe": {"httpGet": {"path": "/healthz", "port": 8080}},
                        }
                    ],
                },
            },
        },
    }
    pdb = {"spec": {"selector": {"matchLabels": {"app": "orderflow-api"}}}}
    np = {"spec": {"podSelector": {"matchLabels": {"app": "orderflow-api"}}}}
    rt = {
        "metadata": {"name": "orderflow-api"},
        "spec": {"tls": {"termination": "edge", "insecureEdgeTerminationPolicy": "Redirect"}},
    }
    report = audit.evaluate_namespace("demo", [dep], [rt], [pdb], [np])
    assert report["summary"]["score_pct"] == 100.0
    assert report["summary"]["failed"] == 0


def test_unhardened_deployment_flags_failures():
    dep = {
        "metadata": {"name": "weak-app"},
        "spec": {
            "replicas": 2,
            "template": {
                "metadata": {"labels": {"app": "weak"}},
                "spec": {
                    "containers": [{"name": "app", "image": "docker.io/library/nginx:latest"}],
                },
            },
        },
    }
    report = audit.evaluate_namespace("demo", [dep], [], [], [])
    assert report["summary"]["failed"] >= 8
    assert report["summary"]["score_pct"] < 20.0
