"""OrderFlow API — Red Hat UBI 9 reference service with SQLite persistence and Web UI."""

from __future__ import annotations

import json
import os
import signal
import sqlite3
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

LOCK = threading.Lock()
METRICS = {
    "http_requests_total": 0,
}
SHUTDOWN = threading.Event()
READY = threading.Event()
READY.set()

DB_PATH = os.getenv("ORDERFLOW_DB_PATH", "/data/orderflow.db")
APP_VERSION = os.getenv("APP_VERSION", "2.1.0")
OC_AUDIT_URL = os.getenv("OC_AUDIT_URL", "")
POD_NAME = os.getenv("HOSTNAME", "local")


def log_json(event: str, **fields: Any) -> None:
    payload = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "event": event, **fields}
    print(json.dumps(payload), flush=True)


def _connect() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, timeout=10.0)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    parent = os.path.dirname(DB_PATH)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with _connect() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS orders (
                id TEXT PRIMARY KEY,
                item TEXT NOT NULL,
                qty INTEGER NOT NULL,
                status TEXT NOT NULL,
                created_at TEXT NOT NULL,
                processed_at TEXT
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS audit_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                order_id TEXT NOT NULL,
                event TEXT NOT NULL,
                detail TEXT NOT NULL,
                ts TEXT NOT NULL
            )
            """
        )
        conn.commit()


def create_order(item: str, qty: int) -> dict[str, Any]:
    if not item or not isinstance(item, str) or len(item.strip()) == 0 or len(item) > 80:
        raise ValueError("item must be a non-empty string (max 80 chars)")
    if not isinstance(qty, int) or isinstance(qty, bool) or qty < 1 or qty > 1000:
        raise ValueError("qty must be an integer between 1 and 1000")
    order = {
        "id": str(uuid.uuid4())[:8],
        "item": item.strip(),
        "qty": qty,
        "status": "pending",
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "processed_at": None,
    }
    with LOCK, _connect() as conn:
        conn.execute(
            "INSERT INTO orders (id, item, qty, status, created_at, processed_at) VALUES (?, ?, ?, ?, ?, ?)",
            (order["id"], order["item"], order["qty"], order["status"], order["created_at"], None),
        )
        conn.execute(
            "INSERT INTO audit_events (order_id, event, detail, ts) VALUES (?, ?, ?, ?)",
            (order["id"], "created", f"item={order['item']} qty={order['qty']}", order["created_at"]),
        )
        conn.commit()
    return order


def process_next_order() -> dict[str, Any] | None:
    with LOCK, _connect() as conn:
        row = conn.execute(
            "SELECT * FROM orders WHERE status = 'pending' ORDER BY created_at ASC, id ASC LIMIT 1"
        ).fetchone()
        if row is None:
            return None
        processed_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        conn.execute(
            "UPDATE orders SET status = 'processed', processed_at = ? WHERE id = ?",
            (processed_at, row["id"]),
        )
        conn.execute(
            "INSERT INTO audit_events (order_id, event, detail, ts) VALUES (?, ?, ?, ?)",
            (row["id"], "processed", "completed by orderflow-worker", processed_at),
        )
        conn.commit()
        data = dict(row)
        data["status"] = "processed"
        data["processed_at"] = processed_at
        return data


def list_orders(limit: int = 100) -> list[dict[str, Any]]:
    with _connect() as conn:
        rows = conn.execute(
            "SELECT * FROM orders ORDER BY created_at DESC, id DESC LIMIT ?", (limit,)
        ).fetchall()
    return [dict(r) for r in rows]


def list_audit_events(limit: int = 30) -> list[dict[str, Any]]:
    with _connect() as conn:
        rows = conn.execute(
            "SELECT id, order_id, event, detail, ts FROM audit_events ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return [dict(r) for r in rows]


def render_metrics() -> str:
    with _connect() as conn:
        total = conn.execute("SELECT COUNT(*) FROM orders").fetchone()[0]
        pending = conn.execute("SELECT COUNT(*) FROM orders WHERE status = 'pending'").fetchone()[0]
        processed = conn.execute("SELECT COUNT(*) FROM orders WHERE status = 'processed'").fetchone()[0]
    with LOCK:
        http_total = METRICS["http_requests_total"]
    return "\n".join(
        [
            "# HELP orderflow_http_requests_total Total HTTP requests handled.",
            "# TYPE orderflow_http_requests_total counter",
            f"orderflow_http_requests_total {http_total}",
            "# HELP orderflow_orders_total Total orders stored in SQLite.",
            "# TYPE orderflow_orders_total gauge",
            f"orderflow_orders_total {total}",
            "# HELP orderflow_orders_pending Current pending orders.",
            "# TYPE orderflow_orders_pending gauge",
            f"orderflow_orders_pending {pending}",
            "# HELP orderflow_orders_processed Current processed orders.",
            "# TYPE orderflow_orders_processed gauge",
            f"orderflow_orders_processed {processed}",
            "",
        ]
    )


def render_ui() -> str:
    audit_link = (
        f'<a href="{OC_AUDIT_URL}" target="_blank" style="background:#14532d;color:#86efac;padding:.2rem .55rem;border-radius:999px;text-decoration:none;font-size:.8rem;font-weight:600">oc-audit 100%</a>'
        if OC_AUDIT_URL
        else ""
    )
    return UI_HTML.replace("__AUDIT_BADGE__", audit_link).replace("__POD_NAME__", POD_NAME)


UI_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>OrderFlow — Red Hat OpenShift Reference Platform</title>
<style>
body{font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;margin:0;padding:2rem;max-width:960px}
h1{margin:0 0 .25rem;display:flex;align-items:center;gap:.6rem;flex-wrap:wrap} .meta{color:#94a3b8;margin-bottom:1.5rem}
.card{background:#1e293b;border:1px solid #334155;border-radius:10px;padding:1rem 1.25rem;margin-bottom:1.25rem}
h2{margin:0 0 .75rem;font-size:1rem;color:#cbd5e1}
form{display:flex;gap:.6rem;flex-wrap:wrap;align-items:center}
input{background:#0b1120;color:#e2e8f0;border:1px solid #334155;border-radius:6px;padding:.5rem .7rem;font-size:.95rem}
button{background:#2563eb;color:#fff;border:0;border-radius:6px;padding:.55rem 1rem;font-weight:600;cursor:pointer}
button:hover{background:#1d4ed8}
table{width:100%;border-collapse:collapse}
th,td{padding:.55rem .65rem;border-bottom:1px solid #334155;text-align:left;font-size:.9rem}
th{color:#94a3b8} .pending{color:#facc15;font-weight:600} .processed{color:#22c55e;font-weight:600}
code{color:#bae6fd} a{color:#38bdf8}
</style>
</head>
<body>
<h1>OrderFlow <span style="font-size:.9rem;color:#94a3b8;font-weight:400">v""" + APP_VERSION + """</span> __AUDIT_BADGE__</h1>
<div class="meta">UBI 9 &middot; <code>restricted-v3</code> &middot; <code>readOnlyRootFilesystem</code> &middot; SQLite on <code>gp3</code> PVC &middot; pod <code>__POD_NAME__</code> &middot; <a href="/api/orders">JSON</a> &middot; <a href="/api/audit-events">Audit JSON</a> &middot; <a href="/metrics">Prometheus</a> &middot; <a href="/healthz">healthz</a></div>

<div class="card">
  <form id="order-form">
    <input id="item" placeholder="Item (e.g. rhel-subscription)" required maxlength="80" style="flex:1;min-width:220px">
    <input id="qty" type="number" min="1" max="1000" value="1" required style="width:90px">
    <button type="submit">Create Order</button>
    <span id="msg" style="font-size:.85rem;color:#94a3b8"></span>
  </form>
</div>

<div class="card">
  <h2>Orders (SQLite)</h2>
  <table>
    <thead><tr><th>ID</th><th>Item</th><th>Qty</th><th>Status</th><th>Created</th><th>Processed</th></tr></thead>
    <tbody id="rows"><tr><td colspan="6" style="color:#94a3b8">Loading...</td></tr></tbody>
  </table>
</div>

<div class="card">
  <h2>Immutable Audit Trail</h2>
  <table>
    <thead><tr><th>Time</th><th>Order</th><th>Event</th><th>Detail</th></tr></thead>
    <tbody id="audit-rows"><tr><td colspan="4" style="color:#94a3b8">Loading...</td></tr></tbody>
  </table>
</div>

<script>
const esc = s => String(s).replace(/[&<>]/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;'}[c]));
async function refresh(){
  const [or, ar] = await Promise.all([fetch('/api/orders'), fetch('/api/audit-events')]);
  const data = await or.json();
  const audit = await ar.json();
  const tbody = document.getElementById('rows');
  if(!data.orders.length){
    tbody.innerHTML = '<tr><td colspan="6" style="color:#94a3b8">No orders yet. Create one above — the worker processes pending orders every 5s.</td></tr>';
  } else {
    tbody.innerHTML = data.orders.map(o =>
      `<tr><td><code>${esc(o.id)}</code></td><td>${esc(o.item)}</td><td>${o.qty}</td><td class="${o.status}">${o.status}</td><td>${esc(o.created_at)}</td><td>${o.processed_at ? esc(o.processed_at) : '&mdash;'}</td></tr>`
    ).join('');
  }
  const abody = document.getElementById('audit-rows');
  if(!audit.events.length){
    abody.innerHTML = '<tr><td colspan="4" style="color:#94a3b8">No audit events recorded yet.</td></tr>';
  } else {
    abody.innerHTML = audit.events.map(e =>
      `<tr><td>${esc(e.ts)}</td><td><code>${esc(e.order_id)}</code></td><td><code>${esc(e.event)}</code></td><td>${esc(e.detail)}</td></tr>`
    ).join('');
  }
}
document.getElementById('order-form').addEventListener('submit', async e => {
  e.preventDefault();
  const msg = document.getElementById('msg');
  const item = document.getElementById('item').value.trim();
  const qty = parseInt(document.getElementById('qty').value, 10);
  const r = await fetch('/api/orders', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({item, qty})});
  if(r.ok){ document.getElementById('item').value=''; msg.textContent='Queued!'; refresh(); }
  else { const err = await r.json(); msg.textContent = err.error || 'Error'; }
});
refresh();
setInterval(refresh, 3000);
</script>
</body></html>"""


class OrderHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _send_json(self, code: int, body: Any) -> None:
        raw = json.dumps(body).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _send_text(self, code: int, content_type: str, text: str) -> None:
        raw = text.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:
        with LOCK:
            METRICS["http_requests_total"] += 1
        if self.path == "/healthz":
            self._send_text(200, "text/plain", "ok\n")
        elif self.path == "/readyz":
            if READY.is_set() and not SHUTDOWN.is_set():
                self._send_text(200, "text/plain", "ready\n")
            else:
                self._send_text(503, "text/plain", "draining\n")
        elif self.path == "/metrics":
            self._send_text(200, "text/plain; version=0.0.4", render_metrics())
        elif self.path == "/api/orders":
            self._send_json(200, {"version": APP_VERSION, "pod": POD_NAME, "orders": list_orders()})
        elif self.path == "/api/audit-events":
            self._send_json(200, {"events": list_audit_events()})
        elif self.path == "/":
            self._send_text(200, "text/html; charset=utf-8", render_ui())
        else:
            self._send_json(404, {"error": "not found"})

    def do_POST(self) -> None:
        with LOCK:
            METRICS["http_requests_total"] += 1
        if self.path == "/api/orders":
            try:
                length = int(self.headers.get("Content-Length", "0"))
                data = json.loads(self.rfile.read(length) or b"{}")
                order = create_order(data.get("item", ""), data.get("qty", 1))
                log_json("order_created", order_id=order["id"], item=order["item"], qty=order["qty"])
                self._send_json(201, order)
            except (ValueError, json.JSONDecodeError) as exc:
                self._send_json(400, {"error": str(exc)})
        elif self.path == "/internal/process":
            order = process_next_order()
            if order is None:
                self._send_json(200, {"processed": None})
            else:
                log_json("order_processed", order_id=order["id"])
                self._send_json(200, {"processed": order})
        else:
            self._send_json(404, {"error": "not found"})


def main() -> None:
    init_db()
    port = int(os.getenv("PORT", "8080"))
    server = ThreadingHTTPServer(("0.0.0.0", port), OrderHandler)

    def _handle_sigterm(signum: int, frame: Any) -> None:
        log_json("sigterm_received", signal=signum)
        SHUTDOWN.set()
        READY.clear()
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _handle_sigterm)
    signal.signal(signal.SIGINT, _handle_sigterm)

    log_json("server_starting", port=port, version=APP_VERSION, db_path=DB_PATH)
    try:
        server.serve_forever()
    finally:
        server.server_close()
        log_json("server_stopped")


if __name__ == "__main__":
    main()
