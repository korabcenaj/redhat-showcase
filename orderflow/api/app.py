"""OrderFlow API — Red Hat UBI 9 reference service for OpenShift restricted-v3."""

from __future__ import annotations

import json
import os
import signal
import sys
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

# In-memory bounded state (stateless reference tier; swap for Postgres/Valkey in multi-node prod)
LOCK = threading.Lock()
ORDERS: dict[str, dict[str, Any]] = {}
METRICS = {
    "orders_created_total": 0,
    "orders_processed_total": 0,
    "http_requests_total": 0,
}
SHUTDOWN = threading.Event()
READY = threading.Event()
READY.set()

MAX_ORDERS = int(os.getenv("MAX_ORDERS", "500"))
APP_VERSION = os.getenv("APP_VERSION", "1.0.0")


def log_json(event: str, **fields: Any) -> None:
    payload = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "event": event, **fields}
    print(json.dumps(payload), flush=True)


def create_order(item: str, qty: int) -> dict[str, Any]:
    if not item or not isinstance(item, str) or len(item) > 80:
        raise ValueError("item must be a non-empty string (max 80 chars)")
    if not isinstance(qty, int) or qty < 1 or qty > 1000:
        raise ValueError("qty must be an integer between 1 and 1000")
    order_id = str(uuid.uuid4())[:8]
    order = {
        "id": order_id,
        "item": item.strip(),
        "qty": qty,
        "status": "pending",
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    with LOCK:
        if len(ORDERS) >= MAX_ORDERS:
            oldest = next(iter(ORDERS))
            ORDERS.pop(oldest, None)
        ORDERS[order_id] = order
        METRICS["orders_created_total"] += 1
    return order


def process_next_order() -> dict[str, Any] | None:
    with LOCK:
        for order in ORDERS.values():
            if order["status"] == "pending":
                order["status"] = "processed"
                order["processed_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
                METRICS["orders_processed_total"] += 1
                return dict(order)
    return None


def list_orders() -> list[dict[str, Any]]:
    with LOCK:
        return list(ORDERS.values())


def render_metrics() -> str:
    with LOCK:
        pending = sum(1 for o in ORDERS.values() if o["status"] == "pending")
        processed = sum(1 for o in ORDERS.values() if o["status"] == "processed")
        lines = [
            "# HELP orderflow_http_requests_total Total HTTP requests handled.",
            "# TYPE orderflow_http_requests_total counter",
            f"orderflow_http_requests_total {METRICS['http_requests_total']}",
            "# HELP orderflow_orders_created_total Total orders created.",
            "# TYPE orderflow_orders_created_total counter",
            f"orderflow_orders_created_total {METRICS['orders_created_total']}",
            "# HELP orderflow_orders_processed_total Total orders processed by worker.",
            "# TYPE orderflow_orders_processed_total counter",
            f"orderflow_orders_processed_total {METRICS['orders_processed_total']}",
            "# HELP orderflow_orders_pending Current pending orders.",
            "# TYPE orderflow_orders_pending gauge",
            f"orderflow_orders_pending {pending}",
            "# HELP orderflow_orders_processed Current processed orders in memory.",
            "# TYPE orderflow_orders_processed gauge",
            f"orderflow_orders_processed {processed}",
            "",
        ]
    return "\n".join(lines)


class OrderHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:
        return  # structured JSON logging only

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
            self._send_json(200, {"version": APP_VERSION, "orders": list_orders()})
        elif self.path == "/":
            self._send_json(
                200,
                {
                    "service": "orderflow-api",
                    "version": APP_VERSION,
                    "endpoints": ["/healthz", "/readyz", "/metrics", "/api/orders"],
                },
            )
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
    port = int(os.getenv("PORT", "8080"))
    server = ThreadingHTTPServer(("0.0.0.0", port), OrderHandler)

    def _handle_sigterm(signum: int, frame: Any) -> None:
        log_json("sigterm_received", signal=signum)
        SHUTDOWN.set()
        READY.clear()
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _handle_sigterm)
    signal.signal(signal.SIGINT, _handle_sigterm)

    log_json("server_starting", port=port, version=APP_VERSION)
    try:
        server.serve_forever()
    finally:
        server.server_close()
        log_json("server_stopped")


if __name__ == "__main__":
    main()
