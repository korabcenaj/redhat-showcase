"""OrderFlow background worker — polls internal API and processes pending orders."""

from __future__ import annotations

import json
import os
import signal
import threading
import time
import urllib.error
import urllib.request
from typing import Any

SHUTDOWN = threading.Event()


def log_json(event: str, **fields: Any) -> None:
    payload = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "event": event, **fields}
    print(json.dumps(payload), flush=True)


def process_once(api_url: str, timeout: float = 5.0) -> dict[str, Any]:
    req = urllib.request.Request(f"{api_url.rstrip('/')}/internal/process", method="POST", data=b"")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def main() -> None:
    api_url = os.getenv("ORDERFLOW_API_URL", "http://orderflow-api:8080")
    interval = max(1.0, float(os.getenv("POLL_INTERVAL_SECONDS", "5")))

    def _handle_sigterm(signum: int, frame: Any) -> None:
        log_json("worker_sigterm_received", signal=signum)
        SHUTDOWN.set()

    signal.signal(signal.SIGTERM, _handle_sigterm)
    signal.signal(signal.SIGINT, _handle_sigterm)

    log_json("worker_starting", api_url=api_url, interval=interval)
    while not SHUTDOWN.is_set():
        try:
            result = process_once(api_url)
            if result.get("processed"):
                log_json("worker_processed_order", order_id=result["processed"]["id"])
        except (urllib.error.URLError, TimeoutError, ValueError) as exc:
            log_json("worker_poll_error", error=str(exc))
        SHUTDOWN.wait(interval)
    log_json("worker_stopped")


if __name__ == "__main__":
    main()
