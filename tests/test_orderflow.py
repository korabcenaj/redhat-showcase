"""Unit tests for OrderFlow API."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "orderflow" / "api"))
import app as api  # noqa: E402


def setup_function():
    api.ORDERS.clear()
    api.METRICS["orders_created_total"] = 0
    api.METRICS["orders_processed_total"] = 0


def test_create_and_process_order():
    order = api.create_order("widget", 3)
    assert order["status"] == "pending"
    assert order["qty"] == 3
    processed = api.process_next_order()
    assert processed is not None
    assert processed["id"] == order["id"]
    assert processed["status"] == "processed"
    assert api.process_next_order() is None


def test_invalid_order_rejected():
    try:
        api.create_order("", 1)
        assert False, "expected ValueError"
    except ValueError:
        pass
    try:
        api.create_order("widget", 0)
        assert False, "expected ValueError"
    except ValueError:
        pass


def test_metrics_output():
    api.create_order("bolt", 2)
    text = api.render_metrics()
    assert "orderflow_orders_created_total 1" in text
    assert "orderflow_orders_pending 1" in text
