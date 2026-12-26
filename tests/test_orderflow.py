"""Unit tests for OrderFlow API (SQLite-backed)."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "orderflow" / "api"))
import app as api  # noqa: E402


def _use_tmp_db(tmp_path: Path) -> None:
    api.DB_PATH = str(tmp_path / "orderflow.db")
    api.init_db()


def test_create_and_process_order(tmp_path):
    _use_tmp_db(tmp_path)
    order = api.create_order("widget", 3)
    assert order["status"] == "pending"
    assert order["qty"] == 3
    processed = api.process_next_order()
    assert processed is not None
    assert processed["id"] == order["id"]
    assert processed["status"] == "processed"
    assert processed["processed_at"] is not None
    assert api.process_next_order() is None


def test_invalid_order_rejected(tmp_path):
    _use_tmp_db(tmp_path)
    for bad_item, bad_qty in [("", 1), ("widget", 0), ("widget", True)]:
        try:
            api.create_order(bad_item, bad_qty)
            assert False, f"expected ValueError for {(bad_item, bad_qty)}"
        except ValueError:
            pass


def test_metrics_output(tmp_path):
    _use_tmp_db(tmp_path)
    api.create_order("bolt", 2)
    text = api.render_metrics()
    assert "orderflow_orders_total 1" in text
    assert "orderflow_orders_pending 1" in text
    assert "orderflow_orders_processed 0" in text


def test_audit_events_recorded(tmp_path):
    _use_tmp_db(tmp_path)
    order = api.create_order("openshift-node", 2)
    api.process_next_order()
    events = api.list_audit_events()
    assert len(events) == 2
    assert {e["event"] for e in events} == {"created", "processed"}
    assert all(e["order_id"] == order["id"] for e in events)
