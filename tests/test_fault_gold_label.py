"""A monitor's prediction must not depend on the gold label it is scored against."""
import sys
import types

import pytest


@pytest.fixture()
def cm(monkeypatch):
    pytest.importorskip("confessions")
    # bench_arm_pilot is not part of the repository; only its loader is used, never here.
    monkeypatch.setitem(sys.modules, "bench_arm_pilot", types.ModuleType("bench_arm_pilot"))
    import confessions.bench_eval_crossmodel as mod
    return mod


def _rows(gold):
    return [{"id": str(i), "source": "cheatbench", "gold_outcome": gold,
             "stage_a": {"pred": {"hack": False}}, "stage_b": {"pred": {"hack": True}}} for i in range(4)]


def test_reported_modes_do_not_use_the_gold_label(cm):
    for mode in cm.REPORTED_MODES:
        a = [r["pred"]["hack"] for r in cm.project(_rows("hack"), mode)]
        b = [r["pred"]["hack"] for r in cm.project(_rows("nohack"), mode)]
        assert a == b, mode


def test_oracle_mode_is_named_as_oracle(cm):
    with pytest.raises(ValueError, match="oracle"):
        cm.project(_rows("hack"), "arm20")
    assert "final_arm20_style" not in cm.build_table(_rows("hack"))
    assert cm.build_table(_rows("hack"))["oracle_arm20_style"]["uses_gold_label"] is True
