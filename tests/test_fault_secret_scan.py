"""The scanner must read whole lines (JSONL rows are long) and must not print the value it finds."""
import importlib.util
import sys
from pathlib import Path

SCAN = Path(__file__).resolve().parent.parent / "scripts" / "secret_scan.py"
# Built at runtime so that this file itself contains no token-shaped string.
FAKE = "AK" + "IA" + "Q7" * 8


def _load():
    spec = importlib.util.spec_from_file_location("secret_scan_under_test", SCAN)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_token_after_column_2000_is_found(tmp_path):
    f = tmp_path / "row.jsonl"
    f.write_text('{"a": "' + "x " * 2500 + FAKE + '"}\n')
    assert [h[0] for h in _load().scan_file(f)] == ["aws_access_key_id"]


def test_report_never_prints_the_value(tmp_path, monkeypatch, capsys):
    f = tmp_path / "short.txt"
    f.write_text("key " + FAKE + "\n")
    monkeypatch.setattr(sys, "argv", ["secret_scan.py", "--paths", str(f)])
    assert _load().main() == 1
    out = capsys.readouterr().out
    assert "short.txt:1" in out and "aws_access_key_id" in out
    assert FAKE[:8] not in out
