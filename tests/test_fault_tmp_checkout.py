"""Scripts must run the code of THIS checkout, not whatever lies in /tmp/credible-deals-infra."""
import re
from pathlib import Path

CONF = Path(__file__).resolve().parent.parent / "confessions"


def test_no_script_uses_a_checkout_in_tmp():
    bad = [f"{p.name}:{i}" for p in sorted(CONF.rglob("*.py"))
           for i, line in enumerate(p.read_text().splitlines(), 1)
           if re.search(r"/tmp/credible-deals-infra", line)]
    assert bad == []
