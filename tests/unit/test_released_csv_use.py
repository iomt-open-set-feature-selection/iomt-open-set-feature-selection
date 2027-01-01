"""Leakage audit (A10 section k): only two modules may use the released CICIoMT2024 CSVs."""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ALLOWED = {"src/iomt/streams/attack_inventory.py", "src/iomt/streams/csv_match.py"}
# The release keeps its tables in folders named CSV, as <capture>.pcap.csv.
RELEASED = re.compile(r"""["'/\\]CSV["'/\\]|\.pcap\.csv""")


def test_only_two_modules_use_the_released_csvs():
    files = [p for d in ("src", "scripts") for p in (ROOT / d).rglob("*.py")]
    found = {p.relative_to(ROOT).as_posix() for p in files if RELEASED.search(p.read_text(encoding="utf-8"))}
    assert found == ALLOWED
