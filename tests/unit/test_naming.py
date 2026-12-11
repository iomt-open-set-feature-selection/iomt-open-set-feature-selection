"""Every tracked path follows NAMING.md."""
import re
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
PART = re.compile(r"^[a-z0-9]+(_[a-z0-9]+)*(\.[a-z0-9]+)?$")
# Names that cannot match PART. Keep in step with NAMING.md section 3.
ALLOW = {"README.md", "CONTRIBUTING.md", "CHANGELOG.md", "LICENSE", "CODEOWNERS", "__init__.py",
         ".gitignore", ".gitattributes", ".gitkeep", ".github", "workflows", "data/raw/CHECKSUMS",
         "ARCHITECTURE.md", "ENVIRONMENT.md", "MIGRATION.md", "NAMING.md", "RUNBOOK.md"}
GLOSSARY = re.compile(r"^(a\d+|b\d+|rq\d+|v\d+)$")  # the only tokens where a letter may touch a digit


def offenders(paths):
    bad = []
    for p in paths:
        if p in ALLOW:
            continue
        parts = p.split("/")
        for i, part in enumerate(parts):
            if part in ALLOW or "/".join(parts[: i + 1]) in ALLOW:
                continue
            if not PART.match(part):
                bad.append(f"{p}: '{part}' is not snake_case")
                continue
            toks = part.split(".")[0].split("_")  # the extension may hold digits (ps1)
            for j, t in enumerate(toks):
                if re.search(r"[a-z]\d", t) and not GLOSSARY.match(t):
                    bad.append(f"{p}: '{t}' needs an underscore before its number")
                elif re.fullmatch(r"[ab]\d+", t):
                    amendment = j > 0 and toks[j - 1] == "amendment"
                    if not p.startswith("protocol/" if amendment else "results/handoff/"):
                        bad.append(f"{p}: '{t}' is in the wrong folder")
    return bad


def test_tracked_paths_follow_naming_md():
    try:
        out = subprocess.run(["git", "ls-files"], cwd=ROOT, capture_output=True, text=True, check=True).stdout
    except (OSError, subprocess.CalledProcessError):
        pytest.skip("git is not available")
    assert not offenders(out.splitlines()), "\n" + "\n".join(offenders(out.splitlines()))


def test_rules_catch_bad_names():
    good = ["results/handoff/a1_x.csv", "protocol/analysis_plan_amendment_a9.md", "scripts/finish_stage_1.ps1",
            "tests/unit/test_features_k_39.py", "data/raw/CHECKSUMS"]
    bad = ["gate6.yaml", "GATE_REPORT.md", "a1_x.csv", "results/stage1/x.json", "src/a1_x.csv", "my-file.py",
           "results/handoff/amendment_a9.md", "docs/amendment_a9.md", "docs/Y.md"]
    assert offenders(good) == []
    assert all(offenders([b]) for b in bad)
