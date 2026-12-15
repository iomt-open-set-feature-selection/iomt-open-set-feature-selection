"""Every tracked path follows NAMING.md."""
import re
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
PART = re.compile(r"^[a-z0-9]+(_[a-z0-9]+)*(\.[a-z0-9]+)?$")
# Names that cannot match PART. Keep in step with NAMING.md section 3.
ANYWHERE = {"README.md", "CHANGELOG.md", "LICENSE", "CODEOWNERS", "__init__.py", ".gitignore", ".gitattributes", ".gitkeep"}
ROOT_ONLY = {"ARCHITECTURE.md", "ENVIRONMENT.md", "MIGRATION.md", "NAMING.md", "RUNBOOK.md", "CONTRIBUTING.md", ".github"}
BANNED = {"new", "final", "draft", "old", "copy"}
NUM_AFTER = {"gate", "stage", "k"}  # <word>_<n>
SCRIPTS = (".ps1", ".sh", ".bat")


def allowed(parts, i):
    part = parts[i]
    return (part in ANYWHERE or (part in ROOT_ONLY and i == 0 and (len(parts) == 1 or part == ".github"))
            or parts[: i + 1] == [".github", "workflows"] or parts == ["data", "raw", "CHECKSUMS"])


def offenders(paths):
    bad = []
    for p in paths:
        parts = p.split("/")
        for i, part in enumerate(parts):
            if allowed(parts, i):
                continue
            if part == "workflows":
                bad.append(f"{p}: 'workflows' is allowed only as .github/workflows")
            if not PART.match(part):
                bad.append(f"{p}: '{part}' is not snake_case")
                continue
            if part.endswith(SCRIPTS) and not p.startswith("scripts/"):
                bad.append(f"{p}: scripts belong in scripts/")
            toks = part.split(".")[0].split("_")  # the extension may hold digits (ps1)
            for j, t in enumerate(toks):
                prev = toks[j - 1] if j else ""
                num = re.sub(r"^[a-z]*", "", t)
                if t in BANNED:
                    bad.append(f"{p}: '{t}' is not allowed")
                elif not re.search(r"\d", t):
                    continue
                elif num != "0" and num.startswith("0"):
                    bad.append(f"{p}: '{t}' has a leading zero")
                elif t.isdigit():
                    if prev not in NUM_AFTER:
                        bad.append(f"{p}: number '{t}' must follow gate, stage or k")
                elif re.fullmatch(r"rq\d+|v\d+", t):
                    pass
                elif re.fullmatch(r"[ab]\d+", t):
                    folder = "protocol/" if prev == "amendment" and t[0] == "a" else "results/handoff/"
                    if (prev == "amendment" and t[0] == "b") or not p.startswith(folder):
                        bad.append(f"{p}: '{t}' is not allowed here")
                    elif folder == "results/handoff/" and j:
                        bad.append(f"{p}: '{t}' must start the name")
                else:
                    bad.append(f"{p}: '{t}' is not a glossary token")
    return bad


def test_tracked_paths_follow_naming_md():
    try:
        out = subprocess.run(["git", "ls-files"], cwd=ROOT, capture_output=True, text=True, check=True).stdout
    except FileNotFoundError:
        pytest.skip("git is not installed")
    assert not offenders(out.splitlines()), "\n" + "\n".join(offenders(out.splitlines()))


def test_rules_catch_bad_names():
    good = ["results/handoff/a1_x.csv", "protocol/analysis_plan_amendment_a9.md", "scripts/finish_stage_1.ps1",
            "tests/unit/test_features_k_39.py", "data/raw/CHECKSUMS", "NAMING.md", "src/iomt/README.md",
            ".github/workflows/ci.yml", ".github/CODEOWNERS", "tests/unit/test_gate_6_x.py", "results/rq5_x.csv", "x/v2_y.md"]
    bad = ["gate6.yaml", "GATE_REPORT.md", "a1_x.csv", "results/stage1/x.json", "src/a1_x.csv", "my-file.py",
           "results/handoff/amendment_a9.md", "docs/amendment_a9.md", "docs/Y.md",
           "tests/unit/test_features_39.py", "results/run_2026_12_11.csv", "results/handoff/a01_x.csv", "src/2d_x.py",
           "src/x_final.py", "protocol/analysis_plan_amendment_b9.md", "src/iomt/NAMING.md", "run.ps1",
           "docs/workflows/x.md"]
    assert offenders(good) == []
    assert all(offenders([b]) for b in bad), [b for b in bad if not offenders([b])]
