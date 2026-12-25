"""Every refusal of delay.run that precedes the workers happens before a delay is computed (synthetic repository)."""
import json

import numpy as np
import pandas as pd
import pytest

import delay_world as W
from iomt.contracts import features_for
from iomt.experiments import delay as D
from iomt.validity import run_length as RL
from iomt.validity import run_length_k as K


@pytest.fixture(scope="module")
def built(tmp_path_factory):
    return W.build(tmp_path_factory.mktemp("built"))


@pytest.fixture
def world(built, tmp_path, monkeypatch):
    root = W.copy_world(built, tmp_path)
    W.patch(monkeypatch, root)
    return root


@pytest.fixture
def seen(world, monkeypatch):
    """Which of these ran."""
    calls = set()
    for mod, name in ((pd, "read_parquet"), (D, "fit_score"), (D, "attack_delays"), (D, "first_delay"), (D, "run_unit")):
        real = getattr(mod, name)
        monkeypatch.setattr(mod, name, lambda *a, _real=real, _name=name, **kw: calls.add(_name) or _real(*a, **kw))
    return calls


def refused(world, seen, message, parsed=False, **kw):
    """run stops with message and computes nothing; unless parsed, it has not opened a parquet either."""
    with pytest.raises(SystemExit, match=message):
        D.run(kw.pop("cfg", None) or W.test_cfg(), jobs=1, **kw)
    assert seen <= ({"read_parquet"} if parsed else set()), seen
    assert not (world / "results" / "aggregated" / "delay.csv").exists()


def edit_csv(world, path, change, commit=True):
    df = pd.read_csv(world / path, dtype={"calibration_reached": str})
    df = change(df)
    df.to_csv(world / path, index=False)
    if commit:
        W.commit(world)


def set_cell(where, column, value):
    def change(df):
        df.loc[df.index[where(df)][0], column] = value
        return df
    return change


def edit_npz(world, stem, change, folder=None):
    path = (folder or K.RAW) / f"{stem}.npz"
    with np.load(path) as z:
        arrays = dict(z)
    meta = json.loads(arrays["meta"].item())
    change(meta)
    arrays["meta"] = np.array(json.dumps(meta))
    with open(path, "wb") as f:
        np.savez(f, **arrays)


def edit_reference(world, stem, change):
    edit_npz(world, stem, change, world / D.REFERENCE_RAW)


def edit_stream(world, stream_id, change):
    """Rewrite a stream and put its new hash in both indexes, so that only the content check can refuse."""
    path = world / "data" / "processed" / "streams" / f"{stream_id}.parquet"
    change(pd.read_parquet(path)).to_parquet(path, index=False)
    for index in (D.FEATURE_INDEX, D.BENIGN_INDEX):
        edit_csv(world, index, lambda df: df.assign(sha256=df.sha256.where(df.stream_id != stream_id,
                                                                           D._file_sha(path))), commit=False)
    W.commit(world)


# --- item 1: the guard ------------------------------------------------------------------------

def test_the_untouched_world_passes_every_check(world, seen, monkeypatch):
    monkeypatch.setattr(D, "_compute", lambda specs, jobs: (_ for _ in ()).throw(KeyboardInterrupt(len(specs))))
    with pytest.raises(KeyboardInterrupt, match="8"):
        D.run(W.test_cfg(), jobs=1)


@pytest.mark.parametrize("name", ["plan_sha", "check_ready", "require_signed"])
def test_module_1_guards_are_asked(world, seen, monkeypatch, name):
    def no(*a):
        raise SystemExit(f"{name} says no")
    monkeypatch.setattr(K, name, no)
    refused(world, seen, "says no")


def test_check_ready_is_asked_for_the_rankings(world, seen, monkeypatch):
    asked = []
    monkeypatch.setattr(K, "check_ready", lambda rev, need_rankings=False: asked.append((rev, need_rankings)))
    monkeypatch.setattr(D, "_compute", lambda specs, jobs: (_ for _ in ()).throw(KeyboardInterrupt))
    with pytest.raises(KeyboardInterrupt):
        D.run(W.test_cfg(), jobs=1)
    assert asked == [(W.git(world, "rev-parse", "HEAD"), True)]


COMMITTED = [D.RQ6, D.AUDIT_CSV, D.PAIRS_CSV, D.FEATURE_INDEX, D.BENIGN_INDEX]


@pytest.mark.parametrize("path", COMMITTED)
def test_an_edited_file_is_refused(world, seen, path):
    with open(world / path, "a", encoding="utf-8") as f:
        f.write("\n")
    refused(world, seen, "not committed at HEAD and unchanged")


@pytest.mark.parametrize("path", [D.RQ6, D.AUDIT_CSV, D.PAIRS_CSV, "results/handoff"])
def test_a_file_that_is_not_committed_is_refused(world, seen, path):
    W.git(world, "rm", "-r", "-q", "--cached", path)
    W.git(world, "commit", "-q", "-m", "y")
    refused(world, seen, "is not committed")


@pytest.mark.parametrize("flag", ["--assume-unchanged", "--skip-worktree"])
def test_a_hidden_file_is_refused(world, seen, flag):
    W.git(world, "update-index", flag, D.AUDIT_CSV)
    refused(world, seen, "assume-unchanged")


def test_an_untracked_handoff_file_is_refused(world, seen):
    (world / "results" / "handoff" / "new.csv").write_text("x\n", encoding="utf-8")
    refused(world, seen, "untracked")


@pytest.mark.parametrize("stream_id", ["attack__recon__c__a", "benign__b__p", "benign__a__train"])
def test_a_changed_stream_is_refused(world, seen, stream_id):
    path = world / "data" / "processed" / "streams" / f"{stream_id}.parquet"
    path.write_bytes(path.read_bytes() + b"x")
    refused(world, seen, "SHA-256")


def test_a_worker_hashes_the_bytes_it_parses(world, seen):
    path = world / "data" / "processed" / "streams" / "benign__b__p.parquet"
    with pytest.raises(SystemExit, match="SHA-256"):
        D.read_stream(path, "0" * 64, ["t_start"])
    assert seen == set()


def test_indexes_that_disagree_are_refused(world, seen):
    edit_csv(world, D.BENIGN_INDEX, set_cell(lambda d: d.stream_id == "benign__a__p", "sha256", "0" * 64))
    refused(world, seen, "indexes disagree")


# --- item 2: the passes -----------------------------------------------------------------------

STEM = "mi__recon__k6__s1"
UNIT = lambda d: (d.selector == "mi") & (d.held_out_family == "recon") & (d.seed == 1) & (d.device_id == "b") \
    & (d.detector == "cusum") & (d.threshold_mode == "calibrated")


def test_a_missing_pass_is_refused(world, seen):
    (K.RAW / f"{STEM}.npz").unlink()
    refused(world, seen, f"{STEM}.npz is missing")


@pytest.mark.parametrize("tag, value, message", [
    ("git_sha", "h" * 40, "more than one commit"), ("protocol_sha256", "0" * 64, "another protocol or plan"),
    ("plan_sha256", "0" * 64, "another protocol or plan"), ("seed", 0, "name another pass"),
    ("a10_sha256", "0" * 64, "or another A10")])
def test_a_pass_with_other_tags_is_refused(world, seen, tag, value, message):
    edit_npz(world, STEM, lambda m: m["tags"].update({tag: value}))
    refused(world, seen, message)


def test_a_pass_with_other_features_is_refused(world, seen):
    edit_npz(world, STEM, lambda m: m.update(features=m["features"][::-1]))
    refused(world, seen, "not the expected subset")


@pytest.mark.parametrize("column, value", [("threshold", 123.0), ("calibration_reached", "True")])
def test_other_h_or_reached_is_refused(world, seen, column, value):
    edit_csv(world, D.AUDIT_CSV, set_cell(UNIT, column, value))
    refused(world, seen, "h or reached")


def test_a_row_without_a_pass_entry_and_the_reverse_are_refused(world, seen):
    edit_csv(world, D.AUDIT_CSV, lambda d: d.drop(d.index[UNIT(d)]))
    refused(world, seen, "h or reached")
    W.git(world, "checkout", "-q", "HEAD~1", "--", D.AUDIT_CSV)
    W.commit(world)
    edit_npz(world, STEM, lambda m: m["devices"]["b"]["detectors"].pop("cusum"))
    refused(world, seen, "h or reached")


def test_two_rows_for_one_detector_are_refused(world, seen):
    edit_csv(world, D.AUDIT_CSV, lambda d: pd.concat([d, d[UNIT(d)]]))
    refused(world, seen, "two calibrated rows")


def test_a_device_without_saved_scores_is_refused(world, seen):
    edit_csv(world, D.AUDIT_CSV, lambda d: d[~((d.held_out_family == "recon") & (d.seed == 1) & (d.device_id == "b"))])
    edit_npz(world, STEM, lambda m: m["devices"].pop("b"))
    refused(world, seen, "no saved scores")


@pytest.mark.parametrize("path", [D.AUDIT_CSV, D.PAIRS_CSV])
@pytest.mark.parametrize("tag, message", [("git_sha", "more than one commit"), ("protocol_sha256", "not the current"),
                                          ("plan_sha256", "not the current"),
                                          ("a10_sha256", "a10_sha256 is not the current")])
def test_a_table_from_another_run_is_refused(world, seen, path, tag, message):
    edit_csv(world, path, lambda d: d.assign(**{tag: "0" * 64}))
    refused(world, seen, message)


def test_a_missing_pair_row_is_refused(world, seen):
    edit_csv(world, D.PAIRS_CSV, lambda d: d[~((d.device_id == "b") & (d.detector == "conformal_e")
                                               & (d.held_out_family == "recon"))])
    refused(world, seen, "conformal_e row")


@pytest.mark.parametrize("change, message", [
    (lambda w: (w / D.REFERENCE_RAW / "number_only__recon__k1__s0.csv").unlink(), "csv is missing"),
    (lambda w: (w / D.REFERENCE_RAW / "draw_01__recon__k6__s0.npz").unlink(), "npz is missing"),
    (lambda w: edit_csv(w, D.REFERENCE_RAW + "/number_only__recon__k1__s0.csv",
                        lambda d: d.assign(threshold=d.threshold + 1), commit=False), "h or reached"),
    (lambda w: (K.RAW / "none__none__k39__s0.npz").unlink(), "npz is missing"),       # the k = 39 arm
    (lambda w: edit_npz(w, "none__none__k39__s0", lambda m: m["tags"].update(git_sha="h" * 40)), "more than one"),
    (lambda w: edit_reference(w, "number_only__recon__k1__s0", lambda m: m["tags"].update(git_sha="h" * 40)),
     "more than one commit"),
    (lambda w: edit_reference(w, "draw_01__recon__k6__s0", lambda m: m.update(features=m["features"][::-1])),
     "not the expected subset"),
    (lambda w: edit_reference(w, "draw_01__recon__k6__s0", lambda m: m.update(features=m["features"][:5])),
     "not the expected subset"),
    (lambda w: edit_reference(w, "number_only__recon__k1__s0", lambda m: m.update(features=["Rate"])),
     "not the expected subset"),
    (lambda w: edit_reference(w, "draw_01__recon__k6__s0", lambda m: m["tags"].update(a10_sha256="0" * 64)),
     "or another A10"),
    (lambda w: edit_reference(w, "number_only__recon__k1__s0", lambda m: m["tags"].pop("a10_sha256")),
     "or another A10"),
    # six protocol features in protocol order, but not the ones of the draw
    (lambda w: edit_reference(w, "draw_01__recon__k6__s0", lambda m: m.update(
        features=[f for f in features_for(W.test_cfg()) if f not in m["features"]][:6])), "not the expected subset")])
def test_reference_passes_are_checked_too(world, seen, change, message):
    change(world)
    refused(world, seen, message, folder=world / D.REFERENCE_RAW, selector_index={"draw_01": 5, "number_only": 25})


@pytest.mark.parametrize("change", [
    lambda d: d.drop(columns="passes_git_sha"), lambda d: d.assign(passes_git_sha=W.REFERENCE_REV),
    lambda d: pd.concat([d, d.assign(passes_git_sha="h" * 40)])])
def test_an_rq6_output_of_other_passes_is_refused(world, seen, change):
    edit_csv(world, D.RQ6, change)
    refused(world, seen, "passes_git_sha")
    refused(world, seen, "passes_git_sha", folder=world / D.REFERENCE_RAW,
            selector_index={"draw_01": 5, "number_only": 25})


@pytest.mark.parametrize("change", [lambda d: d.drop(columns="a10_sha256"), lambda d: d.assign(a10_sha256="0" * 64),
                                    lambda d: pd.concat([d, d.assign(a10_sha256="0" * 64)])])
def test_an_rq6_output_of_another_a10_is_refused(world, seen, change):
    edit_csv(world, D.RQ6, change)
    refused(world, seen, "rq6_self_audit.csv: not made under the signed A10")
    refused(world, seen, "rq6_self_audit.csv: not made under the signed A10", folder=world / D.REFERENCE_RAW,
            selector_index={"draw_01": 5, "number_only": 25})


def test_a_table_without_the_a10_column_is_refused(world, seen):
    edit_csv(world, D.PAIRS_CSV, lambda d: d.drop(columns="a10_sha256"))
    refused(world, seen, "a10_sha256 is not the current")


def test_a_selector_index_needs_its_folder(world, seen):
    refused(world, seen, "selector_index", selector_index={"draw_01": 5})


# --- item 4: the streams ----------------------------------------------------------------------

def test_another_window_length_is_refused(world, seen):
    cfg = W.test_cfg()
    cfg["streams"]["window_seconds"] = 2.0
    refused(world, seen, "1 s windows", cfg=cfg)


def test_another_block_size_is_refused(world, seen, monkeypatch):
    monkeypatch.setattr(RL, "block_size", lambda: 20)
    refused(world, seen, "windows per block")


def test_a_short_benign_train_is_refused(world, seen):
    edit_csv(world, D.BENIGN_INDEX, set_cell(lambda d: d.stream_id == "benign__b__train", "n_windows", W.N_TRAIN + 10))
    refused(world, seen, "does not have", parsed=True)


def test_a_second_benign_train_is_refused(world, seen):
    edit_csv(world, D.BENIGN_INDEX, set_cell(lambda d: d.stream_id == "benign__b__p", "source_capture",
                                             "attacks/train/Benign_train"))
    refused(world, seen, "exactly one Benign_train", parsed=True)


@pytest.mark.parametrize("stream_id", ["benign__b__train", "attack__recon__c__b"])
def test_a_stream_off_the_window_grid_is_refused(world, seen, stream_id):
    edit_stream(world, stream_id, lambda d: d.assign(t_start=d.t_start.where(d.t_start != 100, 100.5)))
    refused(world, seen, "window grid", parsed=True)


def test_a_stream_of_another_device_is_refused(world, seen):
    edit_stream(world, "attack__recon__c__b", lambda d: d.assign(device_id="a"))
    refused(world, seen, "device_id is not", parsed=True)


@pytest.mark.parametrize("origin, message", [(34.5, "not a window"), (200.0, "not a window"),
                                             (35.0, "first attacker packet")])
def test_a_wrong_origin_is_refused(world, seen, origin, message):
    edit_csv(world, D.FEATURE_INDEX, set_cell(lambda d: d.attack_id == "recon__c__b", "delay_origin_t", origin))
    refused(world, seen, message, parsed=True)


def test_an_attack_set_that_is_not_the_counted_one_is_refused(world, seen):
    edit_csv(world, D.ATTACKS_CSV, set_cell(lambda d: d.attack_id == "recon__c__b", "counts", False))
    refused(world, seen, "counted attacks")
