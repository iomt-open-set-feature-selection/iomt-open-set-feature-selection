"""Feature tables handoff: attack windows on the capture grid, and the index of rows B may select features on."""
import hashlib
import json

import numpy as np
import pandas as pd
import pytest

from iomt import handoff, protocol as P
from iomt.contracts import check_stream_frame, features_for
from iomt.streams import build
from iomt.streams.pcap_parse import PKT_DTYPE
from iomt.validity import run_length

ATT, A, B = "dc:a6:32:dc:27:d5", "00:00:00:00:00:0a", "e6:aa:e4:09:fc:8a"
A_IP, B_IP, ATT_IP = 0xC0A8890A, 0xC0A8890B, 0xC0A88963      # 192.168.137.10, .11, .99
CAP, BCAP = "attacks/train/Recon-Port_Scan_train", "attacks/train/Benign_train"
HOST = {"device_id": "dev_a", "mac": A, "main_ip": "192.168.137.10", "usable": True,
        "captures": {CAP: {"attacker_packets": 2}, BCAP: {}}}
INV = {"hosts": [HOST], "attackers": [ATT], "cap_ip_mac": {CAP: {"192.168.137.10": A}, BCAP: {"192.168.137.10": A}}}


def packets(rows):  # (ts, src mac, src ip, dst ip)
    arr = np.zeros(len(rows), dtype=PKT_DTYPE)
    for i, (ts, src, sip, dip) in enumerate(rows):
        arr[i]["ts"], arr[i]["src_mac"], arr[i]["ip_ver"] = ts, int(src.replace(":", ""), 16), 4
        arr[i]["src_ip"], arr[i]["dst_ip"] = sip, dip
    return arr


# The capture starts at 1000.5 with a frame the device never sees, so its grid starts there.
ATTACK = packets([(1000.5, B, B_IP, 0xC0A88901), (1002.5, A, A_IP, 0xC0A88901),
                  (1003.7, ATT, A_IP, 0xC0A88901),            # attacker MAC but sent by the device: not an attacker frame
                  (1005.9, ATT, ATT_IP, A_IP), (1009.2, ATT, ATT_IP, A_IP), (1012.5, B, B_IP, 0xC0A88901)])


def test_attack_windows_grid_and_origin():
    cfg = P.load()
    df, info = build.attack_windows(cfg, INV, HOST, CAP, ATTACK, "recon", "recon__x__dev_a")
    assert check_stream_frame(df, features_for(cfg)) == []
    assert len(df) == 13 and df["t_start"].iloc[0] == 0.0 and df["t_abs"].iloc[0] == 1000.5
    # first attacker frame at +5.4 s -> window 5; the device's own frame at +3.2 s is ignored; last at +8.7 s -> window 8
    assert info == {"delay_origin_t": 5.0, "last_attacker_t": 8.0, "n_attacker_packets": 2}
    assert set(df["segment"]) == {"attack"} and set(df["family"]) == {"recon"} and set(df["onset_t"]) == {0.0}
    assert df["n_pkts"].iloc[5] == 1 and df["n_pkts"].iloc[2] == 1


def test_attack_rows_match_onset_grid(tmp_path, monkeypatch):
    """Smallest equivalent check: run build_onset on the same packets and compare its attack part."""
    benign = packets([(5000.5 + t, A, A_IP, 0xC0A88901) for t in range(20)])
    pks = {CAP: ATTACK, BCAP: benign}
    monkeypatch.setattr(build, "load_packets", lambda interim, cid: (pks[cid], {}))
    monkeypatch.setattr(build, "load_inventory", lambda: INV)
    monkeypatch.setattr(build, "by_id", lambda: {})
    monkeypatch.setattr(build, "STREAMS", tmp_path)
    monkeypatch.setattr(build, "MANIFEST", tmp_path / "m.json")
    cfg = P.load()
    sid = build.build_onset(cfg, BCAP, CAP, "recon", "dev_a")
    on = pd.read_parquet(tmp_path / f"{sid}.parquet")
    on = on[on["segment"] == "attack"].reset_index(drop=True)
    df, _ = build.attack_windows(cfg, INV, HOST, CAP, ATTACK, "recon", "recon__x__dev_a")
    cols = features_for(cfg) + ["n_pkts"]
    assert len(on) == len(df)
    np.testing.assert_allclose(on[cols].to_numpy(float), df[cols].to_numpy(float))
    np.testing.assert_allclose(on["t_abs"], df["t_abs"])


def attack_info(family, n, origin, last, split="train", n_windows=3000):
    return {"kind": "attack", "device_id": "dev_a", "family": family, "attack_id": f"{family}__c{n}__dev_a",
            "subtype": "sub", "capture_id": f"attacks/{split}/c{n}", "cic_split": split, "delay_origin_t": origin,
            "last_attacker_t": last, "n_attacker_packets": 30, "n_windows": n_windows, "file": f"streams/a{n}.parquet", "sha256": "x"}


def run_feature_tables(tmp_path, monkeypatch, sha=None, inv_sha=None, counted=("recon__c1__dev_a", "arp_spoofing__c2__dev_a"),
                       block=10, last=2500.0, stream_sha=None):
    streams = {"b_base": {"kind": "benign", "device_id": "dev_a", "source_captures": [BCAP], "n_windows": 5000},
               "b_prof": {"kind": "benign", "device_id": "dev_b", "source_captures": ["profiling/Active/Active"],
                          "n_windows": 4000},
               "b_tiny": {"kind": "benign", "device_id": "dev_c", "source_captures": ["attacks/test/B"], "n_windows": 12},
               "a1": attack_info("recon", 1, 1923.0, last), "a2": attack_info("arp_spoofing", 2, 0.0, 40.0, "test")}
    for sid, i in streams.items():
        i.update({"file": f"streams/{sid}.parquet", "sha256": "x", "protocol_sha256": P.sha256()})
    if stream_sha == "missing":
        del streams["a1"]["protocol_sha256"]
    elif stream_sha:
        streams["b_prof"]["protocol_sha256"] = stream_sha
    monkeypatch.setattr(handoff, "manifest", lambda: {"protocol_sha256": sha or P.sha256(), "streams": streams})
    (tmp_path / "attack_inventory.json").write_text(json.dumps({
        "protocol_sha256": inv_sha or P.sha256(), "attacks": [{"attack_id": i, "counts": True} for i in counted]
        + [{"attack_id": "recon__skipped__dev_a", "counts": False}]}), encoding="utf-8")
    monkeypatch.setattr(handoff, "HANDOFF", tmp_path)
    monkeypatch.setattr(handoff, "STAGE1", tmp_path)
    monkeypatch.setattr(run_length, "block_size", lambda: block)
    handoff.feature_tables(P.load())
    return pd.read_csv(tmp_path / "feature_tables_index.csv", keep_default_na=False), json.loads((tmp_path / "feature_tables_manifest.json").read_text())


def test_feature_tables_index_schema(tmp_path, monkeypatch):
    idx, man = run_feature_tables(tmp_path, monkeypatch)
    assert list(idx.columns) == handoff.FEATURE_TABLES_COLUMNS == [
        "stream_id", "kind", "device_id", "family", "attack_id", "subtype", "capture_id", "cic_split", "benign_part",
        "file", "sha256", "row_start", "row_end", "delay_origin_t", "last_attacker_t", "n_attacker_packets",
        "protocol_sha256"]
    fams = {i["id"] for i in P.load()["attack_set"]["non_flood"]}
    assert set(idx["kind"]) == {"benign", "attack"} and set(idx["cic_split"]) <= {"train", "test", "profiling"}
    assert set(idx["family"]) <= fams | {"benign"}
    att, ben = idx[idx["kind"] == "attack"], idx[idx["kind"] == "benign"]
    assert (att["family"] != "benign").all() and (att["attack_id"] != "").all()
    assert (ben["family"] == "benign").all() and (ben["attack_id"] == "").all()
    assert man["families_not_built"] == ["ramp_syn_flood", "ramp_mqtt_publish_flood"]
    assert man["attack_counts"] == {"recon": 1, "arp_spoofing": 1} and man["row_counts"]["recon"] == 578


def test_feature_tables_benign_fit_only(tmp_path, monkeypatch):
    idx, man = run_feature_tables(tmp_path, monkeypatch)
    ben = idx[idx["kind"] == "benign"].set_index("stream_id")
    assert "b_tiny" not in ben.index                       # less than one block in the fit part: no rows
    assert set(ben["benign_part"]) == {"fit"} and (ben["row_start"] == 0).all()
    assert man["benign_parts_included"] == ["fit"]
    # Benign_train 5,000 - 3,600 reserved = 1,400 windows = 140 blocks, fit 0.4 -> 56 blocks; profiling 4,000 -> 160
    assert ben["row_end"].to_dict() == {"b_base": 560, "b_prof": 1600}
    assert ben.loc["b_base", "row_end"] == run_length.split_blocks(1400, 10, P.load()["validity"]["benign_split"])[0].stop
    assert ben.loc["b_base", "row_end"] <= 1400 * 0.4       # never reaches ref/tune/audit or the ramp reserve


def test_feature_tables_attack_rows_from_origin(tmp_path, monkeypatch):
    idx, _ = run_feature_tables(tmp_path, monkeypatch)
    att = idx[idx["kind"] == "attack"].set_index("stream_id")
    assert att.loc["a1", ["row_start", "row_end"]].tolist() == [1923, 2501]
    assert att.loc["a2", ["row_start", "row_end"]].tolist() == [0, 41]
    assert int(att.loc["a1", "n_attacker_packets"]) == 30


def test_holdout_filter(tmp_path, monkeypatch):
    idx, _ = run_feature_tables(tmp_path, monkeypatch)
    n_benign = (idx["kind"] == "benign").sum()
    for fam in set(idx["family"]) - {"benign"}:
        kept = idx[idx["family"] != fam]
        assert fam not in set(kept["family"]) and (kept["kind"] == "benign").sum() == n_benign


def test_feature_tables_protocol_hash(tmp_path, monkeypatch):
    idx, man = run_feature_tables(tmp_path, monkeypatch)
    assert man["protocol_sha256"] == P.sha256() and set(idx["protocol_sha256"]) == {P.sha256()}
    with pytest.raises(SystemExit):
        run_feature_tables(tmp_path, monkeypatch, sha="stale")


def test_feature_tables_refuses_stale_stream_hash(tmp_path, monkeypatch):
    with pytest.raises(SystemExit, match="b_prof"):
        run_feature_tables(tmp_path, monkeypatch, stream_sha="stale")
    with pytest.raises(SystemExit, match="a1"):
        run_feature_tables(tmp_path, monkeypatch, stream_sha="missing")


def test_feature_tables_index_bytes(tmp_path, monkeypatch):
    _, man = run_feature_tables(tmp_path, monkeypatch)
    raw = (tmp_path / "feature_tables_index.csv").read_bytes()
    assert b"\r\n" not in raw and man["index_sha256"] == hashlib.sha256(raw).hexdigest()


def test_feature_tables_refuses_inconsistent_inputs(tmp_path, monkeypatch):
    with pytest.raises(SystemExit, match="attack_inventory.json is stale"):
        run_feature_tables(tmp_path, monkeypatch, inv_sha="stale")
    with pytest.raises(SystemExit, match="differ"):
        run_feature_tables(tmp_path, monkeypatch, counted=("recon__c1__dev_a",))
    with pytest.raises(SystemExit, match="differ"):
        run_feature_tables(tmp_path, monkeypatch, counted=("recon__c1__dev_a", "arp_spoofing__c2__dev_a", "recon__new__dev_a"))
    with pytest.raises(SystemExit, match="past the stream"):
        run_feature_tables(tmp_path, monkeypatch, last=3000.0)          # window 3000 + 1 > 3000 windows
    with pytest.raises(SystemExit, match="protocol says"):
        run_feature_tables(tmp_path, monkeypatch, block=5)


def test_attack_windows_ignore_out_of_range_frames():
    # an attacker frame stored late in the file but stamped before the first packet, and one after the last
    pk = np.concatenate([ATTACK[:-1], packets([(999.0, ATT, ATT_IP, A_IP), (1020.0, ATT, ATT_IP, A_IP)]), ATTACK[-1:]])
    df, info = build.attack_windows(P.load(), INV, HOST, CAP, pk, "recon", "recon__x__dev_a")
    assert len(df) == 13 and info == {"delay_origin_t": 5.0, "last_attacker_t": 8.0, "n_attacker_packets": 2}


def test_write_rejects_unsafe_stream_id(tmp_path, monkeypatch):
    monkeypatch.setattr(build, "STREAMS", tmp_path)
    cfg = P.load()
    df, _ = build.attack_windows(cfg, INV, HOST, CAP, ATTACK, "recon", "recon__x__dev_a")
    for bad in ("../evil", "a/b", "a..b", "", "a b"):
        with pytest.raises(ValueError, match="unsafe"):
            build._write(df, bad, {"streams": {}}, {}, features_for(cfg))
    m = {"streams": {}}
    build._write(df, "benign__dev_192_168_137_59__attacks~train~Benign_train__s0", m, {}, features_for(cfg))
    assert next(iter(m["streams"].values()))["protocol_sha256"] == P.sha256()


def test_build_attacks(tmp_path, monkeypatch):
    inv = {"protocol_sha256": P.sha256(), "attacks": [
        {"attack_id": "recon__x__dev_a", "family": "recon", "subtype": "Recon-Port_Scan", "capture_id": CAP,
         "split": "train", "device_id": "dev_a", "attacker_packets": 2, "counts": True}]}
    (tmp_path / "attack_inventory.json").write_text(json.dumps(inv), encoding="utf-8")
    monkeypatch.setattr(build, "STAGE1", tmp_path)
    monkeypatch.setattr(build, "STREAMS", tmp_path / "streams")
    monkeypatch.setattr(build, "MANIFEST", tmp_path / "m.json")
    monkeypatch.setattr(build, "load_inventory", lambda: INV)
    monkeypatch.setattr(build, "load_packets", lambda interim, cid: (ATTACK, {}))

    def save(streams, sha):
        (tmp_path / "m.json").write_text(json.dumps({"protocol_sha256": sha, "streams": streams}), encoding="utf-8")

    old = {"b": {"kind": "benign"}, "attack__gone": {"kind": "attack"}}
    save(old, "stale")
    with pytest.raises(SystemExit, match="stale"):
        build.build_attacks(P.load())
    save(old, P.sha256())
    build.build_attacks(P.load())
    m = json.loads((tmp_path / "m.json").read_text(encoding="utf-8"))
    assert set(m["streams"]) == {"b", "attack__recon__x__dev_a"}      # the attack that no longer counts is dropped
    e = m["streams"]["attack__recon__x__dev_a"]
    got = [e[k] for k in ("kind", "cic_split", "delay_origin_t", "last_attacker_t", "n_attacker_packets")]
    assert got == ["attack", "train", 5.0, 8.0, 2]
    inv["attacks"][0]["attacker_packets"] = 3
    (tmp_path / "attack_inventory.json").write_text(json.dumps(inv), encoding="utf-8")
    with pytest.raises(SystemExit, match="attacker packets"):
        build.build_attacks(P.load())
