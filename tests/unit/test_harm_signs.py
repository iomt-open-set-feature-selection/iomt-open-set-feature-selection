"""harm_points step 2 (signs H1-H3, harm point, family summary, run) on hand-made events and synthetic pcaps.

Every expected time is computed by hand from protocol/harm_rules.md and its clarifications. No real capture is read."""
import hashlib
import json
import subprocess

import dpkt
import numpy as np
import pandas as pd
import pytest

from iomt import protocol as P
from iomt.experiments import harm_points as H
from iomt.streams import build, captures
from iomt.streams.pcap_parse import parse_pcap
from iomt.validity import run_length_k as K

DEV_IP, BRK_IP, ATT_IP = 0x0A000002, 0x0A000001, 0x0A0000EE
DEV_MAC, BRK_MAC, ATT_MAC = 0xAA0000000002, 0xAA0000000001, 0xAA00000000EE
IPS = [DEV_IP]
T = 1_700_000_000            # an epoch time, so float rounding is as on the real captures


@pytest.fixture(autouse=True)
def no_dataset(tmp_path, monkeypatch):
    """A test that forgets to pass its own root finds no capture, not the dataset."""
    monkeypatch.setattr(captures, "DEFAULT_ROOT", str(tmp_path / "no_dataset"))


# ---- hand-made event rows ----

def row(ts, src=DEV_IP, dst=BRK_IP, smac=DEV_MAC, dmac=BRK_MAC, proto=6, sport=40000, dport=1883, seq=0, plen=0,
        mqtt=0, qos=0, pid=0):
    return (ts, 0, 0x0800, smac, dmac, 4, src, dst, proto, sport, dport, 0, 0, seq, plen, mqtt, qos, pid, 0, 0)


def events(*rows):
    ev = np.array(list(rows), dtype=H.EV_DTYPE)
    ev["file_order"] = np.arange(len(ev))
    return ev


def pub(ts, qos=0, pid=1, **kw):
    return row(ts, mqtt=H.PUBLISH, qos=qos, pid=pid, **kw)


def ack(ts, pid=1):
    return row(ts, src=BRK_IP, dst=DEV_IP, smac=BRK_MAC, dmac=DEV_MAC, sport=1883, dport=40000, mqtt=H.PUBACK, pid=pid)


def tcp(ts, seq, plen=10, **kw):
    return row(ts, seq=seq, plen=plen, **kw)


def from_attacker(ts, **kw):
    return row(ts, src=ATT_IP, dst=DEV_IP, smac=ATT_MAC, dmac=DEV_MAC, sport=5, dport=6, **kw)


def us(seconds):
    return int(round((T + seconds) * 1e6))


def ref(**kw):
    base = {"h1_n": 20, "h1_median_us": 1e6, "h2_n_blocks": 100, "h2_thr": 1, "h3_n": 20, "h3_p999_us": 999_000}
    return {**base, **kw}


def rel(sign):
    applies, t = sign
    return applies, None if t is None else (t - T * 10**6) / 1e6


def silent(*spans):
    return [[us(a), us(b)] for a, b in spans]


def gaps(*rows):
    """(ts0, ts1, kind) on the device's sending direction, or (ts0, ts1, kind, sip, sport, dip, dport)."""
    full = [(T + r[0], T + r[1], *(r[3:] or (DEV_IP, 40000, BRK_IP, 1883)), 1, r[2]) for r in rows]
    return np.array(full, dtype=H.GAP_DTYPE)


def run_h1(rows, start, end, silences=(), **kw):
    return rel(H.h1(events(*rows), IPS, ref(**kw), us(start), us(end), list(silences)))


def run_h2(rows, start, end, silences=(), **kw):
    return rel(H.h2(events(*rows), IPS, DEV_MAC, ref(**kw), us(start), us(end), list(silences)))


def run_h3(rows, start, end, silences=(), **kw):
    return rel(H.h3(events(*rows), IPS, ref(**kw), us(start), us(end), list(silences)))


def benign(rows, stop=100, silences=(), first=0):
    """The earliest record is at T; first is the time of the first record in the file, from T."""
    ev = events(*rows) if isinstance(rows, list) else rows
    return H.reference(ev, IPS, DEV_MAC, (T, T + stop), list(silences), T + first)


# ---- onset and end ----

def test_onset_is_the_1s_window_of_the_first_attacker_packet_counted_from_the_first_record():
    ev = events(tcp(T + 5.0, 1),                              # the device's own packet
                row(T + 7.0, src=DEV_IP, smac=ATT_MAC),       # attacker MAC with the device as IP source: outbound
                from_attacker(T + 40.5), from_attacker(T + 13.0),
                row(T + 50.0, src=ATT_IP, dst=0x0A000063, smac=ATT_MAC, dmac=0xAA0000000063),   # another device
                row(T + 60.0, src=BRK_IP, dst=DEV_IP, smac=BRK_MAC),                            # not the attacker
                row(T + 8.0, src=ATT_IP, dst=DEV_IP, smac=ATT_MAC, mqtt=H.PUBACK),              # a message row, no packet
                row(T + 70.0, src=ATT_IP, dst=DEV_IP, smac=ATT_MAC, mqtt=H.PUBACK))
    onset, end, n = H.onset_end(ev, IPS, DEV_MAC, [ATT_MAC], T + 0.25)
    assert (onset, end, n) == (us(12.25), us(40.5), 2)        # 13.0 - 0.25 = 12.75 -> window 12 -> 12.25


def test_attacker_arp_about_the_device_counts_and_no_attacker_packet_raises():
    arp = np.array([(T + 3.5, 0, 0x0806, ATT_MAC, 0xFFFFFFFFFFFF, 0, 0, 0, 0, 0, 0, BRK_IP, DEV_IP, 0, 0, 0, 0, 0, 0, 0)],
                   dtype=H.EV_DTYPE)
    assert H.onset_end(arp, IPS, DEV_MAC, [ATT_MAC], T) == (us(3), us(3.5), 1)
    with pytest.raises(ValueError, match="no attacker packet"):
        H.onset_end(events(tcp(T + 1, 1)), IPS, DEV_MAC, [ATT_MAC], T)


def test_times_are_rounded_to_the_microsecond_not_cut():
    """Some float seconds times 1e6 are just below the whole microsecond (1.000001 gives 1000000.9999999999)."""
    for base in (10**6, T * 10**6):
        want = list(range(base, base + 1000))
        assert H._us([k / 1e6 for k in want]).tolist() == want


def _b(x, n):
    return int(x).to_bytes(n, "big")


def frame(ts, payload=b"", seq=1, sport=40000, dport=9999, src=DEV_IP, dst=BRK_IP, smac=DEV_MAC, dmac=BRK_MAC,
          flags=dpkt.tcp.TH_ACK):
    t = dpkt.tcp.TCP(sport=sport, dport=dport, seq=seq, flags=flags, data=payload)
    ip = dpkt.ip.IP(src=_b(src, 4), dst=_b(dst, 4), p=dpkt.ip.IP_PROTO_TCP, data=t)
    ip.len = len(bytes(ip))
    return ts, bytes(dpkt.ethernet.Ethernet(src=_b(smac, 6), dst=_b(dmac, 6), type=dpkt.ethernet.ETH_TYPE_IP, data=ip))


def write(path, frames):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "wb") as f:
        w = dpkt.pcap.Writer(f, snaplen=65535)
        for ts, buf in frames:
            w.writepkt(buf, ts=ts)
    return path


@pytest.mark.parametrize("order,first,origin", [((0, 1, 2, 3, 4), 0.375, 12.0), ((1, 0, 2, 3, 4), 2.0, 11.0)])
def test_onset_matches_build_attack_windows(tmp_path, cfg, order, first, origin):
    """The windows start at the first record in the file, also when it is not the earliest one."""
    att = dict(src=ATT_IP, dst=DEV_IP, smac=ATT_MAC, dmac=DEV_MAC)
    other = dict(src=0x0A000063, dst=0x0A000064, smac=0xAA0000000063, dmac=0xAA0000000064)
    frames = [frame(T + 0.375, **other), frame(T + 2.0), frame(T + 13.125, **att), frame(T + 14.5, **att),
              frame(T + 20.0)]
    path = write(tmp_path / "a.pcap", [frames[i] for i in order])
    mac = "aa:00:00:00:00:02"
    inv = {"cap_ip_mac": {}, "attackers": ["aa:00:00:00:00:ee"]}
    host = {"device_id": "d", "mac": mac, "main_ip": "10.0.0.2"}
    pk, _ = parse_pcap(str(path))
    info = build.attack_windows(cfg, inv, host, "c", pk, "recon", "x")[1]
    st = {}
    ev = H.parse_events(path, IPS, [DEV_MAC], stats=st)
    onset, end, n = H.onset_end(ev, IPS, DEV_MAC, [ATT_MAC], st["t_first"])
    assert (st["t_first"], st["t_min"], st["t_max"]) == (T + first, T + 0.375, T + 20.0)   # not a device frame
    assert (onset - us(first)) / 1e6 == info["delay_origin_t"] == origin
    assert end == us(14.5) and n == info["n_attacker_packets"] == 2


def test_parse_gives_the_earliest_and_latest_time_and_the_silences_of_an_unsorted_capture(tmp_path):
    other = dict(src=0x0A000063, dst=0x0A000064, smac=0xAA0000000063, dmac=0xAA0000000064)
    times = [50, 700.000001, 0, 400, 100]          # the first record is not the earliest, the last is not the latest
    st = {}
    H.parse_events(write(tmp_path / "a.pcap", [frame(T + t, **other) for t in times]), IPS, [DEV_MAC], stats=st)
    assert (st["t_first"], st["t_min"], st["t_max"]) == (T + 50, T, T + 700.000001)
    assert st["silences"] == silent((400, 700.000001))     # 100 to 400 is 300 s: not more than 300 s
    st = {}
    H.parse_events(write(tmp_path / "e.pcap", []), IPS, [DEV_MAC], stats=st)
    assert (st["t_first"], st["t_min"], st["t_max"], st["silences"]) == (None, None, None, [])


def test_gap_rows_start_at_the_first_byte_that_is_not_framed(tmp_path):
    """A message that is incomplete at the end of the file or at a new SYN, or dropped at a restart: ts0 is its start."""
    syn = frame(T + 1, seq=999, dport=1883, flags=dpkt.tcp.TH_SYN)
    head = frame(T + 10, MSG[:4], seq=1000, dport=1883)
    more = frame(T + 11, MSG[4:5], seq=1004, dport=1883)
    new_syn = frame(T + 15, seq=5000, dport=1883, flags=dpkt.tcp.TH_SYN)
    whole = frame(T + 11, MSG, seq=2000, dport=1883)
    for frames, want in (([syn, head, more], [(1, T + 10, T + 10, 0)]),          # end of file
                         ([syn, head, new_syn], [(0, T + 10, T + 10, 4)]),       # given up at a SYN
                         ([syn, head, whole], [(0, T + 10, T + 11, 4)])):        # dropped at whole messages
        st = {}
        H.parse_events(write(tmp_path / "a.pcap", frames), IPS, [DEV_MAC], stats=st)
        g = st["gap_table"]
        assert list(zip(g["kind"].tolist(), g["ts0"].tolist(), g["ts1"].tolist(), g["nbytes"].tolist())) == want


def test_data_lost_after_a_syn_is_lost_from_the_syn_on(tmp_path):
    syn = frame(T + 1, seq=999, dport=1883, flags=dpkt.tcp.TH_SYN)
    st = {}
    H.parse_events(write(tmp_path / "a.pcap", [syn, frame(T + 9, b"\xc0\x00", seq=1010, dport=1883)]), IPS, [DEV_MAC],
                   stats=st)
    g = st["gap_table"]
    assert (g["kind"].tolist(), g["ts0"].tolist(), g["ts1"].tolist()) == ([0], [T + 1], [T + 9])


@pytest.mark.parametrize("old", [2, 3, 5])     # without t_first; without an incomplete gap row; without SYN on other ports
def test_a_cache_of_another_format_is_refused_and_parsed_again(tmp_path, old):
    pc = [("a", write(tmp_path / "a.pcap", [frame(T + 1)]), IPS, [DEV_MAC])]
    tags, out = {"protocol_sha256": "p", "git_sha": "g"}, tmp_path / "c"
    H.parse_all(pc, out, jobs=1, tags=tags)
    ev, meta = H.load_events(out, "a")
    assert meta["tags"]["cache_format"] == H.CACHE_FORMAT and meta["t_min"] == T + 1
    meta["tags"]["cache_format"] = old
    np.savez_compressed(H.cache_path(out, "a"), ev=ev, gaps=H.load_gaps(out, "a"), meta=np.array(json.dumps(meta)))
    with pytest.raises(ValueError, match="another format"):
        H.load_events(out, "a")
    assert H.parse_all(pc, out, jobs=1, tags=tags)["a"][0] == "parsed"


# ---- the benign reference ----

def test_no_reference_when_the_device_sent_no_ipv4_packet():
    arp = (T + 2, 0, 0x0806, DEV_MAC, 0xFFFFFFFFFFFF, 0, 0, 0, 0, 0, 0, DEV_IP, BRK_IP, 0, 0, 0, 0, 0, 0, 0)
    assert benign([ack(T + 1)]) is None
    assert benign([tcp(T + 1, 1, smac=ATT_MAC)]) is None
    assert benign([arp]) is None
    assert benign([row(T + 1, proto=17, plen=4)]) is not None


def test_median_is_the_ordinary_median_and_equal_times_count_once():
    times = [0, 1, 1, 1, 3, 6, 10]                               # distinct 0 1 3 6 10: gaps 1 2 3 4, median 2.5 s
    r = benign([pub(T + t) for t in times])
    assert (r["h1_n"], r["h1_median_us"]) == (5, 2.5e6)


def test_benign_gaps_over_3_medians_per_observed_hour():
    times = list(range(11)) + [13, 14, 24, 25]                   # gaps: 1 s twelve times, 3 (not over), 10 (over)
    r = benign([pub(T + t) for t in times], stop=7200)
    assert (r["h1_median_us"], r["h1_gaps_per_hour"]) == (1e6, 0.5)
    r = benign([pub(T + t) for t in times], stop=7600, silences=silent((100, 500)))     # 400 s not observed
    assert r["h1_gaps_per_hour"] == 0.5


@pytest.mark.parametrize("pause,rate", [((14, 399), 1.0), ((12.999999, 399), 0.0)])
def test_a_pause_after_3_medians_does_not_remove_a_benign_long_gap(pause, rate):
    """Median 1 s. The gap from 11 to 500 is long at 14; only a pause before that removes it from the rate."""
    r = benign([pub(T + t) for t in (*range(12), 500)], stop=3600 + pause[1] - pause[0], silences=silent(pause))
    assert (r["h1_median_us"], r["h1_gaps_per_hour"]) == (1e6, pytest.approx(rate, abs=1e-6))


def test_reference_leaves_out_gaps_delays_and_blocks_over_unobserved_time():
    rows = [pub(T + t) for t in (0, 1, 2, 500, 900)]             # gaps 1, 1, then 498 and 400 across silences
    r = benign(rows, stop=3600, silences=silent((2, 500), (500, 900)))
    assert (r["h1_n"], r["h1_median_us"], r["h1_gaps_per_hour"]) == (5, 1e6, 0.0)
    rows = [pub(T + 10, qos=1, pid=1), ack(T + 400, pid=1), pub(T + 500, qos=1, pid=2), ack(T + 501, pid=2)]
    r = benign(rows, stop=600, silences=silent((11, 399)))
    assert (r["h3_n"], r["h3_p999_us"]) == (1, 1e6)
    r = benign(tcp_blocks(101, {60: 4}), stop=1010, silences=silent((502, 803)))        # blocks 50 to 80 overlap it
    assert (r["h2_n_blocks"], r["h2_thr"]) == (70, 1)


def tcp_blocks(n, extra=()):
    """One data segment in each of n blocks; extra = {block: retransmissions of that segment}."""
    rows = []
    for k in range(n):
        rows.append(tcp(T + 10 * k + 1, seq=1000 + k))
        rows += [tcp(T + 10 * k + 2, seq=1000 + k)] * dict(extra).get(k, 0)
    return events(*rows)


@pytest.mark.parametrize("n,thr", [(1000, 5), (100, 9)])
def test_h2_threshold_is_the_nearest_rank_percentile(n, thr):
    """Rank ceil(0.999 n): 999 of 1000 (the second largest), 100 of 100 (the largest). The capture is twice as long as
    its TCP blocks: the empty blocks are not in the percentile (with them, 1000 blocks would give the floor, 1)."""
    r = benign(tcp_blocks(n, {5: 5, 7: 9}), stop=20 * n)
    assert (r["h2_n_blocks"], r["h2_thr"]) == (n, thr)


def test_h2_threshold_floor_is_1_and_blocks_are_full_blocks_with_a_segment():
    r = benign(tcp_blocks(99), stop=5000)                        # 500 blocks in time, 99 with a segment
    assert (r["h2_n_blocks"], r["h2_thr"]) == (99, 1)
    ev = tcp_blocks(101, {100: 7})
    r = benign(ev, stop=1009.9)                                  # block 100 ends at 1010: partial, left out
    assert (r["h2_n_blocks"], r["h2_thr"]) == (100, 1)
    r = benign(ev, stop=1010)                                    # ends at the capture's end: full
    assert (r["h2_n_blocks"], r["h2_thr"]) == (101, 7)


def test_h2_reference_blocks_start_at_the_first_record_of_the_file_not_at_the_earliest():
    ev = [tcp(T + 8, 1), tcp(T + 12, 1), tcp(T + 19, 1)]         # from T: 0 and 2 retransmissions; from T + 8: 1 and 1
    for first, thr in ((0, 2), (8, 1)):
        r = benign(ev, first=first)
        assert (r["h2_n_blocks"], r["h2_thr"]) == (2, thr)
    assert benign(ev, stop=27.9, first=8)["h2_n_blocks"] == 1                     # [18, 28) is not full
    assert benign(ev, silences=silent((20, 400)), first=8)["h2_n_blocks"] == 1    # [18, 28) was not observed
    assert benign([tcp(T + 1, 5)], first=8)["h2_n_blocks"] == 0                   # before the first record: in no block
    r = benign([tcp(T + 1, 5), tcp(T + 2, 5), *ev], first=8)
    assert (r["h2_n_blocks"], r["h2_thr"]) == (2, 1)


def test_the_observed_hours_start_at_the_earliest_record():
    rows = [pub(T + t) for t in (*range(11), 13, 14, 24, 25)]     # one long gap
    assert benign(rows, stop=7200, first=3600)["h1_gaps_per_hour"] == 0.5


def test_a_tcp_block_needs_a_device_tcp_segment_with_payload():
    ev = [tcp(T + 1, 1, plen=0),                                 # a bare ACK
          pub(T + 11),                                           # a message row
          tcp(T + 21, 2, smac=ATT_MAC),                          # not the device's MAC
          row(T + 31, proto=17, plen=4),                         # UDP
          row(T + 41, sport=0, dport=0, plen=8)]                 # a non-first fragment: no port
    assert benign(ev)["h2_n_blocks"] == 0
    assert benign(ev + [tcp(T + 51, 3)])["h2_n_blocks"] == 1


def replies(n, delays={}):
    rows = []
    for i in range(n):
        rows += [pub(T + 2 * i, qos=1, pid=i + 1), ack(T + 2 * i + delays.get(i, 0.01), pid=i + 1)]
    return rows


@pytest.mark.parametrize("n,p999", [(1000, 500_000), (100, 900_000)])
def test_h3_reference_is_the_nearest_rank_of_the_delays(n, p999):
    r = benign(replies(n, {3: 0.5, 4: 0.9}), stop=2 * n)
    assert (r["h3_n"], r["h3_p999_us"]) == (n, p999)


def test_h3_counts_matched_delays_and_needs_20():
    rows = replies(19) + [pub(T + 60 + i, qos=1, pid=100 + i) for i in range(10)] + [pub(T + 80, qos=0)]
    r = benign(rows)
    assert (r["h1_n"], r["h3_n"]) == (30, 19)                    # 29 QoS 1 messages, 19 of them answered
    slow = [pub(T + 10, qos=1), ack(T + 12)]
    assert run_h3(slow, 0, 100, h3_n=19) == (False, None)
    assert run_h3(slow, 0, 100, h3_n=20) == (True, 12.0)
    assert benign([pub(T + 1, qos=1)])["h3_p999_us"] is None


# ---- which PUBLISH messages count ----

def test_h1_and_h3_read_what_the_device_sends_to_port_1883_by_source_ip():
    ev = events(pub(T + 1), pub(T + 2, smac=ATT_MAC),            # the copy the attacker forwards counts
                pub(T + 3, sport=1883, dport=40000),             # a broker's own publish to a client
                pub(T + 4, dport=8883), pub(T + 5, src=BRK_IP))
    assert H.publishes(ev, IPS)["ts"].tolist() == [T + 1, T + 2]


def test_a_broker_target_has_only_h2():
    rows = []
    for k in range(120):
        t = T + 10 * k + 1
        rows += [tcp(t, 1000 + k, sport=1883, dport=40000), pub(t, qos=1, pid=k + 1, sport=1883, dport=40000),
                 ack(t + 0.5, pid=k + 1)]
    r = benign(rows, stop=1200)
    assert (r["h1_n"], r["h3_n"], r["h2_n_blocks"]) == (0, 0, 120)
    ev = events(*rows)
    assert H.h1(ev, IPS, r, us(0), us(100), []) == (False, None)
    assert H.h3(ev, IPS, r, us(0), us(100), []) == (False, None)
    assert H.h2(ev, IPS, DEV_MAC, r, us(0), us(100), [])[0]


def test_port_8883_gives_no_h1_and_no_h3(tmp_path):
    msg = b"\x32\x07\x00\x01t\x00\x01xy"                                     # QoS 1 PUBLISH
    for port, n in ((1883, 25), (8883, 0)):
        frames = [frame(T + i, msg, seq=1000 + i * len(msg), dport=port) for i in range(25)]
        path = write(tmp_path / f"{port}.pcap", frames)
        ev = H.parse_events(path, IPS, [DEV_MAC])
        r = benign(ev, stop=24)
        assert (r["h1_n"], r["h3_n"], int((ev["mqtt_type"] > 0).sum())) == (n, 0, n)      # 8883 is not framed at all


# ---- PUBACK ----

def delays(*rows):
    t, d = H.puback_delays(events(*rows), IPS)
    return [(round(a - T, 6), round(b, 6)) for a, b in zip(t, d)]


def test_a_puback_answers_only_the_latest_earlier_publish_with_its_identifier():
    rows = [pub(T + 1, qos=1, pid=1), pub(T + 5, qos=1, pid=1), ack(T + 6, pid=1), ack(T + 9, pid=1)]
    assert delays(*rows) == [(5.0, 1.0)]                          # the first one is unmatched; the second ACK is spare
    rows = [ack(T + 0.5, pid=1), pub(T + 1, qos=1, pid=1), ack(T + 2, pid=1), pub(T + 3, qos=1, pid=2), ack(T + 7, pid=2)]
    assert delays(*rows) == [(1.0, 1.0), (3.0, 4.0)]


def test_a_puback_at_the_publish_time_counts():
    assert delays(pub(T + 1, qos=1), ack(T + 1)) == [(1.0, 0.0)]


def test_a_forwarded_publish_is_matched():
    assert delays(pub(T + 1, qos=1, smac=ATT_MAC), ack(T + 3)) == [(1.0, 2.0)]


@pytest.mark.parametrize("other", [{"dst": DEV_IP + 1}, {"src": BRK_IP + 1}, {"dport": 40001}, {"sport": 1884}],
                         ids=["device-ip", "broker-ip", "device-port", "broker-port"])
def test_a_puback_answers_only_on_the_same_connection(other):
    answer = dict(src=BRK_IP, dst=DEV_IP, smac=BRK_MAC, dmac=DEV_MAC, sport=1883, dport=40000, mqtt=H.PUBACK, pid=1)
    for change, n in (({}, 1), (other, 0)):
        ev = events(pub(T + 1, qos=1), row(T + 2, **{**answer, **change}))
        assert len(H.puback_delays(ev, [DEV_IP, DEV_IP + 1])[0]) == n


@pytest.mark.parametrize("other", [{"src": DEV_IP + 1}, {"dst": BRK_IP + 1}, {"sport": 40001}, {"dport": 1884}],
                         ids=["source-ip", "destination-ip", "source-port", "destination-port"])
def test_a_retransmission_repeats_a_segment_of_the_same_4_tuple(other):
    for change, n in (({}, 1), (other, 0)):
        ev = events(tcp(T + 1, 1000), tcp(T + 2, 1000, **change))
        assert H.retransmissions(ev, [DEV_IP, DEV_IP + 1], DEV_MAC).sum() == n


# ---- H1 ----

def test_h1_needs_20_reference_publishes():
    rows = [pub(T + 0.0)]
    assert run_h1(rows, 0, 100, h1_n=19) == (False, None)
    assert run_h1(rows, 0, 100, h1_n=20) == (True, 3.0)
    assert run_h1(rows, 0, 100, h1_median_us=None) == (False, None)


def test_h1_gap_of_exactly_3_medians_is_not_harm():
    """Median 0.1 s: in float seconds a 0.3 s gap at this epoch is not exactly 3 x 0.1."""
    base = [pub(T + 10.0), pub(T + 10.3)]
    assert run_h1(base, 10, 10.6, h1_median_us=1e5) == (True, None)          # open gap of exactly 0.3 too
    assert run_h1([pub(T + 10.0), pub(T + 10.300001)], 10, 10.5, h1_median_us=1e5) == (True, 10.3)


def test_h1_open_gap_and_harm_time_after_the_end():
    rows = [pub(T + 10), pub(T + 11)]
    assert run_h1(rows, 10, 14) == (True, None)                               # gap 3 to the end
    assert run_h1(rows, 10, 14.5) == (True, 14.0)
    assert run_h1(rows, 10, 13.5) == (True, None)                             # harm time 14 would be after the end
    assert run_h1(rows + [pub(T + 30)], 10, 13.5) == (True, None)             # the closing PUBLISH is after the end


@pytest.mark.parametrize("onset,want", [(13.5, None), (13.0, 13.0), (12.0, 13.0)])
def test_h1_gap_from_before_the_onset_counts_by_its_harm_time(onset, want):
    assert run_h1([pub(T + 10), pub(T + 20)], onset, 20) == (True, want)


def test_h1_takes_the_earliest_gap_that_counts():
    rows = [pub(T + t) for t in (0, 10, 11, 20, 21, 40)]                      # harm times 3, 14, 24
    assert run_h1(rows[::-1], 12, 40) == (True, 14.0)


def test_h1_applies_only_with_a_publish_from_3_medians_before_the_onset_to_the_end():
    assert run_h1([pub(T + 7)], 10, 20) == (True, 10.0)
    assert run_h1([pub(T + 6.999999)], 10, 20) == (False, None)
    assert run_h1([pub(T + 20)], 10, 20) == (True, None)
    assert run_h1([pub(T + 20.000001)], 10, 20) == (False, None)
    assert run_h1([], 10, 20) == (False, None)


def test_h1_gap_starts_only_at_a_publish():
    assert run_h1([pub(T + 19)], 10, 20) == (True, None)                      # silent from the onset to 19: no gap


def test_h1_forwarded_publish_closes_the_gap():
    rows = [pub(T + 10), pub(T + 12, smac=ATT_MAC), pub(T + 14.5)]
    assert run_h1(rows, 10, 14.5) == (True, None)


def test_h1_gap_over_unobserved_time_does_not_count():
    rows = [pub(T + 10), pub(T + 400), pub(T + 410)]
    assert run_h1(rows, 10, 410, silent((11, 399))) == (True, 403.0)          # only the gap from 400 counts
    assert run_h1(rows[:1], 10, 500, silent((11, 399))) == (True, None)       # the open gap as well


@pytest.mark.parametrize("pause,want", [((13, 399), 13.0), ((12.999999, 399), None)])
def test_h1_a_pause_after_the_harm_time_does_not_remove_the_harm_point(pause, want):
    """PUBLISH at 10, median 1 s: harm time 13. Only 10 to 13 must be observed."""
    assert run_h1([pub(T + 10), pub(T + 400)], 10, 400, silent(pause)) == (True, want)


MSG = b"\x30\x05\x00\x01txy"                                  # a QoS 0 PUBLISH, 7 bytes
ASK = b"\x32\x07\x00\x01t\x00\x01xy"                           # a QoS 1 PUBLISH with identifier 1, 9 bytes
PING = b"\xc0\x00"
CONNECT = b"\x10\x0e\x00\x04MQTT\x04\x02\x00\x3c\x00\x02ab"
SUBSCRIBE = b"\x82\x06\x00\x01\x00\x01a\x00"
SYN = dpkt.tcp.TH_SYN


def mq(t, payload=b"", seq=1007, **kw):
    """A segment to port 1883; seq 1007 follows the PUBLISH MSG sent at 1000."""
    return frame(T + t, payload, seq=seq, **{"dport": 1883, **kw})


def parsed(tmp_path, frames, ips=IPS):
    return H.parse_events(write(tmp_path / "a.pcap", sorted(frames, key=lambda f: f[0])), ips, [DEV_MAC])


P2 = b"\x30\x07\x00\x01txx\xc0\x00"                             # a PUBLISH that ends with the bytes of a PINGREQ


def h1_gap(tmp_path, *extra, ips=IPS):
    """SYN, a PUBLISH at 10, then extra. Median 1 s, onset 10, end 30: the harm time is 13."""
    ev = parsed(tmp_path, [mq(1, seq=999, flags=SYN), mq(10, MSG, seq=1000), *extra], [DEV_IP, DEV_IP + 1])
    return rel(H.h1(ev, ips, ref(), us(10), us(30), []))


@pytest.mark.parametrize("extra", [
    (),
    (mq(11, PING),), (mq(11, CONNECT),), (mq(11, SUBSCRIBE),),
    (mq(11, PING), mq(11.5, SUBSCRIBE, seq=1009), mq(12, CONNECT + PING, seq=1017)),
    (mq(11, MSG, seq=1000),),                                     # the PUBLISH again: a repeat
    (mq(11, seq=1006),),                                          # a TCP keep-alive
    (mq(11),),                                                    # a bare ACK
    (mq(11, seq=1006), mq(11.5, PING)),                           # data after a keep-alive
    (mq(11, flags=dpkt.tcp.TH_FIN | dpkt.tcp.TH_ACK), mq(11.5, seq=1008)),     # the FIN takes one number
    (mq(11, PING), mq(11.5, PING + PING)),                        # sent again together with more
    (mq(11, seq=1006), mq(11.2, seq=1006), mq(11.5, PING)),       # two keep-alives
    (mq(13.5), mq(20, PING, seq=2000)),                           # bytes lost, all of them after the harm time
    (mq(13.000001, b"zz"),),                                      # unframed data after the harm time
    (mq(11, seq=4999, flags=SYN), mq(11.5, PING, seq=5000)),      # a new connection on the same port
    (mq(11, seq=4999, sport=40001, flags=SYN), mq(11.5, PING, seq=5000, sport=40001)),
    (mq(2, b"zz", sport=40001),),                                 # an old dead connection
    (mq(11, b"zz", dport=8883),), (mq(11, b"zz", src=ATT_IP),), (frame(T + 11, b"zz", src=BRK_IP, sport=1883),),
    (mq(11, seq=1000),),                                          # an old bare ACK
    (mq(11, flags=dpkt.tcp.TH_FIN | dpkt.tcp.TH_ACK), mq(11.5, flags=dpkt.tcp.TH_FIN | dpkt.tcp.TH_ACK),
     mq(12, seq=1008)),                                           # the FIN sent again
    (mq(13.5, seq=1006), mq(20, PING, seq=2000)),                 # a keep-alive: nothing was sent before it
    (mq(13.5, b"\x00", seq=1006),),                               # the same with one old byte: it ends at the next number
    (mq(11, PING), mq(11.2, PING, seq=1009), mq(13.5, PING + PING)),      # old data in one segment, after the harm time
])
def test_h1_harm_stands_if_no_publish_can_be_hidden(tmp_path, extra):
    assert h1_gap(tmp_path, *extra) == (True, 13.0)


@pytest.mark.parametrize("extra", [
    (mq(11, PING, seq=1008),),                                    # 1 byte missing
    (mq(11, PING, seq=1000 + (1 << 20)), mq(11.5, PING, seq=1009)),    # a stray far ahead hides no later loss
    (mq(11, seq=99, flags=SYN), mq(11.5, PING, seq=200)),         # bytes lost after a SYN with a lower number
    (mq(12.5), mq(20, PING, seq=2000)),                           # bytes lost somewhere between 12.5 and 20
    (mq(11, b"zz"),), (mq(13, b"zz"),),                           # data that is no message, up to the harm time
    (mq(11, MSG[:4]),),                                           # a PUBLISH that is never complete
    (mq(11, PING + MSG[:4]),),
    (mq(11, PING, seq=5000),),                                    # the same port again, its SYN not captured
    (mq(11, PING, seq=5000, sport=40001),),                       # a connection first seen without its SYN
    (mq(2, b"zz", sport=40001), mq(11, b"zz", seq=3, sport=40001)),
    (mq(10, P2[:7]), mq(11, P2[7:], seq=1014)),                   # the end of a PUBLISH reads as a PINGREQ
    (mq(11, seq=999, flags=SYN),),                                # the SYN again after data
    (mq(13.5, seq=1000), mq(20, PING, seq=2000)),                 # an old ACK says nothing about later bytes
    (mq(20, PING, seq=5000, sport=40001),),                       # first seen after the harm time, without its SYN
    (mq(2, seq=999, sport=40001, flags=SYN), mq(11, b"z" * 7, seq=1000, sport=40001)),   # numbers of another connection:
    (mq(2, seq=999, dst=BRK_IP + 9, flags=SYN), mq(11, b"z" * 7, seq=1000, dst=BRK_IP + 9)),   # no repeat
    (mq(11, b"zz", seq=1000),),                                   # the number of the PUBLISH, other length
    (mq(11, PING, seq=1002),),                                    # an old segment that arrives late, a valid message
    (mq(11, PING), mq(11.2, PING, seq=1009), mq(11.5, PING + PING)),      # the same, up to the next number
    (mq(11, b"\x00", seq=1006),),                                 # a keep-alive with one old byte is no message
])
def test_h1_is_not_assessable_if_a_publish_can_be_hidden_before_the_harm_time(tmp_path, extra):
    assert h1_gap(tmp_path, *extra) == (False, None)


@pytest.mark.parametrize("last,want", [
    (mq(11.5, PING, seq=2), (True, 13.0)),                        # the next segment
    (mq(11.5, PING, seq=(1 << 32) - 2), (True, 13.0)),            # sent again with the same boundaries
    (mq(11.5, PING + PING, seq=(1 << 32) - 2), (False, None)),    # both in one segment
], ids=["next", "same-boundaries", "other-boundaries"])
def test_h1_old_data_with_other_boundaries_counts_as_missing_data_across_the_sequence_wrap(tmp_path, last, want):
    """The PINGREQ at 11 has the last two sequence numbers, the one at 11.2 the first two."""
    start = (1 << 32) - 9
    assert h1_of(tmp_path, [mq(1, seq=start - 1, flags=SYN), mq(10, MSG, seq=start), mq(11, PING, seq=start + 7),
                            mq(11.2, PING, seq=0), last]) == want


OTHER_ISN = 500                     # a SYN number of another connection on the same port, near the old numbers


def syn(t, seq=999, **kw):
    return mq(t, seq=seq, flags=SYN, **kw)


@pytest.mark.parametrize("frames,want", [
    ([syn(1), mq(10, MSG, seq=1007), syn(11)], (False, None)),
    ([mq(10, MSG, seq=1000), syn(11)], (False, None)),             # data from ISN + 1, the first SYN not captured
    ([mq(10, MSG, seq=1007), syn(11), syn(12)], (False, None)),    # no SYN before the data, two after it
    ([syn(1), mq(10, MSG, seq=1007), syn(10.5, OTHER_ISN), syn(11)], (False, None)),    # another connection between
    ([syn(1), mq(10, MSG, seq=1007), syn(11, OTHER_ISN)], (True, 13.0)),              # a new number
    ([mq(10, MSG, seq=1007), syn(11)], (True, 13.0)),                   # one SYN, data that does not start at ISN + 1
    ([syn(1), mq(10, MSG, seq=1000), syn(11, sport=40001), syn(11.5, sport=40001)], (True, 13.0)),    # no data yet
    ([syn(1), mq(10, MSG, seq=1000), syn(11, OTHER_ISN), syn(11.5, OTHER_ISN)], (True, 13.0)),    # nor on a reused port
    ([syn(1), mq(10, MSG, seq=1007), syn(14)], (True, 13.0)),                         # after the harm time
    # the data at 9 can be from the connection before; the PUBLISH at 10 is on another port
    ([syn(1), mq(2, MSG, seq=1000), syn(8, OTHER_ISN), mq(9, MSG, seq=1000), syn(9.5, sport=40001),
      mq(10, MSG, seq=1000, sport=40001), syn(11, OTHER_ISN)], (False, None)),
    ([syn(1), mq(2, MSG, seq=1000), syn(8, OTHER_ISN), syn(9.5, sport=40001),
      mq(10, MSG, seq=1000, sport=40001), syn(11, OTHER_ISN)], (True, 13.0)),         # the same without that data
    ([syn(1), mq(2, MSG, seq=1000), syn(8, OTHER_ISN), mq(9, MSG, seq=1002), syn(9.5, sport=40001),
      mq(10, MSG, seq=1000, sport=40001), syn(11, 1001)], (False, None)),             # that data starts at ISN + 1
], ids=["again-after-data", "first-syn-not-captured", "both-syns-after-data", "other-connection-between",
        "new-number", "one-syn-after-data", "again-before-data", "reused-port-again-before-data", "again-after-the-harm-time",
        "again-after-stale-data", "again-without-stale-data", "stale-data-from-isn-plus-1"])
def test_h1_a_syn_that_comes_again_after_data_counts_as_missing_data(tmp_path, frames, want):
    assert h1_of(tmp_path, frames) == want


def test_h1_data_after_a_new_syn_is_no_repeat_of_the_data_before_it(tmp_path):
    """The SYN at 4 starts a new connection. Its first data has the number and the length of the PINGREQ at 3 and is no
    message. The PUBLISH at 10 is on another port."""
    frames = [syn(1), mq(2, MSG, seq=1000), mq(3, PING), syn(4, 1006), syn(5, sport=40001),
              mq(10, MSG, seq=1000, sport=40001)]
    assert h1_of(tmp_path, frames) == (True, 13.0)
    assert h1_of(tmp_path, [*frames, mq(11, b"zz")]) == (False, None)


def test_h1_is_not_assessable_if_the_earliest_gap_fails_even_if_a_later_one_passes(tmp_path):
    frames = [mq(1, seq=999, flags=SYN), mq(10, MSG, seq=1000), mq(20, MSG, seq=1009), mq(21, MSG, seq=1016),
              mq(40, MSG, seq=1023)]                                   # harm times 13, 24
    for first, want in ((PING, (True, 13.0)), (b"zz", (False, None))):
        ev = parsed(tmp_path, [*frames, mq(11, first)])
        assert rel(H.h1(ev, IPS, ref(), us(10), us(40), [])) == want


def test_h3_is_not_assessable_if_the_earliest_slow_puback_fails_even_if_a_later_one_passes(tmp_path):
    second = b"\x32\x07\x00\x01t\x00\x02xy"                         # identifier 2
    frames = [mq(1, seq=999, flags=SYN), mq(10, ASK, seq=1000), mq(20, second, seq=1011), puback_frame(22, 2, seq=5004)]
    for first, want in ((PING, (True, 12.0)), (b"zz", (False, None))):
        ev = parsed(tmp_path, [*frames, mq(11, first, seq=1009), puback_frame(12, 1)])
        assert rel(H.h3(ev, IPS, ref(), us(5), us(30), [])) == want
    ev = parsed(tmp_path, [*frames, mq(11, b"zz", seq=1009)])            # the later one alone passes
    assert rel(H.h3(ev, IPS, ref(), us(15), us(30), [])) == (True, 22.0)


def test_hidden_data_is_looked_for_on_every_device_address(tmp_path):
    second = mq(11, b"zz", src=DEV_IP + 1)
    assert h1_gap(tmp_path, second) == (True, 13.0)
    assert h1_gap(tmp_path, second, ips=[DEV_IP, DEV_IP + 1]) == (False, None)


def test_h1_hidden_data_before_the_first_publish_and_in_a_gap_before_the_onset(tmp_path):
    syn = mq(1, seq=999, flags=SYN)
    # onset 10, the first PUBLISH at 15: one hidden from 3 s before the onset on gives a harm time that counts
    for t, want in ((6.999999, (True, 18.0)), (7, (False, None)), (9, (False, None)), (12, (False, None))):
        ev = parsed(tmp_path, [syn, mq(t, b"\xc0", seq=1000), mq(15, MSG, seq=1001)])
        assert rel(H.h1(ev, IPS, ref(), us(10), us(30), [])) == want
    for extra, want in (([], (True, 23.0)), ([mq(15, b"zz")], (False, None))):    # harm time 13 is before the onset
        ev = parsed(tmp_path, [syn, mq(10, MSG, seq=1000), *extra, mq(20, MSG, seq=1007 + 2 * len(extra))])
        assert rel(H.h1(ev, IPS, ref(), us(18), us(30), [])) == want


def h1_of(tmp_path, frames, onset=10, end=30, silences=()):
    return rel(H.h1(parsed(tmp_path, frames), IPS, ref(), us(onset), us(end), list(silences)))


def test_h1_a_gap_over_a_silence_is_still_checked_for_a_hidden_publish(tmp_path):
    """The gap from 10 to 410 does not count. A PUBLISH hidden at 400 would start a gap that does."""
    for at400, want in ((PING, (True, 413.0)), (b"zz", (False, None))):
        frames = [mq(1, seq=999, flags=SYN), mq(10, MSG, seq=1000), mq(400, at400), mq(410, MSG, seq=1009)]
        assert h1_of(tmp_path, frames, end=420, silences=silent((11, 399))) == want


def test_bytes_lost_in_front_of_a_publish_are_not_after_it(tmp_path):
    assert h1_of(tmp_path, [mq(1, seq=999, flags=SYN), mq(10, MSG, seq=1100)]) == (True, 13.0)


@pytest.mark.parametrize("second,want", [(9, 12.0), (10, 13.0)])
def test_a_gap_that_ends_by_the_onset_needs_no_check(tmp_path, second, want):
    frames = [mq(1, seq=999, flags=SYN), mq(2, MSG, seq=1000), mq(5, b"zz"), mq(second, MSG, seq=1009)]
    assert h1_of(tmp_path, frames) == (True, want)


def test_a_benign_gap_that_may_hide_a_publish_is_not_in_the_rate():
    rows = [pub(T + t) for t in (*range(11), *range(20, 31), 40)]         # long gaps 10 to 20 and 30 to 40
    assert benign(rows, stop=3600)["h1_gaps_per_hour"] == 2.0
    assert benign([*rows, tcp(T + 12, 1)], stop=3600)["h1_gaps_per_hour"] == 1.0


def test_a_benign_gap_with_old_data_with_other_boundaries_is_not_in_the_rate(tmp_path):
    """A PUBLISH each second from 1 to 11 and from 21 to 31: one long gap, in one hour."""
    frames = [syn(0), *(mq(1 + i, MSG, seq=1000 + 7 * i) for i in range(11)), mq(12, PING, seq=1077),
              mq(12.2, PING, seq=1079), *(mq(21 + i, MSG, seq=1081 + 7 * i) for i in range(11))]
    for extra, rate in (([], 1.0), ([mq(12.5, PING + PING, seq=1077)], 0.0)):
        assert benign(parsed(tmp_path, [*frames, *extra]), stop=3600)["h1_gaps_per_hour"] == rate


@pytest.mark.parametrize("syn", [True, False], ids=["syn-seen", "first-syn-not-seen"])
def test_a_new_connection_that_reuses_the_numbers_gives_no_h1_harm(tmp_path, syn):
    """25 publishes up to 10, then the same port and the same first number, a publish each second: no harm is true. The new
    ones have the numbers of old ones."""
    frames = [*([mq(1, seq=999, flags=SYN)] if syn else []), *(mq(10 - 0.2 * (24 - i), MSG, seq=1000 + 7 * i)
                                                             for i in range(25)),
              mq(10.5, seq=999, flags=SYN), *(mq(11 + i, MSG, seq=1000 + 7 * i) for i in range(19))]
    assert h1_of(tmp_path, frames) == (False, None)


@pytest.mark.parametrize("late", [mq(12, MSG, seq=1000), mq(12, MSG + MSG, seq=1000)], ids=["exact", "other-boundaries"])
def test_old_data_after_a_new_syn_is_no_publish(tmp_path, late):
    """Publishes at 2, 3 and 10, then silence: the harm time is 13. An old segment at 12 would hide it."""
    frames = [mq(1, seq=999, flags=SYN), mq(2, MSG, seq=1000), mq(3, MSG, seq=1007),
              mq(8, seq=99, flags=SYN), mq(10, MSG, seq=100), late]
    ev = parsed(tmp_path, frames)
    assert H.publishes(ev, IPS)["ts"].tolist() == [T + 2, T + 3, T + 10]
    assert rel(H.h1(ev, IPS, ref(), us(10), us(30), [])) == (False, None)


def test_a_new_stream_whose_numbers_overlap_the_old_ones_is_framed(tmp_path):
    frames = [mq(1, seq=999, flags=SYN), mq(2, MSG, seq=1000), mq(3, MSG, seq=1007),
              mq(8, seq=1009, flags=SYN), mq(10, MSG, seq=1010), mq(11, MSG, seq=1017)]
    ev = parsed(tmp_path, frames)
    assert H.publishes(ev, IPS)["ts"].tolist() == [T + 2, T + 3, T + 10, T + 11]
    assert rel(H.h1(ev, IPS, ref(), us(10), us(30), [])) == (True, 14.0)


def test_no_whole_message_mark_while_a_message_is_half_built_but_for_a_repeat(tmp_path):
    ev = parsed(tmp_path, [mq(1, seq=999, flags=SYN), mq(2, MSG, seq=1000), mq(3, PING), mq(4, MSG[:4], seq=1009),
                           mq(5, PING), mq(6, PING, seq=1013)])
    seg = ev[(ev["mqtt_type"] == 0) & (ev["payload_len"] == 2)]
    assert [bool(m & H.WHOLE_OTHER) for m in seg["mark"]] == [True, True, False]


def puback_frame(t, *pids, seq=5000):
    return frame(T + t, b"".join(b"\x40\x02" + _b(p, 2) for p in pids), seq=seq, sport=1883, dport=40000, src=BRK_IP,
                 dst=DEV_IP, smac=BRK_MAC, dmac=DEV_MAC)


def h3_slow(tmp_path, *extra):
    """A QoS 1 PUBLISH at 10, its PUBACK at 12: slow (reference 0.999 s). Onset 5, end 30."""
    ev = parsed(tmp_path, [mq(1, seq=999, flags=SYN), mq(10, ASK, seq=1000), puback_frame(12, 1), *extra])
    return rel(H.h3(ev, IPS, ref(), us(5), us(30), []))


@pytest.mark.parametrize("extra", [
    (), (mq(11, PING, seq=1009),), (mq(13, b"zz", seq=1009),),
    (puback_frame(4, 9, seq=4996),), (puback_frame(13, 9, seq=5004),),        # spare, outside onset..result
])
def test_h3_harm_stands_if_every_puback_has_its_publish(tmp_path, extra):
    assert h3_slow(tmp_path, *extra) == (True, 12.0)


@pytest.mark.parametrize("extra", [
    (mq(11, b"zz", seq=1009),),                                   # unframed data between PUBLISH and PUBACK
    (mq(11, PING, seq=1009), mq(11.2, PING, seq=1011), mq(11.5, PING + PING, seq=1009)),      # old data, other boundaries
    (mq(11.5, PING, seq=1018),),                                  # a lost PUBLISH may have used identifier 1 again
    (puback_frame(11, 9, seq=4996),),                             # a PUBACK without a framed PUBLISH
    (puback_frame(5, 9, seq=4996),),                              # the same exactly at the onset
    (puback_frame(12, 9, seq=5004),),                             # the same at the time of the matched one
    (puback_frame(12, 1, seq=5004),),                             # a second PUBACK for one PUBLISH
])
def test_h3_is_not_assessable_if_a_publish_is_hidden(tmp_path, extra):
    assert h3_slow(tmp_path, *extra) == (False, None)


@pytest.mark.parametrize("late,want", [(14, (False, None)), (20, (True, 15.0))])
def test_a_reconnect_on_a_new_port_restores_h1_on_parsed_frames(tmp_path, late, want):
    """The dead connection sends again before the harm time (15), or after it."""
    frames = [frame(T + 1, b"\x00\x00", seq=1000, dport=1883),
              frame(T + 8, seq=4999, sport=40001, dport=1883, flags=SYN),
              frame(T + 12, MSG, seq=5000, sport=40001, dport=1883),
              frame(T + late, b"\x00\x00", seq=1002, dport=1883)]
    assert rel(H.h1(parsed(tmp_path, frames), IPS, ref(), us(10), us(30), [])) == want


def swallowed(end_frames=()):
    """One PUBLISH at 9 on port 40001. A connection open since before the capture, first seen mid-message with a length of
    16383, holds 17 PUBLISHes from 11 to 27: none of them is framed."""
    msg = b"\x30\x05\x00\x01txy"
    return [frame(T + 9, msg, sport=40001, dport=1883),
            frame(T + 1, b"\x30\xff\x7f" + b"x" * 7, seq=1000, dport=1883),
            *(frame(T + 11 + i, msg, seq=1010 + len(msg) * i, dport=1883) for i in range(17)), *end_frames]


@pytest.mark.parametrize("end_frames", [
    (),                                                                          # still incomplete at the end
    (frame(T + 40, seq=9000, dport=1883, flags=dpkt.tcp.TH_SYN),),               # given up by a new SYN
    (frame(T + 35, b"yy", seq=1129, dport=1883), frame(T + 40, b"yy", seq=2000, dport=1883)),     # by a lost segment
], ids=["eof", "syn", "jump"])
def test_publishes_after_a_false_message_start_are_framed_again(tmp_path, end_frames):
    ev = parsed(tmp_path, swallowed(end_frames))
    assert H.publishes(ev, IPS)["ts"].tolist() == [T + 9, *(T + 11 + i for i in range(17))]
    assert rel(H.h1(ev, IPS, ref(), us(10), us(30), [])) == (True, None)


def mid_message(first, n=20):
    """A PUBLISH on port 40001 at 9, then a connection first seen with the bytes `first`, then a PUBLISH each second
    from 11."""
    return [frame(T + 9, MSG, sport=40001, dport=1883), mq(1, first, seq=1000),
            *(mq(11 + i, MSG, seq=1000 + len(first) + 7 * i) for i in range(n))]


FAR = (1000 - (1 << 25)) % (1 << 32)


@pytest.mark.parametrize("frames,end,want", [
    (swallowed([frame(T + 35, b"zz", seq=FAR, dport=1883), frame(T + 36, b"zz", seq=FAR + 2, dport=1883)]), 30,
     (True, None)),                                                               # two strays end framing
    (mid_message(b'perature":21}'), 20, (True, None)),                            # the tail of a JSON message
    (mid_message(b"pe" + b"x" * 10), 30, (True, None)),                           # it reads as a long PUBCOMP
    (mid_message(b"\x30\x65\x00\x01" + b"x" * 8), 30, (True, None)),              # it reads as a long PUBLISH
    ([mq(0, seq=999, flags=SYN), mq(1, MSG, seq=1000), mq(3, b'perature":21}', seq=1500),      # bytes lost, and then a
      frame(T + 9, MSG, sport=40001, dport=1883),                                                # tail with an empty
      *(mq(11 + i, MSG, seq=1513 + 7 * i) for i in range(17))], 20, (False, None)),             # buffer
], ids=["strays", "completes", "aligned", "false-publish", "loss"])
def test_a_wrong_message_start_gives_no_h1_harm(tmp_path, frames, end, want):
    """The device publishes each second from 11: every harm would be false."""
    assert rel(H.h1(parsed(tmp_path, frames), IPS, ref(), us(10), us(end), [])) == want


@pytest.mark.parametrize("body", [b'{"temperature":21,"humidity":55,"pulse":"0 bpm"}', bytes(range(32, 250, 5))],
                         ids=["text", "binary"])
def test_a_start_at_each_byte_of_a_message_gives_no_h1_harm(tmp_path, body):
    m = bytes([0x30, len(body) + 3, 0, 1]) + b"t" + body
    for cut in range(1, len(m)):
        ev = parsed(tmp_path, mid_message(m[cut:], 25))
        for end in (14, 20, 30):
            assert rel(H.h1(ev, IPS, ref(), us(10), us(end), [])) == (True, None), (cut, end)


# ---- H2 ----

def retr(t, seq, n=2, **kw):
    """n copies of one segment after the original, all at time t."""
    return [tcp(T + t, seq, **kw)] * (n + 1)


def test_h2_harm_time_is_the_end_of_the_block():
    assert run_h2(retr(35, 1), 0, 45) == (True, 40.0)
    assert run_h2(retr(35, 1, n=1), 0, 45) == (True, None)                    # 1 is not more than the threshold 1
    assert run_h2(retr(35, 1), 0, 40) == (True, 40.0)                         # block ends at the end: full
    assert run_h2(retr(35, 1), 0, 39.999999) == (True, None)                  # partial last block
    assert run_h2(retr(10, 1), 0, 45) == (True, 20.0)                         # blocks are half open
    assert run_h2(retr(5, 1) + retr(25, 2), 0, 45) == (True, 10.0)            # the first block over


def test_h2_blocks_start_at_the_onset_and_the_original_may_be_earlier():
    rows = [tcp(T + 90, 1), tcp(T + 105, 1), tcp(T + 112, 1)]                 # original before the onset
    assert run_h2(rows, 103, 123) == (True, 113.0)
    assert run_h2(retr(101, 1), 103, 123) == (True, None)                     # before the onset: in no block


def test_h2_needs_100_reference_blocks_and_one_full_block():
    assert run_h2(retr(1, 1), 0, 45, h2_n_blocks=99) == (False, None)
    assert run_h2(retr(1, 1), 0, 45, h2_n_blocks=100) == (True, 10.0)
    assert run_h2(retr(1, 1), 0, 9.999999) == (False, None)                   # stream shorter than 10 s
    assert run_h2(retr(1, 1), 0, 10) == (True, 10.0)


def test_h2_block_over_unobserved_time_does_not_count():
    rows = retr(35, 1) + retr(45, 2)
    assert run_h2(rows, 0, 60, silent((39, 40))) == (True, 50.0)              # block [30, 40) is left out
    assert run_h2(rows, 0, 45, silent((1, 399))) == (False, None)             # no observed block: H2 does not apply


def test_h2_copy_from_another_mac_is_no_retransmission():
    rows = [tcp(T + 1, 1), tcp(T + 2, 1, smac=ATT_MAC), tcp(T + 3, 1, smac=ATT_MAC), tcp(T + 4, 1, src=BRK_IP)]
    assert run_h2(rows, 0, 45) == (True, None)


# ---- new connections with the same numbers ----

def S(t, **kw):
    """The mq arguments of a SYN of the device."""
    return {"t": t, "seq": 999, "flags": SYN, **kw}


def D(t, **kw):
    """The mq arguments of a data segment of the device."""
    return {"t": t, "payload": b"zz", "seq": 1000, **kw}


@pytest.mark.parametrize("port", [1883, 9999])
@pytest.mark.parametrize("segments,want", [
    ([S(1), D(2), S(3)], 1),
    ([S(1), S(3), D(4)], 0),                                      # no data between
    ([S(1), D(2), S(3, seq=5000)], 0),                            # another number
    # the other 4-tuple has data of its own before its first SYN: another device port, address, peer and peer port
    ([S(1), D(2), D(2.5, sport=40001), S(3, sport=40001)], 0),
    ([S(1), D(2), D(2.5, src=DEV_IP + 1), S(3, src=DEV_IP + 1)], 0),
    ([S(1), D(2), D(2.5, dst=BRK_IP + 9), S(3, dst=BRK_IP + 9)], 0),
    ([S(1), D(2), D(2.5, dport=8884), S(3, dport=8884)], 0),
    ([S(1), D(2, sport=40001), S(3)], 0),                         # data of another connection
    ([S(1), D(2), S(3), D(4), S(5)], 2),                          # three connections
    ([S(1), D(2), S(3), S(4)], 1),                                # repeated after the new start
    ([S(1), D(2), S(2.5, seq=5000), S(3)], 1),                    # a SYN with another number between
    ([S(1), D(2), S(3, smac=ATT_MAC)], 0),                        # the SYN of another sender
    ([S(1), D(2, smac=ATT_MAC), S(3)], 0),                        # the data of another sender
    ([S(1, payload=b"zz"), S(3, payload=b"zz")], 0),             # a SYN with data, sent twice
], ids=["data-between", "no-data", "new-number", "new-port", "new-address", "new-peer",
        "new-peer-port", "data-elsewhere", "three", "repeated", "other-between",
        "syn-of-another-mac", "data-of-another-mac", "syn-with-data"])
def test_a_reused_start_is_a_syn_with_the_same_number_after_data(tmp_path, port, segments, want):
    ips = [DEV_IP, DEV_IP + 1]
    ev = parsed(tmp_path, [mq(**{"dport": port, **s}) for s in segments], ips)
    assert H.reused_starts(ev, ips, DEV_MAC).sum() == want


def test_reused_starts_take_the_time_order_not_the_file_order(tmp_path):
    frames = [mq(**S(1)), mq(**S(3)), mq(**D(2))]
    ev = H.parse_events(write(tmp_path / "a.pcap", frames), IPS, [DEV_MAC])
    assert ev["ts"][H.reused_starts(ev, IPS, DEV_MAC)].tolist() == [T + 3]


def test_a_broker_reuses_a_start_with_its_syn_ack(tmp_path):
    """The device is the broker: it sends from port 1883 to port 40000. Flags 0x12 are SYN and ACK."""
    port = {"sport": 1883, "dport": 40000}
    start = {"flags": SYN | dpkt.tcp.TH_ACK, **port}
    ev = parsed(tmp_path, [mq(**S(1, **start)), mq(**D(2, **port)), mq(**S(3, **start))])
    assert H.reused_starts(ev, IPS, DEV_MAC).sum() == 1


def test_a_syn_with_fin_is_a_start(tmp_path):
    flags = SYN | dpkt.tcp.TH_FIN          # to port 1883, where the mark keeps both bits
    ev = parsed(tmp_path, [mq(**S(1, flags=flags)), mq(**D(2)), mq(**S(3, flags=flags))])
    assert H.reused_starts(ev, IPS, DEV_MAC).sum() == 1


def test_reused_starts_take_the_file_order_at_one_time(tmp_path):
    ev = parsed(tmp_path, [mq(**S(1)), mq(**D(1)), mq(**S(1))])
    assert ev["file_order"][H.reused_starts(ev, IPS, DEV_MAC)].tolist() == [2]


def test_a_start_that_the_capture_lacks_is_not_counted(tmp_path):
    """A limit of the count: the capture lacks the first SYN. H2 still counts the data sent again."""
    ev = parsed(tmp_path, [mq(**D(1)), mq(**S(2)), mq(**D(3))])
    assert H.reused_starts(ev, IPS, DEV_MAC).sum() == 0
    assert H.retransmissions(ev, IPS, DEV_MAC).sum() == 1


# ---- H3 ----

def test_h3_delay_must_exceed_the_reference():
    assert run_h3([pub(T + 10, qos=1), ack(T + 10.999)], 0, 100) == (True, None)
    assert run_h3([pub(T + 10, qos=1), ack(T + 10.999001)], 0, 100) == (True, 10.999001)


def test_h3_window_publish_from_the_onset_puback_to_the_end():
    rows = [pub(T + 10, qos=1), ack(T + 15)]
    assert run_h3(rows, 10, 15) == (True, 15.0)                               # both bounds included
    assert run_h3(rows, 10.000001, 20) == (True, None)                        # PUBLISH before the onset
    assert run_h3(rows, 0, 14.999999) == (True, None)                         # PUBACK after the end
    assert run_h3([pub(T + 5, qos=1), ack(T + 8)], 10, 100) == (True, None)   # slow, and all before the onset


def test_h3_missing_puback_and_qos0_are_no_sign():
    assert run_h3([pub(T + 10, qos=1)], 0, 100) == (True, None)
    assert run_h3([pub(T + 10, qos=0)], 0, 100) == (True, None)
    assert run_h3([pub(T + 10, qos=0), ack(T + 50)], 0, 100) == (False, None)   # a PUBACK without its PUBLISH


def test_h3_harm_time_is_the_earliest_slow_puback():
    rows = [pub(T + 10, qos=1, pid=1), pub(T + 11, qos=1, pid=2), ack(T + 15, pid=2), ack(T + 30, pid=1)]
    assert run_h3(rows, 0, 100) == (True, 15.0)


def test_h3_delay_over_unobserved_time_does_not_count():
    rows = [pub(T + 10, qos=1, pid=1), ack(T + 400, pid=1), pub(T + 500, qos=1, pid=2), ack(T + 502, pid=2)]
    assert run_h3(rows, 0, 600, silent((11, 399))) == (True, 502.0)


# ---- harm point, marks, summary ----

def test_no_sign_applies_without_a_reference():
    ev = events(pub(T + 1))
    assert H.h1(ev, IPS, None, us(0), us(100), []) == (False, None)
    assert H.h2(ev, IPS, DEV_MAC, None, us(0), us(100), []) == (False, None)
    assert H.h3(ev, IPS, None, us(0), us(100), []) == (False, None)


def test_harm_point_earliest_ties_and_not_assessable():
    no, off = (True, None), (False, None)
    assert H.harm_point({"H1": (True, 9.0), "H2": (True, 5.0), "H3": no}, True) == ("harm", "", 5.0, "H2")
    assert H.harm_point({"H1": (True, 5.0), "H2": (True, 5.0), "H3": no}, True) == ("harm", "", 5.0, "H1+H2")
    assert H.harm_point({"H1": (True, 5.0), "H2": (True, 5.0), "H3": (True, 5.0)}, True)[3] == "H1+H2"
    assert H.harm_point({"H1": off, "H2": no, "H3": off}, True) == ("no_harm", "", None, "")
    assert H.harm_point({"H1": off, "H2": off, "H3": off}, True) == ("not_assessable", "no sign applies", None, "")
    assert H.harm_point({"H1": off, "H2": off, "H3": off}, False) == ("not_assessable", "no benign reference", None, "")


def test_h3_makes_no_harm_point_and_moves_none():
    no, off = (True, None), (False, None)
    only = ("not_assessable", "only H3 applies", None, "")
    assert H.harm_point({"H1": off, "H2": off, "H3": (True, 5.0)}, True) == only
    assert H.harm_point({"H1": off, "H2": off, "H3": no}, True) == only
    assert H.harm_point({"H1": no, "H2": off, "H3": (True, 5.0)}, True) == ("no_harm", "", None, "")
    assert H.harm_point({"H1": (True, 9.0), "H2": off, "H3": (True, 5.0)}, True) == ("harm", "", 9.0, "H1")


def test_h1_and_h2_can_tie():
    rows = [pub(T + 17)] + retr(15, 1, dport=9999)            # H1: 17 + 3 = 20; H2: block [10, 20) from 0
    a = H.h1(events(*rows), IPS, ref(), us(0), us(30), [])
    b = H.h2(events(*rows), IPS, DEV_MAC, ref(), us(0), us(30), [])
    assert a[1] == b[1] == us(20)
    assert H.harm_point({"H1": a, "H2": b, "H3": (False, None)}, True)[3] == "H1+H2"


def test_framing_marks():
    g = np.array([(T + 1, T + 3, DEV_IP, 40000, BRK_IP, 1883, 7, 0),      # lost bytes, before [10, 20]
                  (T + 9, T + 10, DEV_IP, 40000, BRK_IP, 1883, 7, 0),     # touches the onset
                  (T + 20, T + 25, BRK_IP, 1883, DEV_IP, 40000, 7, 0),    # touches the end, broker to device
                  (T + 5, T + 5, DEV_IP, 40000, BRK_IP, 1883, 0, 1),      # unframed before the onset
                  (T + 10, T + 10, BRK_IP, 1883, DEV_IP, 40000, 0, 1),    # unframed inside
                  (T + 21, T + 21, DEV_IP, 40000, BRK_IP, 1883, 0, 1),    # unframed after the end
                  (T + 12, T + 12, ATT_IP, 40000, BRK_IP, 1883, 0, 1)], dtype=H.GAP_DTYPE)   # not the device
    assert H.framing_marks(g, IPS, us(10), us(20)) == (2, 1, 1)
    assert H.framing_marks(g, IPS) == (3, 3, 0)


def test_summarise_counts_ties_twice_and_flags_case_studies():
    rows = [("recon", "harm", "H1+H2")] * 4 + [("recon", "harm", "H2"), ("recon", "no_harm", ""),
                                               ("recon", "not_assessable", "")]
    rows += [("arp_spoofing", "harm", "H1")] * 4
    df = pd.DataFrame(rows, columns=["family", "status", "first_sign"])
    df["h3_time_s"] = [5.0, None, None, None, 6.0, 7.0, 8.0, None, None, None, None]     # also without a harm point
    df["h2_reused_starts"] = [1, 0, 2, 0, 0, 0, 3, 5, 0, 0, 0]
    out = H.summarise(df).set_index("family")
    assert out.loc["recon"].to_dict() == {"n_streams": 7, "n_harm": 5, "n_none": 1, "n_not_assessable": 1,
                                          "first_H1": 4, "first_H2": 5, "h3_signs": 4,
                                          "h2_reused_starts": 6, "case_study": False}
    assert out["h2_reused_starts"].to_dict() == {"arp_spoofing": 5, "malformed_mqtt": 0, "recon": 6}
    assert out.loc["arp_spoofing", "case_study"] and out.loc["malformed_mqtt", "n_streams"] == 0
    assert list(out.index) == ["arp_spoofing", "malformed_mqtt", "recon"]


# ---- guard ----

def git(repo, *a):
    return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", *a], cwd=repo, check=True, capture_output=True, env=K._git_env())


def plan_row(repo, approved="A, B", rules=("A, B",)):
    """The changelog with the A10 row and one "A10 harm rules" row per entry of rules (its "Approved by" cell)."""
    a10 = P.sha256(repo / "protocol" / "analysis_plan_amendment_a10.md")
    sha = P.sha256(repo / "protocol" / "harm_rules.md")
    rows = [(f"A10, plan {a10}", approved), *((f"A10 harm rules, {sha}", who) for who in rules)]
    (repo / "protocol" / "CHANGELOG.md").write_text(
        "| Date | Version | Change | Why | Approved by | Invalidates |\n|---|---|---|---|---|---|\n"
        + "".join(f"| 2027-01-02 | 2 | {change} | y | {who} | none |\n" for change, who in rows), encoding="utf-8")


def write_a10(r, note=""):
    (r / "protocol" / "analysis_plan_amendment_a10.md").write_text(f"# A10{note}\n")
    plan_row(r)


@pytest.fixture
def repo(tmp_path, monkeypatch):
    """A git repository that passes the guard, standing in for this one."""
    r = tmp_path / "repo"
    (r / "protocol").mkdir(parents=True)
    (r / "src").mkdir()
    (r / "src" / "code.py").write_text("x = 1\n")
    (r / "protocol" / "protocol.yaml").write_text('network:\n  attacker_macs: ["aa:00:00:00:00:ee"]\n')
    monkeypatch.setattr(K, "PROTOCOL_SHA", P.sha256(r / "protocol" / "protocol.yaml"))
    (r / "protocol" / "harm_rules.md").write_text("# rules\n")
    write_a10(r)
    (r / "results" / "stage1").mkdir(parents=True)
    for name in H.STAGE1_FILES:
        (r / "results" / "stage1" / name).write_text("{}\n")
    (r / "results" / "handoff").mkdir()
    (r / H.ONSETS).write_text("attack_id,delay_origin_t\n")
    git(r, "init", "-q")
    git(r, "add", "-A")
    git(r, "commit", "-qm", "x")
    monkeypatch.setattr(K, "REPO_ROOT", r)
    monkeypatch.setattr(K, "PLAN_A10", r / "protocol" / "analysis_plan_amendment_a10.md")
    monkeypatch.setattr(K, "CHANGELOG", r / "protocol" / "CHANGELOG.md")
    return r


def commit(r):
    git(r, "add", "-A")
    git(r, "commit", "-qm", "y")


def rules_absent(r):
    git(r, "rm", "-q", "protocol/harm_rules.md")
    commit(r)


def rules_untracked(r):
    rules_absent(r)
    (r / "protocol" / "harm_rules.md").write_text("# rules\n")


def rules_edited(r):
    (r / "protocol" / "harm_rules.md").write_text("# rules, changed\n")


def src_dirty(r):
    (r / "src" / "code.py").write_text("x = 2\n")


def src_untracked(r):
    (r / "src" / "new.py").write_text("")


def protocol_dirty(r):
    (r / "protocol" / "protocol.yaml").write_text("network: {}\n")


def other_protocol_committed(r):
    (r / "protocol" / "protocol.yaml").write_text("network: {}\n")
    commit(r)


def hidden_edit(r):
    git(r, "update-index", "--assume-unchanged", "src/code.py")
    src_dirty(r)


def a10_unsigned(r):
    plan_row(r, approved="A")
    commit(r)


def a10_open(r):
    write_a10(r, " [B: horizon]")
    commit(r)


def rules_open(r):
    (r / "protocol" / "harm_rules.md").write_text("# rules\n[B: agree?]\n")
    plan_row(r)                                    # the row is right: only the open item stops the run
    commit(r)


def other_rules_committed(r):
    (r / "protocol" / "harm_rules.md").write_text("# rules, another version\n")
    commit(r)


def rules_row_missing(r):
    plan_row(r, rules=())
    commit(r)


def rules_row_twice(r):
    plan_row(r, rules=("A, B", "A, B"))
    commit(r)


def rules_row_wrong_hash(r):
    path = r / "protocol" / "CHANGELOG.md"
    path.write_text(path.read_text().replace(P.sha256(r / "protocol" / "harm_rules.md"), "0" * 64))
    commit(r)


def rules_row_unapproved(r):
    plan_row(r, rules=("A",))
    commit(r)


def stage1_edited(r):
    (r / "results" / "stage1" / "attack_inventory.json").write_text('{"attacks": []}\n')


def stage1_untracked_inventory(r):
    git(r, "rm", "-q", "--cached", "results/stage1/device_inventory.json")
    git(r, "commit", "-qm", "y")


def stage1_extra_file(r):
    (r / "results" / "stage1" / "new.json").write_text("{}")


def stage1_hidden(r):
    (r / "results" / "stage1" / "other.json").write_text("1")
    commit(r)
    git(r, "update-index", "--assume-unchanged", "results/stage1/other.json")
    (r / "results" / "stage1" / "other.json").write_text("2")


def onsets_edited(r):
    (r / H.ONSETS).write_text("attack_id,delay_origin_t\nx,1.0\n")


def handoff_extra_file(r):
    (r / "results" / "handoff" / "new.csv").write_text("")


def handoff_hidden(r):
    (r / "results" / "handoff" / "other.csv").write_text("1")
    commit(r)
    git(r, "update-index", "--assume-unchanged", "results/handoff/other.csv")
    (r / "results" / "handoff" / "other.csv").write_text("2")


@pytest.mark.parametrize("spoil,msg", [
    (rules_absent, "harm_rules.md is not committed"), (rules_untracked, "harm_rules.md is not committed"),
    (rules_edited, "harm_rules.md is not committed"), (src_dirty, "uncommitted"), (src_untracked, "uncommitted"),
    (protocol_dirty, "uncommitted"), (hidden_edit, "assume-unchanged"), (a10_unsigned, "the A10 row is not approved"),
    (a10_open, "amendment_a10.md still has"), (rules_open, "harm_rules.md still has"), (other_rules_committed, "the A10 harm rules row must hold exactly one hash"),
    (rules_row_missing, "exactly one A10 harm rules row"), (rules_row_twice, "exactly one A10 harm rules row"),
    (rules_row_wrong_hash, "the A10 harm rules row must hold exactly one hash"),
    (rules_row_unapproved, "the A10 harm rules row is not approved"),
    (stage1_edited, "attack_inventory.json is not committed"),
    (stage1_untracked_inventory, "device_inventory.json is not committed"), (stage1_extra_file, "uncommitted"),
    (stage1_hidden, "assume-unchanged"), (onsets_edited, "feature_tables_index.csv is not committed"),
    (other_protocol_committed, "not the frozen protocol"),
    (handoff_extra_file, "uncommitted"), (handoff_hidden, "assume-unchanged")])
def test_guard_refuses_before_any_read(repo, tmp_path, monkeypatch, spoil, msg):
    spoil(repo)
    reads = []
    for name in ("by_id", "load_inventory", "parse_all", "load_events", "load_gaps"):
        monkeypatch.setattr(H, name, lambda *a, _n=name, **kw: reads.append(_n))
    with pytest.raises(SystemExit, match=msg):
        H.run(root=tmp_path / "no_root", cache=tmp_path / "c", outdir=tmp_path / "o")
    assert reads == [] and not (tmp_path / "o").exists()


def test_guard_passes_and_returns_head_and_the_rules_hash(repo):
    head = git(repo, "rev-parse", "HEAD").stdout.decode().strip()
    assert H.guard() == (head, P.sha256(repo / "protocol" / "harm_rules.md"))


SIGNED_RULES_SHA = "d5f4e3bbf24e48778714bae16b9d916c90f5e826b6513143a02c617888e720d0"


@pytest.mark.parametrize("change,msg", [
    (lambda row: row, None),
    (lambda row: "", "exactly one A10 harm rules row"),
    (lambda row: row.replace("| A, B (A: PR #8; B: PR #8) |", "| A |"), "the A10 harm rules row is not approved"),
], ids=["as-signed", "row-removed", "approved-by-A-only"])
def test_guard_on_the_committed_changelog_text(repo, change, msg):
    """The real CHANGELOG, harm rules and A10 amendment of this repository, not the made-up ones of the fixture."""
    for name in ("CHANGELOG.md", "harm_rules.md", "analysis_plan_amendment_a10.md"):
        (repo / "protocol" / name).write_bytes((P.REPO_ROOT / "protocol" / name).read_bytes())
    log = repo / "protocol" / "CHANGELOG.md"
    text = log.read_bytes().decode("utf-8")
    [row] = [line for line in text.splitlines() if "| A10 harm rules," in line]
    assert (change(row) != row) == (msg is not None)
    log.write_bytes(text.replace(row, change(row)).encode("utf-8"))
    commit(repo)
    if msg is None:
        assert H.guard()[1] == SIGNED_RULES_SHA
    else:
        with pytest.raises(SystemExit, match=msg):
            H.guard()


# ---- run, end to end on synthetic pcaps ----

N_DEV = 40


def dev(i):
    return {"ip": 0x0A000100 + i, "mac": 0xAA0000000100 + i, "id": f"d{i:02d}"}


def mac_text(m):
    return ":".join(f"{b:02x}" for b in _b(m, 6))


def capture_of(i):
    if i < 31:
        return "recon", "attacks/train/Recon-Port_Scan_train"
    if i < 38:
        return "arp_spoofing", "attacks/train/ARP_Spoofing_train"
    return "malformed_mqtt", "attacks/train/MQTT-Malformed_Data_train"


D00_BENIGN_IP = 0x0A000200        # d00 had another address when Benign_train was recorded


def mqtt_publish(t, i, seq, pid, ip=None):
    d = dev(i)
    return frame(t, b"\x32\x07\x00\x01t" + _b(pid, 2) + b"xy", seq=seq, dport=1883, src=ip or d["ip"], smac=d["mac"])


def mqtt_puback(t, i, seq, pid, ip=None):
    d = dev(i)
    return frame(t, b"\x40\x02" + _b(pid, 2), seq=seq, sport=1883, dport=40000, src=BRK_IP, dst=ip or d["ip"], smac=BRK_MAC,
                 dmac=d["mac"])


def segment(t, i, seq):
    d = dev(i)
    return frame(t, b"z" * 10, seq=seq, src=d["ip"], smac=d["mac"])


@pytest.fixture
def world(repo, tmp_path):
    """40 counted attacks. d00: 25 QoS 1 publishes with PUBACKs in the reference (from another IP, as cap_ip_mac says).
    d01: 5 publishes, the third lost by the capture. d05: 25 publishes 1 s apart but one 10 s gap. d31: a TCP segment
    every 10 s for 1000 s. d02..: a few segments. d38: not in Benign_train. Every capture file is out of time order:
    its earliest record comes last. In Benign_train it is also off the 10 s grid of the first record: only that grid gives d31
    its 100 blocks. The first record of an attack capture is at T + 1.75: time zero of its windows and
    seconds, after its earliest record (T + 0.5).

    d02, d03, d04 (attack): lost data before and after the onset; a direction unframed before the onset; one unframed
    after it. d05 (attack): data lost between +10 and +30, so no H1.

    Attack captures start with a frame of no device at T + 0.5; the attacker reaches every device at +12.6 and +60.
    d00 publishes at +1 and +2 only (PUBACKs at once) -> H1 harm at +2 + 3 = +5, before the onset (+12): not counted,
    so the gap from +2 does not count; a publish at +20 is answered 4 s late -> H3 harm at +24, no harm point; publishes
    then stop at +22 -> H1 gap from +22, harm at +25, the harm point. d31 sends one segment twice again in [+22, +32) -> H2 harm at +32."""
    root = tmp_path / "data"
    pcap = root / "WiFI_and_MQTT" / "attacks" / "PCAP" / "train"
    other = dict(src=0x0A000063, dst=0x0A000064, smac=0xAA0000000063, dmac=0xAA0000000064)
    benign = [frame(T - 5005, **other)]
    for k in range(25):
        benign += [mqtt_publish(T - 4000 + k, 0, 1000 + 9 * k, k + 1, ip=D00_BENIGN_IP),
                   mqtt_puback(T - 4000 + k + 0.25, 0, 5000 + 4 * k, k + 1, ip=D00_BENIGN_IP)]
    benign += [mqtt_publish(T - 3000 + k, 1, 1000 + 9 * k, k + 1) for k in (0, 1, 3, 4)]
    benign += [mqtt_publish(T - 2990 + (k if k < 24 else 33), 5, 1000 + 9 * k, k + 1) for k in range(25)]
    benign += [segment(T - 2000 + 10 * k, 31, 1000 + 10 * k) for k in range(100)]
    benign += [segment(T - 1500, i, 1000) for i in range(2, N_DEV) if i not in (31, 38)]
    unsorted(pcap / "Benign_train.pcap", benign + [frame(T - 1000, **other), frame(T - 100, **other)])
    frames = {}
    for i in range(N_DEV):
        d = dev(i)
        att = dict(src=ATT_IP, dst=d["ip"], smac=ATT_MAC, dmac=d["mac"], sport=5, dport=6)
        frames.setdefault(capture_of(i)[1], [frame(T + 0.5, **other)]).extend(
            [frame(T + 12.6, **att), frame(T + 60, **att)])
    a0 = frames[capture_of(0)[1]]
    for t, pid in ((1, 1), (2, 2), (20, 3), (22, 4)):
        seq = 2000 + 9 * pid
        a0.append(mqtt_publish(T + 0.5 + t, 0, seq, pid))
        a0.append(mqtt_puback(T + 0.5 + (t + 4 if pid == 3 else t + 0.1), 0, 6000 + 4 * [1, 2, 4, 3].index(pid), pid))
    for i, t, seq in ((2, 1, 2000), (2, 20, 2100), (5, 10, 2000), (5, 30, 2100)):    # seq 2100: bytes are missing
        a0.append(mqtt_publish(T + 0.5 + t, i, seq, 1))
    for i, t in ((3, 1), (4, 30)):                                                  # no MQTT header starts with 0
        a0.append(frame(T + 0.5 + t, b"\x00\x00", seq=2000, dport=1883, src=dev(i)["ip"], smac=dev(i)["mac"]))
    a31 = frames[capture_of(31)[1]]
    a31 += [segment(T + 0.5 + 25, 31, 7000), segment(T + 0.5 + 26, 31, 7000), segment(T + 0.5 + 27, 31, 7000)]
    for cid, fr in frames.items():
        unsorted(pcap / (cid.split("/")[-1] + ".pcap"), fr, first=[frame(T + 1.75, **other)])
    stage1 = repo / "results" / "stage1"
    attacks = [{"attack_id": f"{capture_of(i)[0]}__x__d{i:02d}", "family": capture_of(i)[0],
                "capture_id": capture_of(i)[1], "device_id": f"d{i:02d}", "attacker_packets": 2, "counts": True}
               for i in range(N_DEV)]
    attacks.append({**attacks[0], "attack_id": "not_counted", "counts": False})
    inventory = {"protocol_sha256": P.sha256(repo / "protocol" / "protocol.yaml"), "attacks": attacks}
    (stage1 / "attack_inventory.json").write_text(json.dumps(inventory))
    (repo / H.ONSETS).write_text("attack_id,delay_origin_t\n,\n"          # a benign row has no attack_id
                                 + "".join(f"{a['attack_id']},10.0\n" for a in attacks[:N_DEV]))
    moved = {H.BENIGN: {".".join(str(b) for b in _b(D00_BENIGN_IP, 4)): mac_text(dev(0)["mac"])}}
    (stage1 / "device_inventory.json").write_text(json.dumps({"cap_ip_mac": moved, "hosts": [
        {"device_id": dev(i)["id"], "mac": mac_text(dev(i)["mac"]), "usable": True,
         "main_ip": ".".join(str(b) for b in _b(dev(i)["ip"], 4))} for i in range(N_DEV)]
        # as in the real inventory: hosts that are no usable device (no device_id, or a second MAC of one)
        + [{"mac": "aa:00:00:00:00:ee", "role": "attacker", "main_ip": None},
           {"device_id": "d00", "mac": "aa:00:00:00:09:99", "usable": False, "main_ip": "10.0.9.9"}]}))
    commit(repo)

    def go(out="out", jobs=1, **kw):
        H.run(root=root, cache=tmp_path / ("cache_" + out), outdir=tmp_path / out, jobs=jobs, **kw)
        return [(tmp_path / out / n).read_bytes() for n in ("harm_streams.csv", "harm_families.csv")]
    return go, stage1, tmp_path


def unsorted(path, frames, first=()):
    frames = sorted(frames)
    write(path, [*first, *frames[1:], frames[0]])


def drop_tables(out):
    """A repeat is refused. The tests that compare two runs on one cache remove the tables of the first."""
    for name in H.TABLES:
        (out / name).unlink()


def test_run_end_to_end(world, repo):
    go, _, tmp = world
    first = go()
    df = pd.read_csv(tmp / "out" / "harm_streams.csv").set_index("device_id")
    assert len(df) == 40 and list(df["attack_id"]) == sorted(df["attack_id"])
    assert (df["onset_s"] == 10.0).all() and (df["end_s"] == 58.25).all()
    d0, d31 = df.loc["d00"], df.loc["d31"]
    assert (d0.status, d0.first_sign, d0.harm_s, d0.h1_time_s, d0.h3_time_s) == ("harm", "H1", 23.75, 23.75, 22.75)
    assert (d0.h1_n, d0.h1_median_gap, d0.h3_n, d0.h3_p999) == (25, 1.0, 25, 0.25)
    assert (d0.signs_apply, d31.signs_apply) == ("H1+H3", "H2") and pd.isna(df.loc["d05", "signs_apply"])
    pcap = tmp / "data" / "WiFI_and_MQTT" / "attacks" / "PCAP" / "train"
    sha = lambda cid: hashlib.sha256((pcap / (cid.split("/")[-1] + ".pcap")).read_bytes()).hexdigest()
    assert list(df["capture_sha256"]) == [sha(c) for c in df["capture_id"]] and df["capture_sha256"].nunique() == 3
    assert set(df["benign_sha256"]) == {sha(H.BENIGN)}
    assert d0.h1_applies and d0.h3_applies and not d0.h2_applies and d0.h2_n_blocks == 2    # block 3 runs into a silence
    assert (d31.status, d31.first_sign, d31.harm_s, d31.h2_threshold, d31.h2_n_blocks) == ("harm", "H2", 30.0, 1, 100)
    assert not d31.h1_applies and not d31.h3_applies
    assert (df.loc["d01", "status"], df.loc["d01", "reason"]) == ("not_assessable", "no sign applies")
    assert (df.loc["d38", "status"], df.loc["d38", "reason"]) == ("not_assessable", "no benign reference")
    for col, devices in (("mqtt_gaps_window", ["d02", "d05"]), ("mqtt_unframed_before_onset", ["d03"]),
                         ("mqtt_unframed_window", ["d04"])):
        assert df.index[df[col] > 0].tolist() == devices and df[col].sum() == len(devices), col
    assert (df["mqtt_unframed_ref"] == 0).all()
    d5 = df.loc["d05"]
    assert d5.h1_n == 25 and not d5.h1_applies and d5.reason == "no sign applies"
    # data that can hide a PUBLISH from the onset to the end: lost bytes (d02, d05), bytes that are no message (d04)
    assert df.index[df["mqtt_unclear"]].tolist() == ["d02", "d04", "d05"]
    # silences of the benign capture: 1005, 975.75, 957 and 900 s of 4905 s
    assert d5.h1_benign_gaps_per_hour == pytest.approx(3600 / 1067.25) and d0.h1_benign_gaps_per_hour == 0
    assert df.loc["d01", "mqtt_gaps_ref"] == 1 and df["mqtt_gaps_ref"].sum() == 1
    assert (df["harm_rules_sha256"] == P.sha256(repo / "protocol" / "harm_rules.md")).all()
    assert (df["git_sha"] == H.guard()[0]).all()
    assert (df["protocol_sha256"] == P.sha256(repo / "protocol" / "protocol.yaml")).all()
    fam = pd.read_csv(tmp / "out" / "harm_families.csv").set_index("family")
    assert tuple(fam.loc["recon", ["n_streams", "n_harm", "first_H1", "h3_signs"]]) == (31, 1, 1, 1)
    assert (fam.loc["arp_spoofing", "n_harm"], fam.loc["arp_spoofing", "first_H2"]) == (1, 1)
    assert fam.loc["malformed_mqtt", "n_not_assessable"] == 2 and fam["case_study"].all()     # d38 and d39
    for col in ("protocol_sha256", "harm_rules_sha256", "git_sha"):
        assert set(fam[col]) == set(df[col]), col
    assert b"\r" not in first[0] + first[1]
    drop_tables(tmp / "out")
    assert go() == first                                  # from the cache
    drop_tables(tmp / "out")
    assert go(force=True) == first
    assert go("two", jobs=2) == first
    assert not list(tmp.rglob("*.tmp"))


@pytest.mark.parametrize("where,name", [("disk", "harm_families.csv"), ("head", "harm_streams.csv"),
                                        ("head", "harm_families.csv")])
def test_run_refuses_a_repeat_before_any_read(repo, tmp_path, monkeypatch, where, name):
    path = tmp_path / "o" / name if where == "disk" else repo / "results" / "aggregated" / name
    path.parent.mkdir(parents=True)
    path.write_text("x\n")
    if where == "head":
        commit(repo)
        path.unlink()                                      # committed, and gone from the tree
    reads = []
    for n in ("by_id", "load_inventory", "parse_all", "load_events", "load_gaps"):
        monkeypatch.setattr(H, n, lambda *a, _n=n, **kw: reads.append(_n))
    with pytest.raises(SystemExit, match=f"{name} exists.*a repeat needs a new dated amendment"):
        H.run(root=tmp_path / "no_root", cache=tmp_path / "c", outdir=tmp_path / "o")
    assert reads == []


def test_a_run_that_stopped_before_the_tables_resumes_from_the_cache(world, monkeypatch):
    go, _, tmp = world
    real_h3, real_parse, seen = H.h3, H.parse_all, []

    def stop(*a):
        raise RuntimeError("stopped")

    monkeypatch.setattr(H, "h3", stop)
    with pytest.raises(RuntimeError, match="stopped"):
        go()
    assert not (tmp / "out").exists()
    monkeypatch.setattr(H, "h3", real_h3)
    monkeypatch.setattr(H, "parse_all", lambda *a, **kw: seen.append(real_parse(*a, **kw)) or seen[-1])
    go()
    assert {status for status, _ in seen[0].values()} == {"skipped"}
    with pytest.raises(SystemExit, match="a repeat needs a new dated amendment"):
        go()


def stop_between_the_tables(go, monkeypatch):
    real = K._replace

    def stop(path, write):
        if path.name == "harm_families.csv":
            raise RuntimeError("stopped")
        real(path, write)

    with monkeypatch.context() as m:
        m.setattr(K, "_replace", stop)
        with pytest.raises(RuntimeError, match="stopped"):
            go()


def test_a_run_that_stopped_between_the_two_tables_resumes(world, monkeypatch):
    go, _, tmp = world
    stop_between_the_tables(go, monkeypatch)
    assert [p.name for p in (tmp / "out").iterdir()] == ["harm_streams.csv"]
    assert go() == go("whole")                             # the same bytes as a run without a stop
    with pytest.raises(SystemExit, match="harm_families.csv exists.*a repeat needs a new dated amendment"):
        go()


def test_a_resume_does_not_write_the_streams_table_that_another_program_reads(world, monkeypatch):
    go, _, tmp = world
    stop_between_the_tables(go, monkeypatch)
    with open(tmp / "out" / "harm_streams.csv", "rb"):     # Windows refuses to replace an open file
        go()
    assert sorted(p.name for p in (tmp / "out").iterdir()) == ["harm_families.csv", "harm_streams.csv"]


def test_a_resume_stops_if_the_streams_table_on_disk_has_other_bytes(world, monkeypatch):
    go, _, tmp = world
    stop_between_the_tables(go, monkeypatch)
    path = tmp / "out" / "harm_streams.csv"
    other = path.read_bytes().replace(b"no_harm", b"harm", 1) + b"\n"
    path.write_bytes(other)
    with pytest.raises(SystemExit, match="harm_streams.csv on disk differs from this run"):
        go()
    assert path.read_bytes() == other and not (tmp / "out" / "harm_families.csv").exists()


def append(path, frames):
    """Add records after the last one of a pcap, so that the first record stays."""
    extra = write(path.with_suffix(".add"), frames).read_bytes()[24:]
    with open(path, "ab") as f:
        f.write(extra)


def test_run_counts_reused_starts_and_changes_no_sign(world):
    """The end of each attack is at T + 60. d00: one start at +3, one at the end, one after it. d06: one. d07: two in the
    benign capture."""
    go, _, tmp = world
    go("before")

    def start(t, i):
        return frame(T + t, seq=999, flags=SYN, src=dev(i)["ip"], smac=dev(i)["mac"])

    pcap = tmp / "data" / "WiFI_and_MQTT" / "attacks" / "PCAP" / "train"
    append(pcap / "Recon-Port_Scan_train.pcap",
           [start(1, 0), segment(T + 2, 0, 1000), start(3, 0), segment(T + 59, 0, 1000), start(60, 0),
            segment(T + 60.5, 0, 1000), start(61, 0), start(1, 6), segment(T + 2, 6, 1000), start(3, 6)])
    append(pcap / "Benign_train.pcap",
           [start(-800, 7), segment(T - 799, 7, 1000), start(-798, 7), segment(T - 797, 7, 1000), start(-796, 7)])
    go("after")
    old, new = (pd.read_csv(tmp / n / "harm_streams.csv", dtype=str).set_index("device_id") for n in ("before", "after"))
    assert (old["h2_reused_starts"] == "0").all() and set(old["h2_reused_starts_ref"].dropna()) == {"0"}
    assert new["h2_reused_starts"][new["h2_reused_starts"] != "0"].to_dict() == {"d00": "2", "d06": "1"}
    ref = new["h2_reused_starts_ref"].dropna()
    assert ref[ref != "0"].to_dict() == {"d07": "2"}
    assert new.index[new["h2_reused_starts_ref"].isna()].tolist() == ["d38"]      # no benign reference
    signs = ["status", "reason", "harm_s", "first_sign", "signs_apply", "h2_threshold", "h2_n_blocks",
             *(f"{s}_{k}" for s in ("h1", "h2", "h3") for k in ("applies", "time_s"))]
    pd.testing.assert_frame_equal(old[signs], new[signs])
    fam = pd.read_csv(tmp / "after" / "harm_families.csv").set_index("family")
    assert fam["h2_reused_starts"].to_dict() == {"arp_spoofing": 0, "malformed_mqtt": 0, "recon": 3}


def test_signs_apply_lists_a_sign_that_has_no_harm_time(world, monkeypatch):
    go, _, tmp = world
    monkeypatch.setattr(H, "h3", lambda *a: (True, None))
    go()
    d1 = pd.read_csv(tmp / "out" / "harm_streams.csv").set_index("device_id").loc["d01"]
    assert (d1.status, d1.reason, d1.signs_apply) == ("not_assessable", "only H3 applies", "H3")


@pytest.mark.parametrize("name", ["Benign_train", "Recon-Port_Scan_train"])
def test_run_stops_on_a_truncated_capture_before_any_sign(world, monkeypatch, name):
    go, _, tmp = world
    path = tmp / "data" / "WiFI_and_MQTT" / "attacks" / "PCAP" / "train" / (name + ".pcap")
    path.write_bytes(path.read_bytes()[:-3])              # the last record is a frame of no device
    signs = []
    for n in ("h1", "h2", "h3", "reference", "onset_end"):
        monkeypatch.setattr(H, n, lambda *a, _n=n: signs.append(_n))
    with pytest.raises(SystemExit, match=f"truncated capture file, get a complete copy: attacks/train/{name}$"):
        go()
    assert signs == [] and not (tmp / "out").exists()


def test_run_passes_its_tags_jobs_and_force_to_the_parse(world, repo, monkeypatch):
    go, _, tmp = world
    seen, real = [], H.parse_all
    monkeypatch.setattr(H, "parse_all", lambda *a, **kw: seen.append(kw) or real(*a, **kw))
    go()
    drop_tables(tmp / "out")
    go(force=True, jobs=2)
    head = git(repo, "rev-parse", "HEAD").stdout.decode().strip()
    tags = {"protocol_sha256": P.sha256(repo / "protocol" / "protocol.yaml"), "git_sha": head}
    assert seen == [{"jobs": 1, "force": False, "tags": tags}, {"jobs": 2, "force": True, "tags": tags}]
    assert H.load_events(tmp / "cache_out", H.BENIGN)[1]["tags"]["git_sha"] == head


@pytest.mark.parametrize("new,msg", [("recon__x__d30,12.0", "onset 10.0 s, delay_origin_t 12.0"),
                                     ("gone,10.0", "recon__x__d30: onset 10.0 s, delay_origin_t None")])
def test_run_stops_on_another_delay_origin_before_any_sign(world, repo, monkeypatch, new, msg):
    go, _, tmp = world
    index = repo / H.ONSETS
    last = "recon__x__d30,10.0\n"                              # the last attack in the order of attack_id
    text = index.read_text()
    assert last in text
    index.write_text(text.replace(last, new + "\n"))
    commit(repo)
    signs = []
    for name in ("h1", "h2", "h3", "reference"):
        monkeypatch.setattr(H, name, lambda *a, _n=name: signs.append(_n))
    with pytest.raises(SystemExit, match=msg):
        go()
    assert signs == [] and not (tmp / "out").exists()


def edit(stage1, f):
    p = stage1 / "attack_inventory.json"
    ai = json.loads(p.read_text())
    f(ai)
    p.write_text(json.dumps(ai))
    commit(stage1.parents[1])


@pytest.mark.parametrize("change,msg", [
    (lambda ai: ai["attacks"].pop(1), "counted attacks"),
    (lambda ai: ai["attacks"][1].update(family="arp_spoofing"), "counted attacks"),
    (lambda ai: ai.update(protocol_sha256="0" * 64), "stale"),
    (lambda ai: ai["attacks"][1].update(attacker_packets=3), "attacker packets")])
def test_run_refuses_wrong_inventory(world, change, msg):
    go, stage1, tmp = world
    edit(stage1, change)
    with pytest.raises(SystemExit, match=msg):
        go()
    assert not (tmp / "out").exists()
