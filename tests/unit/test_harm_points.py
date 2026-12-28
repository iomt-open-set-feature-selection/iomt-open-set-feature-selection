"""harm_points on tiny synthetic pcaps: percentile, MQTT framing, retransmissions, PUBACK delay, cache, parallel parse."""
import os
import struct

import dpkt
import numpy as np
import pytest

from iomt.experiments import harm_points as H
from iomt.streams.device_map import device_mask
from iomt.streams.pcap_parse import parse_pcap

DEV_IP, BRK_IP = 0x0A000002, 0x0A000001
DEV_MAC, BRK_MAC, ATT_MAC = 0xAA0000000002, 0xAA0000000001, 0xAA00000000EE
IPS = [DEV_IP]


def _b(x, n):
    return int(x).to_bytes(n, "big")


def seg(ts, seq, payload=b"", sport=40000, dport=9999, src=DEV_IP, dst=BRK_IP, smac=DEV_MAC, dmac=BRK_MAC,
        flags=dpkt.tcp.TH_ACK):
    tcp = dpkt.tcp.TCP(sport=sport, dport=dport, seq=seq, flags=flags, data=payload)
    ip = dpkt.ip.IP(src=_b(src, 4), dst=_b(dst, 4), p=dpkt.ip.IP_PROTO_TCP, data=tcp)
    ip.len = len(bytes(ip))
    return ts, bytes(dpkt.ethernet.Ethernet(src=_b(smac, 6), dst=_b(dmac, 6), type=dpkt.ethernet.ETH_TYPE_IP, data=ip))


def to_broker(ts, seq, payload, **kw):
    return seg(ts, seq, payload, dport=1883, **kw)


def from_broker(ts, seq, payload, **kw):
    return seg(ts, seq, payload, sport=1883, dport=40000, src=BRK_IP, dst=DEV_IP, smac=BRK_MAC, dmac=DEV_MAC, **kw)


def publish(qos=0, pid=1, topic=b"t", body=b"xy"):
    var = _b(len(topic), 2) + topic + (_b(pid, 2) if qos else b"") + body
    return bytes([0x30 | qos << 1, len(var)]) + var


def puback(pid):
    return b"\x40\x02" + _b(pid, 2)


def write(path, frames):
    with open(path, "wb") as f:
        w = dpkt.pcap.Writer(f, snaplen=65535)
        for ts, buf in frames:
            w.writepkt(buf, ts=ts)
    return path


def parse(path, **kw):
    return H.parse_events(path, IPS, [DEV_MAC], **kw)


def test_nearest_rank_exact():
    assert H.nearest_rank(np.arange(1, 1001), 99.9) == 999
    assert H.nearest_rank(np.arange(1, 101), 99.9) == 100
    assert H.nearest_rank([5, 1, 3], 50) == 3
    assert H.nearest_rank([7], 0.001) == 7


def split_publish_frames():
    whole = publish(pid=0, body=b"split-body")
    two = publish() + publish()
    return [to_broker(1.0, 1000, two), to_broker(2.0, 1000 + len(two), whole[:5]),
            to_broker(2.1, 1000 + len(two) + 5, whole[5:])]


def test_three_publishes_two_in_one_segment_one_split(tmp_path):
    ev = parse(write(tmp_path / "a.pcap", split_publish_frames()))
    pub = H.publishes(ev, IPS)
    assert len(pub) == 3
    assert list(pub["ts"]) == [1.0, 1.0, 2.1]          # a split message is timed at the segment that completes it
    assert not H.retransmissions(ev, IPS, DEV_MAC).any()   # message rows are not segments


def test_framing_survives_file_order_and_duplicates(tmp_path):
    fr = split_publish_frames()
    syn = to_broker(0.5, 999, b"", flags=dpkt.tcp.TH_SYN)      # the SYN fixes where the byte stream starts
    inorder = H.publishes(parse(write(tmp_path / "a.pcap", [syn] + fr)), IPS)["ts"]
    shuffled = write(tmp_path / "b.pcap", [syn, fr[2], fr[0], fr[1], fr[0]])   # tail first, then a duplicate of the head
    assert list(H.publishes(parse(shuffled), IPS)["ts"]) == list(inorder) == [1.0, 1.0, 2.1]


def test_repeat_after_fin_is_not_a_second_publish(tmp_path):
    pub = publish()
    fr = [to_broker(1.0, 1000, pub), to_broker(2.0, 1000 + len(pub), b"", flags=dpkt.tcp.TH_FIN | dpkt.tcp.TH_ACK),
          to_broker(3.0, 1000, pub)]
    assert len(H.publishes(parse(write(tmp_path / "a.pcap", fr)), IPS)) == 1


def test_framing_across_sequence_wrap(tmp_path):
    whole, base = publish(body=b"wrap-body"), 2 ** 32 - 4
    fr = [to_broker(1.0, base, whole[:6]), to_broker(2.0, (base + 6) % 2 ** 32, whole[6:])]
    assert len(H.publishes(parse(write(tmp_path / "a.pcap", fr)), IPS)) == 1


def retrans_frames():
    return [seg(float(i), s, b"p" * 10) for i, s in enumerate([100, 110, 100, 120, 110])]


def test_retransmissions(tmp_path):
    ev = parse(write(tmp_path / "a.pcap", retrans_frames()))
    assert H.retransmissions(ev, IPS, DEV_MAC).sum() == 2
    other = parse(write(tmp_path / "b.pcap", [seg(0.0, 100, b"p" * 10), seg(1.0, 100, b"p" * 10, sport=40001)]))
    assert H.retransmissions(other, IPS, DEV_MAC).sum() == 0
    copy = parse(write(tmp_path / "c.pcap", [seg(0.0, 100, b"p" * 10), seg(1.0, 100, b"p" * 10, smac=ATT_MAC)]))
    assert H.retransmissions(copy, IPS, DEV_MAC).sum() == 0
    empty = parse(write(tmp_path / "d.pcap", [seg(0.0, 100), seg(1.0, 100)]))      # ACKs without payload
    assert H.retransmissions(empty, IPS, DEV_MAC).sum() == 0


def test_retransmissions_out_of_order_file(tmp_path):
    fr = retrans_frames()
    a = H.retransmissions(parse(write(tmp_path / "a.pcap", fr)), IPS, DEV_MAC)
    ev = parse(write(tmp_path / "b.pcap", fr[::-1]))
    b = H.retransmissions(ev, IPS, DEV_MAC)
    assert a.sum() == b.sum() == 2
    assert sorted(ev["ts"][b]) == [2.0, 4.0]           # the later copies, whatever the file order


def test_puback_delay_and_unmatched_publish(tmp_path):
    p1, p2, p3 = publish(1, 7), publish(1, 8), publish(1, 9)
    fr = [to_broker(1.0, 1000, p1), to_broker(2.0, 1000 + len(p1), p2), to_broker(3.0, 1000 + len(p1) * 2, p3),
          from_broker(1.25, 5000, puback(7)), from_broker(2.5, 5004, puback(8)),
          from_broker(4.0, 5008, puback(99))]         # pid 99 matches nothing; pid 9 has no PUBACK
    t, d = H.puback_delays(parse(write(tmp_path / "a.pcap", fr)), IPS)
    assert list(t) == [1.0, 2.0] and np.allclose(d, [0.25, 0.5])


def test_parse_keeps_what_device_mask_needs(tmp_path):
    arp = dpkt.arp.ARP(op=1, sha=_b(ATT_MAC, 6), spa=_b(DEV_IP, 4), tha=b"\x00" * 6, tpa=_b(BRK_IP, 4))
    eth = dpkt.ethernet.Ethernet(src=_b(ATT_MAC, 6), dst=b"\xff" * 6, type=dpkt.ethernet.ETH_TYPE_ARP, data=arp)
    other = seg(3.0, 1, b"zz", src=0x0A000063, dst=0x0A000064, smac=0xAA0000000063, dmac=0xAA0000000064)
    st = {}
    ev = parse(write(tmp_path / "a.pcap", [seg(1.0, 1, b"zz"), (2.0, bytes(eth)), other]), stats=st)
    assert {k: v for k, v in st.items() if k != "gap_table"} == {
        "frames": 3, "kept": 2, "messages": 0, "parse_errors": 0, "fragments": 0, "unframed": 0, "gaps": 0, "open_at_eof": 0,
        "states_peak": 0, "states_end": 0, "truncated": False, "bad_records": 0, "t_first": 1.0, "t_min": 1.0, "t_max": 3.0, "silences": []}
    assert len(st["gap_table"]) == 0
    assert device_mask(ev, IPS, [DEV_MAC]).all() and 0x0806 in ev["eth_type"]


TAGS = {"protocol_sha256": "p", "git_sha": "g1"}


def one(tmp_path, n=0):
    return [("cap/a", write(tmp_path / f"a{n}.pcap", retrans_frames()), IPS, [DEV_MAC])]


def test_cache_skips_only_on_matching_clean_tags(tmp_path):
    out, pc = tmp_path / "harm", one(tmp_path)
    assert H.parse_all(pc, out, jobs=1, tags=TAGS)["cap/a"][0] == "parsed"
    assert H.parse_all(pc, out, jobs=1, tags=TAGS)["cap/a"][0] == "skipped"
    assert H.parse_all(pc, out, jobs=1, tags={**TAGS, "git_sha": "g2"})["cap/a"][0] == "parsed"
    assert H.parse_all(pc, out, jobs=1, tags={**TAGS, "protocol_sha256": "q"})["cap/a"][0] == "parsed"
    assert H.parse_all(pc, out, jobs=1, tags={**TAGS, "protocol_sha256": "q"}, force=True)["cap/a"][0] == "parsed"
    dirty = {**TAGS, "git_sha": None}
    assert H.parse_all(pc, out, jobs=1, tags=dirty)["cap/a"][0] == "parsed"
    assert H.parse_all(pc, out, jobs=1, tags=dirty)["cap/a"][0] == "parsed"       # a dirty tree never skips
    assert not list(out.rglob("*.tmp.npz"))


def test_a_cache_with_pickled_arrays_is_not_loaded(tmp_path):
    H.parse_all(one(tmp_path), tmp_path, jobs=1, tags=TAGS)
    path = H.cache_path(tmp_path, "cap/a")
    with np.load(path) as z:
        ev, gaps, meta = z["ev"], z["gaps"], str(z["meta"])
    np.savez(path, ev=ev, gaps=gaps.astype(object), meta=np.array(meta, dtype=object))
    for load in (H.load_events, H.load_gaps):
        with pytest.raises(ValueError, match="allow_pickle=False"):
            load(tmp_path, "cap/a")


def test_cache_rejects_other_devices(tmp_path):
    out, pc = tmp_path / "harm", one(tmp_path)
    H.parse_all(pc, out, jobs=1, tags=TAGS)
    pc2 = [("cap/a", pc[0][1], IPS, [DEV_MAC, ATT_MAC])]
    assert H.parse_all(pc2, out, jobs=1, tags=TAGS)["cap/a"][0] == "parsed"


def test_jobs_1_and_3_give_identical_arrays(tmp_path):
    pcs = [(f"cap/{i}", write(tmp_path / f"{i}.pcap", retrans_frames() + split_publish_frames()[:i + 1]), IPS, [DEV_MAC])
           for i in range(4)]
    a, b = tmp_path / "j1", tmp_path / "j3"
    H.parse_all(pcs, a, jobs=1, tags=TAGS)
    H.parse_all(pcs, b, jobs=3, tags=TAGS)
    for name, *_ in pcs:
        ea, ma = H.load_events(a, name)
        eb, mb = H.load_events(b, name)
        assert ea.tobytes() == eb.tobytes() and ma == mb and len(ea)


def test_default_tags_are_a_commit_or_none():
    t = H.default_tags()
    assert len(t["protocol_sha256"]) == 64 and (t["git_sha"] is None or len(t["git_sha"]) == 40)


# ---- loss, gaps, strict headers, wrap, fragments, link type, names, cache identity ----

def pubs_of(path_or_ev, **kw):
    return H.publishes(path_or_ev, IPS)


def pub_long(n, flags=0x30):
    var = _b(1, 2) + b"t" + b"x" * n
    length, enc = len(var), bytearray()
    while True:
        enc.append(length % 128 | (128 if length >= 128 else 0))
        length //= 128
        if not length:
            break
    return bytes([flags]) + bytes(enc) + var


def feed_all(chunks):
    """Feed (seq, data) pairs straight to the framer; ts is the index. Returns (state, messages, marks)."""
    st, out, marks = H._new_state(), [], []
    st["next"] = chunks[0][0]
    for i, (seq, data) in enumerate(chunks):
        H._feed(st, seq, data, (float(i), i, DEV_MAC, BRK_MAC), out, marks)
    return st, out, marks


def test_one_lost_segment_in_1000_costs_one_message_and_one_gap(tmp_path):
    p = publish()
    data = [to_broker(1.0 + i, 1000 + i * len(p), p) for i in range(1000)]
    st = {}
    ev = parse(write(tmp_path / "a.pcap", data[:10] + data[11:]), stats=st)
    assert len(pubs_of(ev)) == 999
    g = st["gap_table"]
    assert len(g) == 1 and g["kind"][0] == 0 and g["nbytes"][0] == len(p)
    assert (g["ts0"][0], g["ts1"][0]) == (10.0, 12.0)          # the loss is between the segments at 10.0 and 12.0
    assert (g["sip"][0], g["sport"][0], g["dip"][0], g["dport"][0]) == (DEV_IP, 40000, BRK_IP, 1883)
    assert st["gaps"] == 1 and st["unframed"] == 0 and st["open_at_eof"] == 0


def test_max_pend_overflow_jumps_before_the_end():
    p = publish()
    st, out, marks = feed_all([(0, p)])                      # in order, then segment 1 is lost
    for k in range(2, 2 + H.MAX_PEND):                       # MAX_PEND held segments: still waiting
        H._feed(st, k * len(p), p, (float(k), k, DEV_MAC, BRK_MAC), out, marks)
    assert len(out) == 1 and not marks and len(st["pend"]) == H.MAX_PEND
    H._feed(st, (2 + H.MAX_PEND) * len(p), p, (9.0, 9, DEV_MAC, BRK_MAC), out, marks)    # one more: give up on segment 1
    assert len(out) == 2 + H.MAX_PEND and not st["pend"] and not st["unframed"]
    assert len(marks) == 1 and marks[0][0] == 0 and marks[0][3] == len(p)


def test_pend_byte_cap_jumps(monkeypatch):
    monkeypatch.setattr(H, "MAX_PEND_BYTES", 100)
    p = publish()                                            # 7 bytes; 14 held = 98, 15 held = 105
    st, out, marks = feed_all([(0, p)])
    for k in range(2, 16):
        H._feed(st, k * len(p), p, (float(k), k, DEV_MAC, BRK_MAC), out, marks)
    assert len(out) == 1 and not marks
    H._feed(st, 16 * len(p), p, (16.0, 16, DEV_MAC, BRK_MAC), out, marks)
    assert len(out) == 16 and len(marks) == 1 and marks[0][3] == len(p)


def test_loss_at_end_of_file_is_flushed_and_recorded(tmp_path):
    p = publish()
    fr = [to_broker(1.0, 1000, p), to_broker(2.0, 1000 + 2 * len(p), p), to_broker(3.0, 1000 + 4 * len(p), p)]
    st = {}
    ev = parse(write(tmp_path / "a.pcap", fr), stats=st)
    assert list(pubs_of(ev)["ts"]) == [1.0, 2.0, 3.0]
    assert list(st["gap_table"]["nbytes"]) == [len(p), len(p)] and st["open_at_eof"] == 1


def test_late_duplicate_syn_is_ignored(tmp_path):
    p = publish()
    syn = to_broker(0.5, 999, b"", flags=dpkt.tcp.TH_SYN)
    fr = [syn, to_broker(1.0, 1000, p), to_broker(2.0, 1000 + len(p), p), to_broker(2.5, 999, b"", flags=dpkt.tcp.TH_SYN),
          to_broker(3.0, 1000, p), to_broker(4.0, 1000 + 2 * len(p), p)]     # a retransmission of the first message
    assert list(pubs_of(parse(write(tmp_path / "a.pcap", fr)))["ts"]) == [1.0, 2.0, 4.0]


def test_new_syn_after_fin_starts_a_new_stream(tmp_path):
    p = publish()
    fr = [to_broker(1.0, 5000, p), to_broker(2.0, 5000 + len(p), b"", flags=dpkt.tcp.TH_FIN | dpkt.tcp.TH_ACK),
          to_broker(3.0, 100, b"", flags=dpkt.tcp.TH_SYN), to_broker(4.0, 101, p)]    # new connection, lower sequence
    assert list(pubs_of(parse(write(tmp_path / "a.pcap", fr)))["ts"]) == [1.0, 4.0]


def test_capture_starting_mid_message_is_unframed_until_a_segment_of_whole_messages(tmp_path):
    whole = pub_long(3000)
    fr = [to_broker(1.0, 1000, whole[1400:]), to_broker(2.0, 1000 + len(whole) - 1400, publish()),
          to_broker(3.0, 1000 + len(whole) - 1400 + 7, publish())]
    st = {}
    ev = parse(write(tmp_path / "a.pcap", fr), stats=st)
    assert list(pubs_of(ev)["ts"]) == [2.0, 3.0] and (ev["mqtt_type"] > 0).sum() == 2      # no row from the tail
    g = st["gap_table"]
    assert st["unframed"] == 1 and len(g) == 1 and g["kind"][0] == 1 and g["ts0"][0] == 1.0
    assert (g["sip"][0], g["dport"][0]) == (DEV_IP, 1883)
    part = [fr[0], to_broker(2.0, 1000 + len(whole) - 1400, publish()[:4])]      # not whole messages: still unframed
    assert len(pubs_of(parse(write(tmp_path / "b.pcap", part)))) == 0
    resync = part + [to_broker(4.0, 9000, b"", flags=dpkt.tcp.TH_SYN), to_broker(5.0, 9001, publish())]
    assert list(pubs_of(parse(write(tmp_path / "c.pcap", resync)))["ts"]) == [5.0]    # a later SYN resyncs


def test_invalid_headers_mark_unframed():
    ok = publish()
    bad = {"puback flags": b"\x41\x02\x00\x01", "puback rl 0": b"\x40\x00", "puback rl 1": b"\x40\x01\x00",
           "qos 3": bytes([0x36, 6, 0, 1, 116, 0, 1, 120]), "topic too long": bytes([0x30, 3, 0, 9, 65]),
           "topic + pid too long": bytes([0x32, 4, 0, 2, 65, 66]), "reserved 0": b"\x00\x00", "reserved 15": b"\xf0\x00",
           "pubrel flags": b"\x60\x02\x00\x01", "varint 5 bytes": bytes([0x30, 0x80, 0x80, 0x80, 0x80, 0x01])}
    for name, m in bad.items():
        st, out, marks = feed_all([(0, m + ok)])
        assert st["unframed"] and not out and marks == [(1, 0.0, 0.0, 0)], name
    st, out, marks = feed_all([(0, b"\x62\x02\x00\x01" + b"\x40\x02\x00\x05" + ok)])      # PUBREL has flags 2: valid
    assert len(out) == 2 and not marks


def test_remaining_length_of_two_bytes(tmp_path):
    fr = [to_broker(1.0, 1000, pub_long(200) + publish())]
    assert len(pubs_of(parse(write(tmp_path / "a.pcap", fr)))) == 2


def test_dup_flag_is_stored(tmp_path):
    p = publish(1, 7)
    fr = [to_broker(1.0, 1000, p), to_broker(2.0, 1000 + len(p), bytes([p[0] | 0x08]) + p[1:])]
    pub = pubs_of(parse(write(tmp_path / "a.pcap", fr)))
    assert list(pub["mqtt_dup"]) == [0, 1] and list(pub["mqtt_pid"]) == [7, 7]


def test_puback_on_another_connection_is_not_matched(tmp_path):
    fr = [to_broker(1.0, 1000, publish(1, 7)), seg(1.5, 5000, puback(7), sport=1883, dport=40001, src=BRK_IP, dst=DEV_IP, smac=BRK_MAC, dmac=DEV_MAC)]
    t, d = H.puback_delays(parse(write(tmp_path / "a.pcap", fr)), IPS)
    assert len(t) == 0 and len(d) == 0


def test_message_row_takes_the_macs_of_the_segment_that_completes_it(tmp_path):
    whole = publish(body=b"split-body")
    own = parse(write(tmp_path / "a.pcap", [to_broker(1.0, 1000, whole[:5]), to_broker(1.1, 1005, whole[5:], smac=ATT_MAC)]))
    assert len(pubs_of(own)) == 1 and pubs_of(own)["src_mac"][0] == ATT_MAC
    fwd = parse(write(tmp_path / "b.pcap", [to_broker(1.0, 1000, whole[:5], smac=ATT_MAC), to_broker(1.1, 1005, whole[5:])]))
    # a PUBLISH counts by its source IP address, whatever its source MAC (the forwarded copy during ARP spoofing)
    assert len(pubs_of(fwd)) == 1 and pubs_of(fwd)["src_mac"][0] == DEV_MAC



def test_sequence_wrap_with_out_of_order_and_duplicate_segments(tmp_path):
    ms = [publish(body=b"wrap-%d" % i) for i in range(3)]
    base = 2 ** 32 - 4
    s = [base, (base + len(ms[0])) % 2 ** 32, (base + len(ms[0]) + len(ms[1])) % 2 ** 32]     # the 2nd and 3rd are past the wrap
    syn = to_broker(0.5, base - 1, b"", flags=dpkt.tcp.TH_SYN)
    seg_ = [to_broker(1.0 + i, s[i], ms[i]) for i in range(3)]
    fr = [syn, seg_[2], seg_[1], seg_[0], seg_[1], seg_[0], seg_[2]]     # tail first, then duplicates on both sides of the wrap
    st = {}
    ev = parse(write(tmp_path / "a.pcap", fr), stats=st)
    assert list(pubs_of(ev)["ts"]) == [1.0, 2.0, 3.0] and st["gaps"] == 0 and st["unframed"] == 0 and st["open_at_eof"] == 0


def test_non_first_fragment_is_not_a_tcp_segment(tmp_path):
    def frag(ts):
        ip = dpkt.ip.IP(src=_b(DEV_IP, 4), dst=_b(BRK_IP, 4), p=dpkt.ip.IP_PROTO_TCP, data=b"A" * 40)
        ip.offset = 8
        ip.len = len(bytes(ip))
        return ts, bytes(dpkt.ethernet.Ethernet(src=_b(DEV_MAC, 6), dst=_b(BRK_MAC, 6), type=dpkt.ethernet.ETH_TYPE_IP, data=ip))
    st = {}
    ev = parse(write(tmp_path / "a.pcap", [frag(1.0), frag(2.0)]), stats=st)
    assert len(ev) == 2 and st["fragments"] == 2 and not H.retransmissions(ev, IPS, DEV_MAC).any()


def test_non_ethernet_link_raises(tmp_path):
    path = tmp_path / "raw.pcap"
    with open(path, "wb") as f:
        dpkt.pcap.Writer(f, linktype=dpkt.pcap.DLT_RAW).writepkt(b"\x45" + b"\x00" * 30, ts=1.0)
    with pytest.raises(ValueError, match="not Ethernet"):
        parse(path)


def test_ethernet_parse_errors_are_counted(tmp_path):
    st = {}
    parse(write(tmp_path / "a.pcap", [(1.0, b"\x00" * 5), seg(2.0, 1, b"zz")]), stats=st)
    assert st["parse_errors"] == 1 and st["frames"] == 2 and st["kept"] == 1


def test_stats_report_packets_and_messages_apart(tmp_path):
    st = {}
    ev = parse(write(tmp_path / "a.pcap", split_publish_frames()), stats=st)
    assert (st["kept"], st["messages"], len(ev)) == (3, 3, 6)


def test_packet_rows_match_pcap_parse_and_device_mask(tmp_path):
    arp = dpkt.arp.ARP(op=1, sha=_b(ATT_MAC, 6), spa=_b(DEV_IP, 4), tha=b"\x00" * 6, tpa=_b(BRK_IP, 4))
    arp_f = bytes(dpkt.ethernet.Ethernet(src=_b(ATT_MAC, 6), dst=b"\xff" * 6, type=dpkt.ethernet.ETH_TYPE_ARP, data=arp))
    ip6 = dpkt.ip6.IP6(src=b"\x00" * 15 + b"\x02", dst=b"\x00" * 15 + b"\x03", nxt=59, data=b"")
    ip6_f = bytes(dpkt.ethernet.Ethernet(src=_b(ATT_MAC, 6), dst=_b(DEV_MAC, 6), type=dpkt.ethernet.ETH_TYPE_IP6, data=ip6))
    udp = dpkt.udp.UDP(sport=5000, dport=5001, data=b"u" * 9)
    udp.ulen = len(bytes(udp))
    ip = dpkt.ip.IP(src=_b(DEV_IP, 4), dst=_b(BRK_IP, 4), p=dpkt.ip.IP_PROTO_UDP, data=udp)
    ip.len = len(bytes(ip))
    udp_f = bytes(dpkt.ethernet.Ethernet(src=_b(DEV_MAC, 6), dst=_b(BRK_MAC, 6), type=dpkt.ethernet.ETH_TYPE_IP, data=ip))
    fr_ip = dpkt.ip.IP(src=_b(DEV_IP, 4), dst=_b(BRK_IP, 4), p=dpkt.ip.IP_PROTO_TCP, data=b"F" * 30)
    fr_ip.offset = 8
    fr_ip.len = len(bytes(fr_ip))
    frag_f = bytes(dpkt.ethernet.Ethernet(src=_b(DEV_MAC, 6), dst=_b(BRK_MAC, 6), type=dpkt.ethernet.ETH_TYPE_IP, data=fr_ip))
    other = seg(9.0, 1, b"zz", src=0x0A000063, dst=0x0A000064, smac=0xAA0000000063, dmac=0xAA0000000064)
    frames = split_publish_frames() + [from_broker(3.0, 5000, puback(1)), (4.0, udp_f), (5.0, arp_f), (6.0, ip6_f),
                                       (7.0, frag_f), (8.0, b"\x01" * 6), other]
    path = write(tmp_path / "a.pcap", frames)
    pk, _ = parse_pcap(str(path))
    pk = pk[device_mask(pk, IPS, [DEV_MAC])]
    ev = parse(path)
    ev = ev[ev["mqtt_type"] == 0]
    ev = ev[np.argsort(ev["file_order"])]
    assert len(ev) == len(pk) == 8
    for c in ("ts", "eth_type", "src_mac", "dst_mac", "ip_ver", "src_ip", "dst_ip", "arp_spa", "arp_tpa"):
        assert (ev[c] == pk[c]).all(), c
    v4 = pk["ip_ver"] == 4
    for c in ("proto", "sport", "dport", "payload_len"):
        assert (ev[c][v4] == pk[c][v4]).all(), c


def test_capture_names_are_validated(tmp_path):
    for bad in ("../x", "a/../b", "a b", "a/", "", "a\\b", "x.", "c:x", "a/./b"):
        with pytest.raises(ValueError):
            H.parse_all([(bad, str(tmp_path / "none.pcap"), IPS, [DEV_MAC])], tmp_path / "o", jobs=1, tags=TAGS)
    pc = one(tmp_path)
    with pytest.raises(ValueError, match="repeats"):
        H.parse_all(pc + [("CAP/A", pc[0][1], IPS, [DEV_MAC])], tmp_path / "o", jobs=1, tags=TAGS)


def test_cache_does_not_skip_when_the_pcap_changes(tmp_path):
    out, pc = tmp_path / "harm", one(tmp_path)
    path = pc[0][1]
    assert H.parse_all(pc, out, jobs=1, tags=TAGS)["cap/a"][0] == "parsed"
    st = os.stat(path)
    os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns + 10 ** 9))                   # same size, new mtime
    assert H.parse_all(pc, out, jobs=1, tags=TAGS)["cap/a"][0] == "parsed"
    assert H.parse_all(pc, out, jobs=1, tags=TAGS)["cap/a"][0] == "skipped"
    write(path, retrans_frames() + [seg(9.0, 500, b"q")])                           # new size
    assert H.parse_all(pc, out, jobs=1, tags=TAGS)["cap/a"][0] == "parsed"
    assert H.parse_all(pc, out, jobs=1, tags=TAGS)["cap/a"][0] == "skipped"
    other = [("cap/a", write(tmp_path / "other.pcap", retrans_frames()), IPS, [DEV_MAC])]      # another file, same name
    assert H.parse_all(other, out, jobs=1, tags=TAGS)["cap/a"][0] == "parsed"


def test_tags_without_git_sha_never_skip(tmp_path):
    out, pc = tmp_path / "harm", one(tmp_path)
    t = {"protocol_sha256": "p"}
    assert H.parse_all(pc, out, jobs=1, tags=t)["cap/a"][0] == "parsed"
    assert H.parse_all(pc, out, jobs=1, tags=t)["cap/a"][0] == "parsed"       # without a git commit nothing is trusted
    assert not list(out.rglob("*.tmp.npz"))


def test_gap_table_is_cached(tmp_path):
    p = publish()
    fr = [to_broker(1.0, 1000, p), to_broker(2.0, 1000 + 2 * len(p), p)]
    out = tmp_path / "harm"
    pc = [("cap/g", write(tmp_path / "g.pcap", fr), IPS, [DEV_MAC])]
    meta = H.parse_all(pc, out, jobs=1, tags=TAGS)["cap/g"][1]
    g = H.load_gaps(out, "cap/g")
    assert len(g) == 1 and g["nbytes"][0] == len(p) and meta["gaps"] == 1 and "gap_table" not in meta


def test_unframed_direction_resyncs_on_a_syn_with_a_lower_sequence(tmp_path):
    fr = [to_broker(0.5, 5000, b"", flags=dpkt.tcp.TH_SYN), to_broker(1.0, 5001, b"\x41\x02\x00\x01"),      # bad PUBACK flags
          to_broker(2.0, 100, b"", flags=dpkt.tcp.TH_SYN), to_broker(3.0, 101, publish())]                 # new stream, lower seq
    st = {}
    ev = parse(write(tmp_path / "a.pcap", fr), stats=st)
    assert list(pubs_of(ev)["ts"]) == [3.0] and st["unframed"] == 1


def test_syn_later_in_the_file_than_its_first_data_is_not_a_new_stream(tmp_path):
    p = publish()
    data = [to_broker(1.0 + i, 1000 + i * len(p), p) for i in range(300)]
    fr = [data[0], to_broker(0.5, 999, b"", flags=dpkt.tcp.TH_SYN)] + data[1:]       # its ISN + 1 is where the data starts
    st = {}
    ev = parse(write(tmp_path / "a.pcap", fr), stats=st)
    assert len(pubs_of(ev)) == 300 and st["gaps"] == 0 and st["unframed"] == 0


def test_a_syn_with_another_isn_after_data_starts_a_new_stream_and_marks_the_loss(tmp_path):
    p = publish()
    data = [to_broker(1.0 + i, 1000 + i * len(p), p) for i in range(300)]
    fr = [data[0], to_broker(0.5, 998, b"", flags=dpkt.tcp.TH_SYN)] + data[1:]
    st = {}
    ev = parse(write(tmp_path / "a.pcap", fr), stats=st)
    g = st["gap_table"]
    assert len(pubs_of(ev)) == 300 and st["unframed"] == 0 and list(g["nbytes"]) == [len(p) + 1] and g["kind"][0] == 0


def test_reconnect_on_the_same_port_without_fin_frames_the_new_stream_and_marks_the_old(tmp_path):
    p = publish()
    fr = [to_broker(0.5, 1000000, b"", flags=dpkt.tcp.TH_SYN), to_broker(1.0, 1000001, p),
          to_broker(3.0, 1000001 + 2 * len(p), p),                       # the segment between is lost, this one is held
          to_broker(4.0, 500, b"", flags=dpkt.tcp.TH_SYN), to_broker(5.0, 501, p), to_broker(6.0, 501 + len(p), p),
          to_broker(7.0, 501 + 2 * len(p), p)]                           # the new stream has a lower ISN
    st = {}
    ev = parse(write(tmp_path / "a.pcap", fr), stats=st)
    g = st["gap_table"]
    assert list(pubs_of(ev)["ts"]) == [1.0, 3.0, 5.0, 6.0, 7.0]
    assert len(g) == 1 and g["kind"][0] == 0 and g["nbytes"][0] == len(p) and (g["ts0"][0], g["ts1"][0]) == (1.0, 3.0)


def test_forged_syn_far_ahead_loses_nothing_silently(tmp_path):
    p = publish()
    fr = [to_broker(0.5, 0, b"", flags=dpkt.tcp.TH_SYN), to_broker(1.0, 1, p), to_broker(2.0, 1 + len(p), p),
          to_broker(3.0, 1 << 30, b"", flags=dpkt.tcp.TH_SYN),
          to_broker(4.0, 1 + 2 * len(p), p), to_broker(5.0, 1 + 3 * len(p), p)]      # the real stream goes on
    st = {}
    ev = parse(write(tmp_path / "a.pcap", fr), stats=st)
    g = st["gap_table"]
    assert list(pubs_of(ev)["ts"]) == [1.0, 2.0]       # the first stray is dropped and marked, the second ends framing
    assert list(g["kind"]) == [0, 1] and list(g["ts0"]) == [4.0, 5.0] and g["nbytes"][0] == len(p) and st["unframed"] == 1


def test_closed_connections_keep_their_states(tmp_path):
    p = publish()
    base = [to_broker(0.5, 0, b"", flags=dpkt.tcp.TH_SYN), to_broker(1.0, 1, p)]
    rst = write(tmp_path / "r.pcap", base + [from_broker(2.0, 5000, b"", flags=dpkt.tcp.TH_RST)])
    fin = write(tmp_path / "f.pcap", base + [to_broker(2.0, 8, b"", flags=dpkt.tcp.TH_FIN)])
    both = write(tmp_path / "b.pcap", base + [to_broker(2.0, 8, b"", flags=dpkt.tcp.TH_FIN),
                                              from_broker(2.5, 5000, b"", flags=dpkt.tcp.TH_FIN)])
    ends = []
    for path in (rst, fin, both):
        st = {}
        parse(path, stats=st)
        ends.append(st["states_end"])
    assert ends == [2, 1, 2]                         # FIN and RST do not delete a state; only the cap does


def test_jump_with_a_half_built_message_is_unframed_and_makes_no_phantom_row(tmp_path):
    msg = bytes([0x30, 3 + 20 + 4 + 4]) + b"\x00\x01t" + b"A" * 20 + b"\x40\x02\x00\x07" + b"B" * 4
    s1, s3 = msg[:5], msg[25:]                       # the middle is lost; the last part begins with a valid-looking PUBACK
    assert s3[:4] == b"\x40\x02\x00\x07"
    st = {}
    ev = parse(write(tmp_path / "a.pcap", [to_broker(1.0, 1000, s1), to_broker(3.0, 1025, s3)]), stats=st)
    g = st["gap_table"]
    assert (ev["mqtt_type"] > 0).sum() == 0
    assert list(g["kind"]) == [0, 1] and g["nbytes"][0] == 20 and g["ts0"][1] == 3.0 and st["unframed"] == 1


def test_late_segment_after_fin_still_fills_and_eof_flushes_what_is_held(tmp_path):
    p = publish()
    head = [to_broker(0.5, 0, b"", flags=dpkt.tcp.TH_SYN), to_broker(1.0, 1, p), to_broker(3.0, 1 + 2 * len(p), p),
            to_broker(3.5, 1 + 3 * len(p), b"", flags=dpkt.tcp.TH_FIN)]
    st = {}
    ev = parse(write(tmp_path / "a.pcap", head + [to_broker(4.0, 1 + len(p), p)]), stats=st)
    assert list(pubs_of(ev)["ts"]) == [1.0, 3.0, 4.0] and st["gaps"] == 0 and st["open_at_eof"] == 0
    st = {}
    ev = parse(write(tmp_path / "b.pcap", head), stats=st)           # the missing segment never comes
    assert list(pubs_of(ev)["ts"]) == [1.0, 3.0] and st["gaps"] == 1 and st["open_at_eof"] == 1


def test_state_count_is_bounded_and_evicted_streams_with_held_data_are_marked(tmp_path, monkeypatch):
    monkeypatch.setattr(H, "MAX_STATES", 50)
    p = publish()
    fr = []
    for i in range(120):
        t = 10.0 * i
        fr += [to_broker(t, 0, b"", flags=dpkt.tcp.TH_SYN, sport=1000 + i), to_broker(t + 1, 1, p, sport=1000 + i),
               to_broker(t + 2, 1 + 2 * len(p), p, sport=1000 + i)]       # the segment between is lost
    st = {}
    ev = parse(write(tmp_path / "a.pcap", fr), stats=st)
    assert st["states_peak"] == 50 and st["states_end"] == 50
    assert len(pubs_of(ev)) == 240 and st["gaps"] == 120 and (st["gap_table"]["nbytes"] == len(p)).all()


@pytest.mark.parametrize("ports", [1, 4], ids=["one-port", "four-ports"])
def test_more_streams_than_the_cap_stop_the_parse(tmp_path, monkeypatch, ports):
    """4 streams to port 1883, one after the other on one port or each on its own port."""
    fr = []
    for i in range(4):
        fr += [to_broker(10.0 * i, 1000 * i, b"", flags=dpkt.tcp.TH_SYN, sport=1000 + i % ports),
               to_broker(10.0 * i + 1, 1000 * i + 1, publish(), sport=1000 + i % ports)]
    path = write(tmp_path / "a.pcap", fr)
    want = parse(path)
    monkeypatch.setattr(H, "MAX_STREAMS", 4, raising=False)
    assert np.array_equal(parse(path), want) and len(pubs_of(want)) == 4
    monkeypatch.setattr(H, "MAX_STREAMS", 3, raising=False)
    with pytest.raises(ValueError, match="a.pcap: more than 3 streams to port 1883"):
        parse(path)


def test_partial_overlap_retransmission_keeps_only_the_new_bytes(tmp_path):
    p1, p2, p3 = publish(body=b"one"), publish(body=b"two"), publish(body=b"three")
    fr = [to_broker(1.0, 1000, p1 + p2[:3]), to_broker(2.0, 1000 + len(p1), p2 + p3)]    # the 2nd repeats 3 bytes
    st = {}
    ev = parse(write(tmp_path / "a.pcap", fr), stats=st)
    assert list(pubs_of(ev)["ts"]) == [1.0, 2.0, 2.0] and st["unframed"] == 0 and st["gaps"] == 0


def test_a_message_takes_the_segment_that_completes_it(tmp_path):
    p1, p2, p3 = publish(body=b"one"), publish(body=b"two"), publish(body=b"three")
    a, b = p1 + p2[:3], p2[3:] + p3[:4]
    fr = [to_broker(1.0, 1000, a), to_broker(2.0, 1000 + len(a), b), to_broker(3.0, 1000 + len(a) + len(b), p3[4:])]
    assert list(pubs_of(parse(write(tmp_path / "a.pcap", fr)))["ts"]) == [1.0, 2.0, 3.0]


def test_a_longer_held_segment_is_not_replaced_by_a_shorter_copy(tmp_path):
    p0, p1, p2 = publish(body=b"zero"), publish(body=b"one"), publish(body=b"two")
    fr = [to_broker(0.5, 999, b"", flags=dpkt.tcp.TH_SYN), to_broker(2.0, 1000 + len(p0), p1 + p2),
          to_broker(3.0, 1000 + len(p0), p1), to_broker(4.0, 1000, p0)]            # same seq held twice, long then short
    st = {}
    ev = parse(write(tmp_path / "a.pcap", fr), stats=st)
    assert len(pubs_of(ev)) == 3 and st["gaps"] == 0


def frames3():
    return [to_broker(1.0 + i, 1000 + 7 * i, publish()) for i in range(3)]


def cut(path, n):
    raw = open(path, "rb").read()
    open(path, "wb").write(raw[:len(raw) - n] if n >= 0 else raw + b"\x00" * -n)
    return path


def test_truncated_pcap_body_and_header_are_flagged_not_raised(tmp_path):
    full = write(tmp_path / "f.pcap", frames3())
    last = len(open(full, "rb").read()) - 24 - 2 * (16 + len(frames3()[0][1]))      # bytes of the last record
    for name, n, frames in (("body", 3, 2), ("header", last - 5, 2), ("clean", 0, 3)):
        st = {}
        path = tmp_path / (name + ".pcap")
        path.write_bytes(open(full, "rb").read())
        cut(path, n)
        parse(path, stats=st)
        assert (st["frames"], st["truncated"], st["bad_records"], st["parse_errors"]) == (frames, n > 0, 0, 0), name


def test_huge_or_over_snaplen_record_is_counted_without_allocating(tmp_path):
    import tracemalloc
    full = write(tmp_path / "f.pcap", frames3())
    raw = open(full, "rb").read()
    over = tmp_path / "over.pcap"
    over.write_bytes(raw + struct.pack("<IIII", 9, 0, 0xFFFFFFF0, 0xFFFFFFF0))
    tracemalloc.start()
    st = {}
    parse(over, stats=st)
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    assert st["bad_records"] == 1 and st["truncated"] and st["parse_errors"] == 1 and st["frames"] == 3 and peak < 5e6
    snap = tmp_path / "snap.pcap"                       # snaplen 100, a record of 150 bytes
    with open(snap, "wb") as f:
        dpkt.pcap.Writer(f, snaplen=100).writepkt(b"\x00" * 150, ts=1.0)
    st = {}
    parse(snap, stats=st)
    assert st["bad_records"] == 1 and st["frames"] == 0


def test_big_endian_nanosecond_pcap_is_read(tmp_path):
    frame = seg(0.0, 1, b"zz")[1]
    path = tmp_path / "be.pcap"
    path.write_bytes(struct.pack(">IHHiIII", 0xA1B23C4D, 2, 4, 0, 0, 65535, 1)
                     + struct.pack(">IIII", 5, 500_000_000, len(frame), len(frame)) + frame)
    ev = parse(path)
    assert list(ev["ts"]) == [5.5]


def test_cache_does_not_skip_when_the_content_changes_with_the_same_size_and_mtime(tmp_path):
    out, pc = tmp_path / "harm", one(tmp_path)
    path = pc[0][1]
    assert H.parse_all(pc, out, jobs=1, tags=TAGS)["cap/a"][0] == "parsed"
    st = os.stat(path)
    raw = bytearray(open(path, "rb").read())
    raw[-1] ^= 0xFF
    open(path, "wb").write(raw)
    os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns))
    assert os.stat(path).st_size == st.st_size and os.stat(path).st_mtime_ns == st.st_mtime_ns
    assert H.parse_all(pc, out, jobs=1, tags=TAGS)["cap/a"][0] == "parsed"


def test_new_syn_marks_a_half_built_message_of_the_old_stream(tmp_path):
    p = publish()
    fr = [to_broker(0.5, 0, b"", flags=dpkt.tcp.TH_SYN), to_broker(1.0, 1, p[:3]),
          to_broker(2.0, 77, b"", flags=dpkt.tcp.TH_SYN), to_broker(3.0, 78, p)]
    st = {}
    ev = parse(write(tmp_path / "a.pcap", fr), stats=st)
    g = st["gap_table"]
    assert list(pubs_of(ev)["ts"]) == [3.0] and list(g["kind"]) == [0] and g["nbytes"][0] == 3 and g["ts0"][0] == 1.0


def test_eviction_takes_the_oldest_idle_stream_not_the_oldest_created(tmp_path, monkeypatch):
    monkeypatch.setattr(H, "MAX_STATES", 3)
    p = publish()
    syn = lambda t, sp: to_broker(t, 0, b"", flags=dpkt.tcp.TH_SYN, sport=sp)
    fr = [syn(1.0, 1), to_broker(1.1, 1, p, sport=1), syn(2.0, 2), to_broker(2.1, 1, p, sport=2), syn(3.0, 3),
          to_broker(3.1, 1, p, sport=3), to_broker(4.0, 1 + len(p), p, sport=1),    # stream 1 is active again
          syn(5.0, 4),                                                              # over the cap: stream 2 goes
          to_broker(6.0, 1 + len(p), p, sport=1)]                                   # a repeat on stream 1 is a duplicate
    ev = parse(write(tmp_path / "a.pcap", fr))
    assert len(pubs_of(ev)) == 4


def test_segments_released_together_are_framed_lowest_first(tmp_path):
    s = b"".join(publish(body=b"m%d" % i) for i in range(4))         # 4 messages of 7 bytes: starts at 0, 7, 14, 21
    seg_ = lambda ts, a, b: to_broker(ts, 1000 + a, s[a:b])
    fr = [to_broker(0.5, 999, b"", flags=dpkt.tcp.TH_SYN), seg_(2.0, 5, 15), seg_(3.0, 12, 22), seg_(5.0, 0, 12), seg_(6.0, 22, 28)]
    # 5..15 and 12..22 are held; 0..12 frees both at once, and 5..15 (lowest) must go first
    st = {}
    ev = parse(write(tmp_path / "a.pcap", fr), stats=st)
    assert list(pubs_of(ev)["ts"]) == [3.0, 5.0, 5.0, 6.0] and st["gaps"] == 0 and st["unframed"] == 0


def test_a_publish_is_complete_when_its_last_missing_byte_arrives(tmp_path):
    whole = publish(body=b"split-body")
    fr = [to_broker(0.5, 999, b"", flags=dpkt.tcp.TH_SYN), to_broker(2.0, 1005, whole[5:]), to_broker(5.0, 1000, whole[:5])]
    assert list(pubs_of(parse(write(tmp_path / "a.pcap", fr)))["ts"]) == [5.0]


def test_an_unframed_direction_follows_the_stream_so_that_data_sent_again_does_not_restart_it(tmp_path):
    fr = [to_broker(0.5, 999, b"", flags=dpkt.tcp.TH_SYN), to_broker(1.0, 1000, publish()), to_broker(2.0, 1007, b"\x00\x00"),
          to_broker(3.0, 1016, b"\x00\x00"), to_broker(4.0, 1009, publish())]       # at 4: bytes the capture lost
    assert list(pubs_of(parse(write(tmp_path / "a.pcap", fr)))["ts"]) == [1.0]


def test_a_restart_keeps_the_first_sequence_number_so_a_repeated_syn_is_no_new_stream(tmp_path):
    syn = to_broker(0.5, 999, b"", flags=dpkt.tcp.TH_SYN)
    fr = [syn, to_broker(1.0, 1000, b"\x00\x00"), to_broker(2.0, 1002, publish()),
          to_broker(3.0, 999, b"", flags=dpkt.tcp.TH_SYN), to_broker(4.0, 1009, publish())]
    st = {}
    ev = parse(write(tmp_path / "a.pcap", fr), stats=st)
    assert list(pubs_of(ev)["ts"]) == [2.0, 4.0] and st["gaps"] == 0


def test_a_repeat_after_both_fins_or_a_reset_is_not_a_second_publish(tmp_path):
    p = publish()
    fin = dpkt.tcp.TH_FIN | dpkt.tcp.TH_ACK
    a = [to_broker(1.0, 1000, p, flags=fin), from_broker(1.1, 5000, b"", flags=fin), to_broker(1.5, 1000, p, flags=fin)]
    b = [to_broker(1.0, 1000, p), from_broker(1.1, 5000, b"", flags=dpkt.tcp.TH_RST), to_broker(1.5, 1000, p)]
    for n, fr in (("a", a), ("b", b)):
        st = {}
        ev = parse(write(tmp_path / (n + ".pcap"), fr), stats=st)
        assert len(pubs_of(ev)) == 1 and st["gaps"] == 0 and st["unframed"] == 0, n


def test_one_stray_segment_far_behind_is_dropped_and_marked_but_framing_goes_on(tmp_path):
    p = publish()
    fr = [to_broker(0.5, 2 ** 30, b"", flags=dpkt.tcp.TH_SYN), to_broker(1.0, 2 ** 30 + 1, p),
          to_broker(1.5, 5, b"zz", smac=ATT_MAC), to_broker(2.0, 2 ** 30 + 8, p), to_broker(3.0, 2 ** 30 + 15, p)]
    st = {}
    ev = parse(write(tmp_path / "a.pcap", fr), stats=st)
    g = st["gap_table"]
    assert list(pubs_of(ev)["ts"]) == [1.0, 2.0, 3.0] and st["unframed"] == 0
    assert list(g["kind"]) == [0] and g["nbytes"][0] == 2 and g["ts0"][0] == 1.5


def test_two_far_behind_segments_in_a_row_end_framing_but_a_good_one_between_resets_the_count(tmp_path):
    p = publish()
    def run(order):
        fr = [to_broker(0.5, 2 ** 30, b"", flags=dpkt.tcp.TH_SYN), to_broker(1.0, 2 ** 30 + 1, p)]
        t, nxt = 2.0, 2 ** 30 + 8
        for x in order:
            fr.append(to_broker(t, 5, b"zz") if x == "s" else to_broker(t, 2 ** 30 + 1, p) if x == "d" else to_broker(t, nxt, p))
            nxt += 7 * (x == "p")
            t += 1
        st = {}
        parse(write(tmp_path / ("o" + "".join(order) + ".pcap"), fr), stats=st)
        return st["unframed"]
    assert run("ss") == 1 and run("sps") == 0 and run("sds") == 0       # d: a near duplicate also resets the count


def test_gap_rows_have_ts0_not_after_ts1(tmp_path):
    p = publish()
    fr = [to_broker(0.5, 999, b"", flags=dpkt.tcp.TH_SYN), to_broker(1.0, 1000, p), to_broker(1.5, 2 ** 30, b"zz", smac=ATT_MAC),
          to_broker(2.0, 1007, p), to_broker(3.0, 1014, p)]          # a far-ahead segment is flushed at the end
    st = {}
    parse(write(tmp_path / "a.pcap", fr), stats=st)
    g = st["gap_table"]
    assert list(g["kind"]) == [0, 1]                  # the far segment is not a message start, so framing ends there
    assert (g["ts0"][0], g["ts1"][0]) == (1.5, 3.0) and g["nbytes"][0] == 2 ** 30 - 1021


def raw_pcap(path, frames, extra=b"", magic=0xA1B2C3D4, snap=262144):
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", magic, 2, 4, 0, 0, snap, 1))
        for ts, b in frames:
            f.write(struct.pack("<IIII", int(ts), 0, len(b), len(b)) + b)
        f.write(extra)
    return path


def test_one_oversize_record_is_skipped_and_the_file_goes_on(tmp_path):
    p = publish()
    frames = [to_broker(1.0 + i, 1000 + 7 * i, p) for i in range(4)]
    frames[2] = (frames[2][0], frames[2][1] + b"\x00" * 5_000_000)    # one record over the limit
    path = raw_pcap(tmp_path / "a.pcap", frames)
    import tracemalloc
    tracemalloc.start()
    st = {}
    ev = parse(path, stats=st)
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    assert peak < 2e6                                                # the skipped record is never read
    assert list(pubs_of(ev)["ts"]) == [1.0, 2.0, 4.0] and st["bad_records"] == 1 and st["parse_errors"] == 1
    assert st["frames"] == 3 and not st["truncated"] and list(st["gap_table"]["nbytes"]) == [7]


def test_pcapng_and_modified_pcap_are_rejected_by_name(tmp_path):
    ng = tmp_path / "x.pcapng"
    ng.write_bytes(bytes.fromhex("0a0d0d0a") + b"\x00" * 40)
    with pytest.raises(ValueError, match="x.pcapng"):
        parse(ng)
    mod = raw_pcap(tmp_path / "m.pcap", [seg(1.0, 1, b"zz")], magic=0xA1B2CD34)
    with pytest.raises(ValueError, match="m.pcap"):
        parse(mod)
    empty = tmp_path / "e.pcap"
    empty.write_bytes(b"")
    with pytest.raises(ValueError, match="e.pcap"):
        parse(empty)
