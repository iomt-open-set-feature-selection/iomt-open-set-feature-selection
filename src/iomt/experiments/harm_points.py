"""Harm points of the counted attack streams (protocol/harm_rules.md, "rules" below).

Step 1: one streaming pass over each pcap, kept as device events, plus the four event counters. parse_events keeps the frames
that belong to a device (the device_mask rule). It adds one extra row per MQTT PUBLISH or PUBACK on port 1883. That row has
payload_len 0, so a message row is never a TCP segment. Each TCP packet row with the SYN flag has the SYN mark. A packet row
to port 1883 can also have three other marks. They are FIN, data that is only whole messages other than PUBLISH, and stale
data. Stale data is data that an earlier connection on the port may have sent. It is not framed.
Rows are not sorted: the counters sort by (ts, file_order). Cache: data/interim/harm/<capture>.npz.

Step 2: the signs H1-H3 as pure functions on those events, the harm point and the family summary. `run` writes
results/aggregated/harm_streams.csv and harm_families.csv; it stops before any read unless the rules, src, protocol,
results/stage1 and results/handoff are committed and clean, protocol.yaml is the frozen one, and A10 and the rules are each
signed in their own changelog row. It stops before any sign if a capture file is truncated, or unless every onset equals the
delay_origin_t of the feature tables index. The extraction runs once (rules section 7): it stops before any read of a
capture if one of the two tables is at HEAD or harm_families.csv is on disk. That table is written last: harm_streams.csv
alone on disk is a run that stopped between the two. The run then computes again and stops unless the bytes are equal.

A limit of H2: the connection is the 4-tuple. A device can connect again with the same 4-tuple and first sequence number.
Its new data then counts as retransmission, which can give a false H2 sign. harm_streams.csv counts such starts in
h2_reused_starts (attack capture, up to the end) and h2_reused_starts_ref (benign reference). harm_families.csv has the
sum of h2_reused_starts. These counts are not exact and change no sign.

    python -m iomt.experiments.harm_points [--jobs N] [--force]
"""
from __future__ import annotations

import argparse
import json
import os
import hashlib
import re
import struct
import tempfile
from array import array
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
from fractions import Fraction
from pathlib import Path

import dpkt
import numpy as np
import pandas as pd

from iomt import protocol as P
from iomt.paths import AGG, INTERIM, ensure
from iomt.streams.captures import by_id
from iomt.streams.device_map import device_ips_in, device_mask, load_inventory, outbound_mask, usable_devices
from iomt.streams.pcap_parse import CHUNK_ROWS, ip_u32, mac_u64

EV_DTYPE = np.dtype([
    ("ts", "f8"), ("file_order", "u4"), ("eth_type", "u2"), ("src_mac", "u8"), ("dst_mac", "u8"),
    ("ip_ver", "u1"), ("src_ip", "u4"), ("dst_ip", "u4"), ("proto", "u1"), ("sport", "u2"), ("dport", "u2"),
    ("arp_spa", "u4"), ("arp_tpa", "u4"), ("tcp_seq", "u4"), ("payload_len", "u4"),
    ("mqtt_type", "u1"), ("mqtt_qos", "u1"), ("mqtt_pid", "u2"), ("mqtt_dup", "u1"), ("mark", "u1"),
])
WHOLE_OTHER, SYN_SEGMENT, FIN_SEGMENT, STALE_SEGMENT = 1, 2, 4, 8      # bits of mark
# where MQTT framing is not trustworthy: kind 0 = nbytes lost between ts0 and ts1, kind 1 = direction unframed at ts0 (= ts1)
GAP_DTYPE = np.dtype([("ts0", "f8"), ("ts1", "f8"), ("sip", "u4"), ("sport", "u2"), ("dip", "u4"), ("dport", "u2"),
                      ("nbytes", "u4"), ("kind", "u1")])
MQTT_PORT = 1883       # H1 and H3 read only what the device sends to this port
UNOBSERVED_US = 300_000_000    # a longer stretch without any frame in a capture was not observed
CACHE_FORMAT = 6               # of the npz; a cache of another format is parsed again, never read
PUBLISH, PUBACK = 3, 4
MAX_MSG = 1 << 20      # a longer MQTT message ends framing for that direction
MAX_PEND = 256         # more held out-of-order segments than this (or MAX_PEND_BYTES) means the missing bytes are lost
MAX_PEND_BYTES = 1 << 20
MAX_REWIND = 1 << 24   # data this far behind the next byte is not a retransmission: the stream is not what we think it is
MAX_STATES = 100_000   # connection directions kept at once; the oldest idle one is retired when there are more
MAX_STREAMS = 1_000_000    # streams to port 1883 kept in one capture; more stop the parse: a dropped one could hide stale data
MAX_CAPLEN = 262144    # a classic-pcap record longer than this (or than the file's snaplen) ends the file
_M, _H = (1 << 32) - 1, 1 << 31    # sequence-number mask and half range
HARM_DIR = INTERIM / "harm"


def nearest_rank(x, q):
    """Nearest-rank percentile, q in percent. Exact: Fraction(str(q)) has no float error (math.ceil(0.999*1000) is 1000)."""
    xs = np.sort(np.asarray(x))
    if len(xs) == 0:
        raise ValueError("nearest_rank of an empty sample")
    f = Fraction(str(q)) / 100
    return xs[max(1, -((-f.numerator * len(xs)) // f.denominator)) - 1]


def _us(t):
    """Seconds to whole microseconds."""
    return np.rint(np.asarray(t, dtype=np.float64) * 1e6).astype(np.int64)


# ---- MQTT framing: one state per direction of a connection ----

_FIXED = {1: 0, 2: 0, 4: 0, 5: 0, 6: 2, 7: 0, 8: 2, 9: 0, 10: 2, 11: 0, 12: 0, 13: 0, 14: 0}   # type -> required flag nibble


def _new_state():
    return {"next": None, "isn": None, "anchor": None, "stray": False, "buf": bytearray(), "pend": {}, "tag": None,
            "last": None, "last_ts": None, "unframed": False}


def _whole(data):
    """The PUBLISH and PUBACK messages of data if it is exactly a whole number of valid messages, else None."""
    st, out, marks = _new_state(), [], []
    _frame(st, data, (0,), out, marks)
    return None if st["buf"] or marks else out


def _feed(st, seq, data, tag, out, marks):
    """Add one TCP segment; tag is (ts, file_order, src_mac, dst_mac). Appends (tag, type, qos, pid, dup) to out for every
    PUBLISH/PUBACK it completes, and (kind, ts0, ts1, n) to marks: kind 0 = n lost bytes skipped, kind 1 = direction unframed.
    A direction that is unframed or holds a half-built message starts again at a segment of whole messages."""
    if (st["unframed"] or st["buf"]) and not 0 < (st["next"] - seq) & _M <= MAX_REWIND:      # not a repeat
        if _whole(data) is not None:
            if st["buf"]:
                marks.append((0, st["tag"][0], tag[0], len(st["buf"])))      # the half-built message is dropped
            st.update(_new_state(), isn=st["isn"])
        elif st["unframed"]:
            st["next"] = (seq + len(data)) & _M      # follow the stream, so that a later repeat is seen as one
    _run(st, [(seq, tag, data)], out, marks)


def _run(st, todo, out, marks):
    while todo and not st["unframed"]:
        seq, tag, data = todo.pop()
        if st["next"] is None:
            st["next"] = st["anchor"] = seq
        nxt = st["next"]
        rel = (seq - nxt) & _M
        if rel >= _H:                            # starts before the next byte: a retransmission, keep only new bytes
            old = (nxt - seq) & _M
            if old > MAX_REWIND:                 # not a retransmission: one stray is dropped and marked, two in a row end framing
                if st["stray"]:
                    _bad(st, marks, tag[0])
                else:
                    st["stray"] = True
                    marks.append((0, tag[0], tag[0], len(data)))
                continue
            st["stray"] = False
            if old >= len(data):
                continue
            data = data[old:]
        elif rel:                                # a gap: hold the segment until the bytes before it arrive
            st["stray"] = False
            if seq not in st["pend"] or len(st["pend"][seq][1]) < len(data):
                st["pend"][seq] = (tag, data)
            if len(st["pend"]) > MAX_PEND or sum(len(v[1]) for v in st["pend"].values()) > MAX_PEND_BYTES:
                _jump(st, marks)                 # too much held: give up on the missing bytes
                todo += _release(st)
            continue
        st["stray"] = False
        _frame(st, data, tag, out, marks)
        st["next"] = (nxt + len(data)) & _M
        st["last_ts"] = tag[0]
        todo += _release(st)
    if st["unframed"]:
        st["buf"].clear()
        st["pend"].clear()


def _release(st):
    """Pop the held segments that are now in order or now old, lowest first when popped from the end."""
    nxt = st["next"]
    ks = [k for k in st["pend"] if not 0 < (k - nxt) & _M < _H]
    ks.sort(key=lambda k: -(((k - nxt + _H) & _M) - _H))
    return [(k, *st["pend"].pop(k)) for k in ks]


def _jump(st, marks):
    """Continue at the lowest held segment; the bytes before it are lost. With a half-built message the new bytes start at an
    unknown place in a message, so the direction is unframed until it starts again (a limit: a lost message start with an empty
    buffer cannot be seen here, only a bad header will show it)."""
    nxt = st["next"]
    k = min(st["pend"], key=lambda k: (k - nxt) & _M)
    t1 = st["pend"][k][0][0]
    since = st["tag"][0] if st["buf"] else st["last_ts"]         # a half-built message is lost from its first byte
    marks.append((0, t1 if since is None else since, t1, (k - nxt) & _M))
    st["next"] = k
    if st["buf"]:
        _bad(st, marks, t1)
    st["buf"].clear()


def _flush(st, out, marks):
    """End of the stream (or FIN/RST): every held segment is now known to be behind a loss."""
    while st["pend"] and not st["unframed"]:
        _jump(st, marks)
        _run(st, _release(st), out, marks)


def _retire(st, out, marks):
    """The stream ends before the capture does (new SYN, eviction): held segments are behind a loss, a half message is lost."""
    _flush(st, out, marks)
    if st["buf"] and not st["unframed"]:
        marks.append((0, st["tag"][0], st["last_ts"], len(st["buf"])))      # from its first byte to the last one seen
    st["buf"].clear()


def _bad(st, marks, ts=None):
    """Mark the direction unframed at ts (default: where the bad message started); a later SYN or a segment of whole
    messages resyncs it."""
    ts = st["tag"][0] if ts is None else ts
    st["unframed"] = True
    marks.append((1, ts, ts, 0))


def _frame(st, data, tag, out, marks):
    """Cut the buffered bytes into messages. A PUBLISH has the tag of the segment that completes it: the latest one that
    holds some of its bytes."""
    buf = st["buf"]
    if not buf:
        st["tag"] = st["last"] = tag             # a message starts in this segment
    st["last"] = max(st["last"], tag)
    buf += data
    while buf:
        t, fl = buf[0] >> 4, buf[0] & 15
        if t in (0, 15) or (t in _FIXED and fl != _FIXED[t]) or (t == PUBLISH and fl >> 1 & 3 == 3):
            return _bad(st, marks)
        rl, mult, i = 0, 1, 1
        while i < len(buf):
            b = buf[i]
            rl += (b & 127) * mult
            i += 1
            if not b & 128:
                break
            mult *= 128
            if mult > 128 ** 3:
                return _bad(st, marks)
        else:
            return                               # the length field is not complete yet
        total = i + rl
        if total > MAX_MSG or (t in (PUBLISH, PUBACK) and rl < 2):
            return _bad(st, marks)
        if len(buf) < total:
            return
        if t == PUBLISH:
            qos = fl >> 1 & 3
            tl = int.from_bytes(buf[i:i + 2], "big")
            if 2 + tl + 2 * (qos > 0) > rl:      # topic (and packet id) must fit inside the message
                return _bad(st, marks)
            pid = int.from_bytes(buf[i + 2 + tl:i + 4 + tl], "big") if qos else 0
            out.append((st["last"], t, qos, pid, fl >> 3 & 1))
        elif t == PUBACK:
            out.append((st["tag"], t, 0, int.from_bytes(buf[i:i + 2], "big"), 0))
        del buf[:total]                          # buffer freed per message
        st["tag"] = st["last"] = tag             # any bytes left start in this segment


def _overlaps(seq, n, lo, hi):
    """Whether the n sequence numbers from seq and those from lo to hi (excluded) have one in common."""
    return (seq - lo) & _M < (hi - lo) & _M or (lo - seq) & _M < n


def _mark(st, spans, flags, seq, payload):
    """The mark of a segment to port 1883, before st (the framing state of its direction) gets it. spans: [first, end) of the
    sequence numbers of each stream of the direction, one per SYN, the current one last; updated here. Data that overlaps an
    earlier stream and does not come next in order is stale."""
    mark = FIN_SEGMENT if flags & dpkt.tcp.TH_FIN else 0
    if flags & dpkt.tcp.TH_SYN:
        mark |= SYN_SEGMENT
        if spans[-1]:                            # the stream before it sent data
            spans.append(None)
    n = len(payload)
    if not n:
        return mark
    nxt = None if st is None else st["next"]
    if seq != nxt and any(_overlaps(seq, n, *x) for x in spans[:-1] if x):
        return mark | STALE_SEGMENT
    lo, hi = spans[-1] or (seq, seq)
    spans[-1] = (seq if 0 < (lo - seq) & _M < _H else lo, (seq + n) & _M if 0 < (seq + n - hi) & _M < _H else hi)
    repeat = nxt is not None and 0 < (nxt - seq) & _M <= MAX_REWIND
    # in a half-built message, new bytes that read as whole messages can be its end
    if (st is None or not st["buf"] or repeat) and (w := _whole(payload)) is not None and all(m[1] != PUBLISH for m in w):
        mark |= WHOLE_OTHER
    return mark


def _msg_rows(key, out):
    sip, sport, dip, dport = key
    return [(tag[0], tag[1], 0x0800, tag[2], tag[3], 4, sip, dip, 6, sport, dport, 0, 0, 0, 0, mt, qos, pid, dup, 0)
            for tag, mt, qos, pid, dup in out]


def _gap_rows(key, marks):
    return [(min(t0, t1), max(t0, t1), *key, nb, kind) for kind, t0, t1, nb in marks]


# ---- pcap records: classic pcap only, read here so a bad length never allocates ----

_MAGIC = {b"\xd4\xc3\xb2\xa1": ("<", 1e6), b"\xa1\xb2\xc3\xd4": (">", 1e6),
          b"\x4d\x3c\xb2\xa1": ("<", 1e9), b"\xa1\xb2\x3c\x4d": (">", 1e9)}


def _records(f, info):
    """Iterator of (ts, frame). info gets linktype now, bad_records (records skipped for their length) and truncated."""
    h = f.read(24)
    m = _MAGIC.get(h[:4])
    if m is None:
        raise ValueError(f"{f.name}: not a classic pcap (magic {h[:4].hex() or 'missing'}); pcapng and modified pcap are not read")
    if len(h) < 24:
        raise ValueError(f"{f.name}: pcap global header is cut short")
    e, div = m
    snap, info["linktype"] = struct.unpack_from(e + "II", h, 16)
    return _classic(f, e, div, min(snap, MAX_CAPLEN) if snap else MAX_CAPLEN, info)


def _classic(f, e, div, limit, info):
    unpack, read = struct.Struct(e + "IIII").unpack, f.read
    size, pos = os.fstat(f.fileno()).st_size, 24
    info["bad_records"] = 0
    while True:
        h = read(16)
        if len(h) < 16:
            info["truncated"] = bool(h)          # nothing left is a clean end; part of a header is a cut file
            return
        sec, frac, cap, _ = unpack(h)
        pos += 16 + cap
        if pos > size:
            info["truncated"] = True
            info["bad_records"] += cap > limit   # a hostile length that runs past the end is also a bad record
            return
        if cap > limit:
            info["bad_records"] += 1             # skip this record, keep the file
            f.seek(cap, 1)
            continue
        yield sec + frac / div, read(cap)


# ---- one pass over a pcap ----

def parse_events(pcap_path, device_ips, device_macs, stats=None):
    """Device events of one pcap as an EV_DTYPE array. stats (a dict) receives frames, kept (packet rows), messages,
    parse_errors, fragments, unframed (directions that lost framing), gaps (lost-byte jumps), open_at_eof (directions with
    held or half-built data at the end), states_peak / states_end (connection directions kept), truncated (the file ends
    inside a record), bad_records (records longer than allowed are skipped and counted in parse_errors), t_first (the time
    of the first record in the file), t_min / t_max (the smallest and largest record time), silences (the [start, end] microseconds of each stretch of more than
    UNOBSERVED_US without any record) and gap_table (a GAP_DTYPE array: where framing lost bytes or was lost)."""
    ipset = {int(i) for i in device_ips}
    macset = {int(m) for m in device_macs}
    rows, chunks, states, grows = [], [], {}, []   # states: key (sip, sport, dip, dport), the 4-tuple (harm_rules section 3) -> framing state
    spans = {}                                     # the same key, to port 1883: see _mark
    n = nmsg = nfrag = errors = peak = more = 0     # more: streams in spans after the first one of each key
    info = {}
    times = array("d")                             # every record, device frame or not

    def collect(key, out, marks):
        nonlocal nmsg
        rows.extend(_msg_rows(key, out))
        grows.extend(_gap_rows(key, marks))
        nmsg += len(out)

    with open(pcap_path, "rb", buffering=1 << 20) as f:
        rd = _records(f, info)
        if info["linktype"] != dpkt.pcap.DLT_EN10MB:
            raise ValueError(f"{pcap_path}: link type {info['linktype']} is not Ethernet")
        for ts, buf in rd:
            n += 1
            times.append(ts)
            try:
                eth = dpkt.ethernet.Ethernet(buf)
            except Exception:
                errors += 1
                continue
            smac, dmac = mac_u64(eth.src), mac_u64(eth.dst)
            d = eth.data
            ipver = sip = dip = proto = sport = dport = spa = tpa = seq = plen = 0
            l4 = None
            if isinstance(d, dpkt.ip.IP):
                ipver, sip, dip, proto, l4 = 4, ip_u32(d.src), ip_u32(d.dst), d.p, d.data
                keep = sip in ipset or dip in ipset
            elif isinstance(d, dpkt.arp.ARP):
                if len(d.spa) == 4 and len(d.tpa) == 4:
                    spa, tpa = ip_u32(d.spa), ip_u32(d.tpa)
                keep = smac in macset or dmac in macset or spa in ipset or tpa in ipset
            else:
                ipver = 6 if isinstance(d, dpkt.ip6.IP6) else 0
                keep = smac in macset or dmac in macset
            if not keep:
                continue
            payload = b""
            if isinstance(l4, dpkt.tcp.TCP):
                sport, dport, seq, payload = l4.sport, l4.dport, l4.seq, l4.data
                plen = len(payload)
            elif isinstance(l4, dpkt.udp.UDP):
                sport, dport, plen = l4.sport, l4.dport, len(l4.data)
            elif isinstance(l4, (bytes, bytearray)):
                plen = len(l4)
                nfrag += bool(d.offset)    # a non-first fragment: bytes only, never a TCP segment
            fo = n - 1
            mark = 0
            if dport == MQTT_PORT and isinstance(l4, dpkt.tcp.TCP):
                key = (sip, sport, dip, dport)
                own = spans.setdefault(key, [None])
                more -= len(own)
                mark = _mark(states.get(key), own, l4.flags, seq, payload)
                more += len(own)
                if len(spans) + more > MAX_STREAMS:
                    raise ValueError(f"{pcap_path}: more than {MAX_STREAMS} streams to port {MQTT_PORT}")
            elif isinstance(l4, dpkt.tcp.TCP) and l4.flags & dpkt.tcp.TH_SYN:
                mark = SYN_SEGMENT                   # on every port: see reused_starts
            rows.append((ts, fo, eth.type or 0, smac, dmac, ipver, sip, dip, proto, sport, dport, spa, tpa,
                         seq, plen, 0, 0, 0, 0, mark))
            if isinstance(l4, dpkt.tcp.TCP) and MQTT_PORT in (sport, dport):
                key = (sip, sport, dip, dport)
                st = states.get(key)
                out, marks = [], []
                if l4.flags & dpkt.tcp.TH_SYN:   # a new connection: its bytes start at seq + 1
                    if st is not None and st["isn"] is None and st["anchor"] == (seq + 1) & _M:
                        st["isn"] = seq                      # the SYN of a stream anchored on its first data (SYN later in the file)
                    elif st is None or st["isn"] != seq:     # the same ISN again is a repeated SYN; any other is a new stream
                        if st is not None:
                            _retire(st, out, marks)          # port reuse, a reboot or a forged SYN: close the old stream
                            collect(key, out, marks)
                            out, marks = [], []
                        st = _new_state()
                        st["isn"], st["next"], st["last_ts"] = seq, (seq + 1) & _M, ts
                elif st is None:
                    # shortcut: a connection already open at capture start is anchored on its first segment seen, so
                    # segments that arrive before it are lost; a wrong anchor shows as unframed, then only a SYN resyncs.
                    st = _new_state()
                states.pop(key, None)
                states[key] = st                 # last in dict order = most recently active
                if plen and not mark & STALE_SEGMENT:
                    _feed(st, seq, payload, (ts, fo, smac, dmac), out, marks)
                # FIN and RST change nothing: a closed direction keeps its state (a late repeat stays a duplicate, a late
                # segment still fills a gap) until the cap evicts it, or a SYN or the end of the file flushes it
                collect(key, out, marks)
                while len(states) > MAX_STATES:
                    k = next(iter(states))       # the oldest idle direction
                    o2, m2 = [], []
                    _retire(states.pop(k), o2, m2)
                    collect(k, o2, m2)
                if len(states) > peak:
                    peak = len(states)
            if len(rows) >= CHUNK_ROWS:
                chunks.append(np.array(rows, dtype=EV_DTYPE))
                rows.clear()
    errors += info["bad_records"]
    open_eof, states_end = 0, len(states)
    for key, st in states.items():
        open_eof += bool(st["pend"] or st["buf"])
        out, marks = [], []
        _flush(st, out, marks)
        if st["buf"] and not st["unframed"]:
            _bad(st, marks)                      # still incomplete at the end: unframed from its first byte
        collect(key, out, marks)
    chunks.append(np.array(rows, dtype=EV_DTYPE))
    ev = np.concatenate(chunks)
    gaps = np.array(grows, dtype=GAP_DTYPE)
    if stats is not None:
        t = np.sort(np.frombuffer(times, dtype=np.float64))
        tu = _us(t)
        stats.update(t_first=times[0] if n else None, t_min=float(t[0]) if n else None, t_max=float(t[-1]) if n else None,
                     silences=[[int(tu[i]), int(tu[i + 1])] for i in np.flatnonzero(np.diff(tu) > UNOBSERVED_US)])
        stats.update(frames=n, kept=len(ev) - nmsg, messages=nmsg, parse_errors=errors, fragments=nfrag,
                     unframed=int((gaps["kind"] == 1).sum()), gaps=int((gaps["kind"] == 0).sum()),
                     open_at_eof=open_eof, states_peak=peak, states_end=states_end,
                     truncated=bool(info.get("truncated")), bad_records=info["bad_records"], gap_table=gaps)
    return ev


# ---- counters ----

def _sorted(ev, m):
    r = ev[m]
    return r[np.lexsort((r["file_order"], r["ts"]))]


def _ips(ips):
    return np.asarray(sorted(ips), dtype=np.uint32)


def _from_device(ev, ips, mac):
    """Rows sent by the device: its source IP and its own MAC (H2 segments, and whether it sent anything at all)."""
    return np.isin(ev["src_ip"], _ips(ips)) & (ev["src_mac"] == mac)


def retransmissions(ev, ips, mac):
    """Bool per row: a device TCP segment (parsed as TCP, so a port) with payload whose sequence number an earlier device segment on the same 4-tuple had."""
    out = np.zeros(len(ev), dtype=bool)
    idx = np.flatnonzero(_from_device(ev, ips, mac) & (ev["proto"] == 6) & (ev["payload_len"] > 0) & (ev["sport"] > 0))
    idx = idx[np.lexsort((ev["file_order"][idx], ev["ts"][idx]))]
    # harm_rules section 3, H2: "same connection" is the same 4-tuple
    key = pd.DataFrame({c: ev[c][idx] for c in ("src_ip", "dst_ip", "sport", "dport", "tcp_seq")})
    out[idx[key.duplicated().to_numpy()]] = True
    return out


def reused_starts(ev, ips, mac):
    """Bool per row: a device SYN that repeats the number of an earlier device SYN on the same 4-tuple. Device data must come
    between the latest such SYN and this one, in the order (ts, file_order). H2 can take the data that follows for
    retransmissions. The count is not exact: a late SYN copy adds one, and an incomplete capture can hide a start. It changes
    no sign."""
    out = np.zeros(len(ev), dtype=bool)
    idx = np.flatnonzero(_from_device(ev, ips, mac) & (ev["proto"] == 6) & (ev["sport"] > 0))
    idx = idx[np.lexsort((ev["file_order"][idx], ev["ts"][idx]))]
    tuple4 = ["src_ip", "dst_ip", "sport", "dport"]
    d = pd.DataFrame({c: ev[c][idx] for c in (*tuple4, "tcp_seq")})
    d["data"] = (ev["payload_len"][idx] > 0).astype(np.int64)
    d["upto"] = d.groupby(tuple4)["data"].cumsum()     # data segments of the 4-tuple, this row included
    syn = (ev["mark"][idx] & SYN_SEGMENT) != 0
    s = d[syn]
    latest = s.groupby([*tuple4, "tcp_seq"])["upto"].shift()
    out[idx[syn]] = (s["upto"] - s["data"] > latest).to_numpy()      # false where there is no earlier SYN
    return out


def publishes(ev, ips):
    """PUBLISH message rows the device sends to port 1883, sorted by (ts, file_order). By source IP whatever the source MAC:
    during ARP spoofing the capture can hold only the copy the attacker forwards."""
    return _sorted(ev, np.isin(ev["src_ip"], _ips(ips)) & (ev["mqtt_type"] == PUBLISH) & (ev["dport"] == MQTT_PORT))


def puback_delays(ev, ips):
    """(publish_times, delays) for device QoS 1 PUBLISH messages. A PUBACK answers only the latest PUBLISH at or before it
    with its packet id on its connection; a PUBLISH takes its first such PUBACK. A PUBLISH with no PUBACK is left out."""
    pub = publishes(ev, ips)
    pub = pub[pub["mqtt_qos"] == 1]
    ack = _sorted(ev, np.isin(ev["dst_ip"], _ips(ips)) & (ev["mqtt_type"] == PUBACK))
    left = pd.DataFrame({"ts": ack["ts"], "a": ack["dst_ip"], "b": ack["dport"], "c": ack["src_ip"], "d": ack["sport"],
                         "pid": ack["mqtt_pid"], "ack_ts": ack["ts"]})
    right = pd.DataFrame({"ts": pub["ts"], "a": pub["src_ip"], "b": pub["sport"], "c": pub["dst_ip"], "d": pub["dport"],
                          "pid": pub["mqtt_pid"], "pub_ts": pub["ts"], "i": np.arange(len(pub))})
    m = pd.merge_asof(left, right, on="ts", by=["a", "b", "c", "d", "pid"], direction="backward")
    m = m.dropna(subset=["pub_ts"]).drop_duplicates("i").sort_values("i")
    return m["pub_ts"].to_numpy(), (m["ack_ts"] - m["pub_ts"]).to_numpy()


# ---- cache and parallel parse ----

def default_tags():
    """Protocol SHA and the git commit; git_sha is None when src or protocol have uncommitted changes (never skips then)."""
    from iomt.validity.run_length_k import _git
    dirty = _git("status", "--porcelain", "--untracked-files=all", "--", "src", "protocol")
    return {"protocol_sha256": P.sha256(), "git_sha": None if dirty else _git("rev-parse", "HEAD")}


def cache_path(outdir, name):
    return Path(outdir) / (name + ".npz")


def load_events(outdir, name):
    z = np.load(cache_path(outdir, name), allow_pickle=False)
    meta = json.loads(str(z["meta"]))
    if meta.get("tags", {}).get("cache_format") != CACHE_FORMAT:
        raise ValueError(f"{name}: a cache of another format; parse it again")
    return z["ev"], meta


def load_gaps(outdir, name):
    return np.load(cache_path(outdir, name), allow_pickle=False)["gaps"]


_NAME_PART = re.compile(r"[A-Za-z0-9_.~-]+")


def _check_names(names):
    """A name is a path under outdir: each / part is [A-Za-z0-9_.~-]+ and not . or ..; no two names differ only by case."""
    seen = set()
    for n in names:
        if not all(_NAME_PART.fullmatch(p) and not p.endswith(".") for p in n.split("/")):
            raise ValueError(f"bad capture name {n!r}")
        if n.lower() in seen:
            raise ValueError(f"capture name {n!r} repeats another name (case ignored)")
        seen.add(n.lower())


def _job(a):
    """Parse one capture into its npz unless the tags in the existing file match."""
    name, path, ips, macs, outdir, tags, force = a
    s = os.stat(path)
    with open(path, "rb") as f:
        sha = hashlib.file_digest(f, "sha256").hexdigest()
    tags = {**tags, "cache_format": CACHE_FORMAT, "ips": sorted(int(i) for i in ips), "macs": sorted(int(m) for m in macs), "pcap": os.path.abspath(path),
            "size": s.st_size, "mtime_ns": s.st_mtime_ns, "sha256": sha, "dpkt": dpkt.__version__}
    op = cache_path(outdir, name)
    if op.exists() and not force and tags.get("git_sha") is not None:
        try:
            meta = load_events(outdir, name)[1]
        except Exception:
            meta = {}                            # an unreadable file is re-parsed
        if meta.get("tags") == tags:
            return name, "skipped", meta
    stats = {}
    ev = parse_events(path, ips, macs, stats)
    gaps = stats.pop("gap_table")
    meta = {"tags": tags, **stats}
    op.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=op.parent, prefix=op.stem + ".", suffix=".tmp.npz")
    os.close(fd)
    try:
        np.savez_compressed(tmp, ev=ev, gaps=gaps, meta=np.array(json.dumps(meta)))
        os.replace(tmp, op)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
    return name, "parsed", meta


def parse_all(pcaps, outdir=HARM_DIR, jobs=None, force=False, tags=None):
    """pcaps: list of (name, pcap_path, device_ips, device_macs). Returns {name: (status, meta)}.

    One pcap per worker, biggest first. A cached file is reused only if its tags (protocol SHA, git commit, ips, macs, pcap path, size, mtime, SHA-256, dpkt version) match."""
    pcaps = list(pcaps)
    _check_names([n for n, *_ in pcaps])
    tags = tags or default_tags()
    args = sorted(((n, str(p), ips, macs, outdir, tags, force) for n, p, ips, macs in pcaps),
                  key=lambda a: -os.path.getsize(a[1]))
    jobs = jobs or min(os.cpu_count() or 1, len(args))
    if jobs <= 1:
        res = [_job(a) for a in args]
    else:
        with ProcessPoolExecutor(jobs) as ex:
            res = list(ex.map(_job, args))
    return {n: (s, m) for n, s, m in res}


# ---- signs H1-H3 and the harm point ----
# Times are integer microseconds here (a harm time may end in .5), so "more than 3 times the median", "at the onset" and
# "at the end" are exact.
# The signs and the harm point follow protocol/harm_rules.md. By the evidence rules of its section 3, a sign is not
# assessable where the capture leaves room for a PUBLISH that was not framed (_unclear).

# declared values, harm_rules section 6 (the floor of 1: section 3; 1 s onset window: section 2; case study: section 5)
H1_FACTOR = 3                  # H1: times the median gap
PERCENTILE = 99.9              # H2 and H3, nearest rank
H1_MIN_REF = 20                # PUBLISH messages in the benign reference, equal times counted once
H3_MIN_REF = 20                # matched delays in the benign reference
H2_MIN_BLOCKS = 100            # TCP blocks in the benign reference
H2_BLOCK_US = 10_000_000
H2_FLOOR = 1
ONSET_WINDOW_US = 1_000_000
CASE_STUDY_BELOW = 5

BENIGN = "attacks/train/Benign_train"
COUNTED = {"recon": 31, "arp_spoofing": 7, "malformed_mqtt": 2}    # rules section 2 (GATE_REPORT row 3)
RULES = "protocol/harm_rules.md"
STAGE1_FILES = ("attack_inventory.json", "device_inventory.json")
ONSETS = "results/handoff/feature_tables_index.csv"
TABLES = ("harm_streams.csv", "harm_families.csv")     # in results/aggregated, in the order of writing


def onset_end(ev, ips, mac, att_macs, t_first):
    """(onset, end, attacker packets) in microseconds. Onset: start of the 1 s window, counted from the first record of the
    capture file (t_first, as build.attack_windows), that holds the first attacker packet to the device (A8). End: the last
    one."""
    att = ((ev["mqtt_type"] == 0) & np.isin(ev["src_mac"], np.asarray(att_macs, dtype=np.uint64))
           & device_mask(ev, ips, [mac]) & ~outbound_mask(ev, ips, [mac]))
    t = _us(ev["ts"][att])
    if not len(t):
        raise ValueError("no attacker packet to the device in the capture")
    a = int(_us(t_first))
    return a + (int(t.min()) - a) // ONSET_WINDOW_US * ONSET_WINDOW_US, int(t.max()), len(t)


def _unobserved(a, b, silences):
    """Whether each interval from a to b holds time that was not observed: it overlaps a silence of the capture. Such a
    gap, delay or block does not count, in the benign reference or in the attack."""
    s = np.asarray(silences, dtype=np.int64).reshape(-1, 2)
    return ((np.asarray(a)[..., None] < s[:, 1]) & (np.asarray(b)[..., None] > s[:, 0])).any(axis=-1)


def _block_of(ts, start, n):
    """The block index of each time that is in one of the n full blocks [start + 10k, start + 10(k + 1))."""
    k = (_us(ts) - start) // H2_BLOCK_US
    return k[(k >= 0) & (k < n)]


def _delays(ev, ips):
    """(publish time, PUBACK time) in microseconds for the matched device QoS 1 PUBLISH messages."""
    t, d = puback_delays(ev, ips)
    return _us(t), _us(t + d)


def reference(ev, ips, mac, span, silences, t_first):
    """The device's benign reference from the Benign_train events (span: earliest and latest record), or None if the device
    sent no IPv4 packet there. The H2 blocks start at t_first, the first record of the file, as the attack windows do. A record
    before it is in no block."""
    sent = _from_device(ev, ips, mac)
    if not sent.any():
        return None
    start, stop = (int(x) for x in _us(span))
    t = np.unique(_us(publishes(ev, ips)["ts"]))              # equal times count once
    all_gaps = np.diff(t)
    gaps = all_gaps[~_unobserved(t[:-1], t[1:], silences)]     # for the median; the long gaps need less, as in h1
    median = float(np.median(gaps)) if len(gaps) else None
    observed = stop - start - sum(b - a for a, b in silences)
    limit, u = H1_FACTOR * (median or 0), _unclear(ev, ips)
    over = (all_gaps > limit) & ~_unobserved(t[:-1], t[:-1] + limit, silences)
    long = sum(not _hidden(u, p, p + limit) for p in t[:-1][over])
    first = int(_us(t_first))
    n = max(0, (stop - first) // H2_BLOCK_US)
    seg = sent & (ev["proto"] == 6) & (ev["sport"] > 0) & (ev["payload_len"] > 0)
    blocks = np.unique(_block_of(ev["ts"][seg], first, n))
    blocks = blocks[~_unobserved(first + blocks * H2_BLOCK_US, first + (blocks + 1) * H2_BLOCK_US, silences)]
    counts = np.bincount(_block_of(ev["ts"][retransmissions(ev, ips, mac)], first, n), minlength=n)[blocks]
    p, a = _delays(ev, ips)
    delays = (a - p)[~_unobserved(p, a, silences)]
    return {"h1_n": len(t), "h1_median_us": median,
            # benign gaps longer than 3 medians per observed hour; read beside an H1 harm, changes no sign
            "h1_gaps_per_hour": None if median is None or observed <= 0 else long * 3_600_000_000 / observed,
            "h2_n_blocks": len(blocks),
            "h2_reused_starts": int(reused_starts(ev, ips, mac).sum()),
            "h2_thr": max(H2_FLOOR, int(nearest_rank(counts, PERCENTILE))) if len(blocks) else None,
            "h3_n": len(delays),
            "h3_p999_us": int(nearest_rank(delays, PERCENTILE)) if len(delays) else None}


def _unclear(ev, ips):
    """[start, end] microseconds of each stretch that may hide a device PUBLISH to port 1883: the time before a segment with
    missing bytes in front of it (from 0 for the first segment of a connection seen without its SYN), each data segment
    that neither completes a PUBLISH nor is only whole other messages, each stale segment, each segment of only old data with
    other boundaries, and a SYN that comes again after data."""
    m = np.isin(ev["src_ip"], _ips(ips)) & (ev["dport"] == MQTT_PORT) & (ev["proto"] == 6)
    completes = ev["file_order"][m & (ev["mqtt_type"] == PUBLISH)]
    seg = _sorted(ev, m & (ev["mqtt_type"] == 0))
    t = _us(seg["ts"])
    repeat = np.zeros(len(seg), dtype=bool)          # data sent again: it hides nothing and moves nothing
    sent = defaultdict(set)                          # per connection, since its last SYN: (sequence number, length) of data
    begun = set()                                    # (connection, sequence number) of all data
    ndata, syns = Counter(), defaultdict(dict)       # per connection: data segments so far; per SYN number, those not its own
    nxt, last, lost = {}, {}, []                     # per connection: the next sequence number, the time of its last segment
    for i, (sip, sport, dip, seq, n, mark) in enumerate(zip(*(seg[c].tolist() for c in (
            "src_ip", "sport", "dst_ip", "tcp_seq", "payload_len", "mark")))):
        key, syn, fin = (sip, sport, dip), bool(mark & SYN_SEGMENT), bool(mark & FIN_SEGMENT)
        if mark & STALE_SEGMENT:
            lost.append((t[i], t[i]))
            begun.add((key, seq))                    # a SYN that comes again after it comes after data
            ndata[key] += 1
            continue
        if n:
            repeat[i] = (seq, n) in sent[key]
            if repeat[i]:
                continue
        if syn:
            sent[key].clear()
            again = seq in syns[key]
            # data before the first SYN of a connection may be its own; data before a later new number is not
            before = syns[key].setdefault(seq, ndata[key] if syns[key] else 0)
            # a late copy, or a new connection with the same numbers: data starts at ISN + 1 (the first SYN may not be
            # captured), or this SYN was here before and there is data for it
            if (key, (seq + 1) & _M) in begun or again and ndata[key] > before:
                lost.append((t[i], t[i]))
        else:
            behind = (nxt[key] - seq) & _M if key in nxt else None
            if behind is not None and not n and 0 < behind < _H:     # a keep-alive, or an old ACK or FIN: nothing is missing
                if behind == 1:
                    last[key] = t[i]                 # a keep-alive: nothing was sent before it that we lack
                continue
            if behind is None or behind > n:         # bytes are missing in front of it, or it is another stream
                lost.append((last.get(key, 0), t[i]))
            elif n and behind == n:                  # only old data, with other boundaries; no bytes are missing in front of it
                lost.append((t[i], t[i]))
        if n:
            sent[key].add((seq, n))
            begun.add((key, seq))
            ndata[key] += 1
        nxt[key] = (seq + n + syn + fin) & _M
        last[key] = t[i]
    data = (seg["payload_len"] > 0) & (seg["mark"] & (WHOLE_OTHER | STALE_SEGMENT) == 0) & ~repeat
    data &= ~np.isin(seg["file_order"], completes)
    return np.concatenate([np.asarray(lost, dtype=np.int64).reshape(-1, 2), np.stack([t[data]] * 2, 1)])


def _hidden(u, a, b):
    """Whether a stretch of u touches the time after a, up to b."""
    return bool(((u[:, 1] > a) & (u[:, 0] <= b)).any())


# each sign returns (does it apply to this stream, earliest harm time or None)

def h1(ev, ips, ref, onset, end, silences):
    """Telemetry gap. A gap starts only at a PUBLISH; one to a PUBLISH after the end runs to the end, so its harm time is
    never after the end. It applies only with a PUBLISH from 3 medians before the onset to the end, and not if a PUBLISH may
    be hidden before the harm time. Only the time from the PUBLISH to the harm time must be observed."""
    if ref is None or ref["h1_n"] < H1_MIN_REF or ref["h1_median_us"] is None:
        return False, None
    limit = H1_FACTOR * ref["h1_median_us"]
    t = np.unique(_us(publishes(ev, ips)["ts"]))
    t, u = t[t <= end], _unclear(ev, ips)
    # a PUBLISH hidden from 3 medians before the onset on (that instant included) has a harm time that counts
    if not (t >= onset - limit).any() or (t[0] > onset and _hidden(u, onset - limit - 1, t[0])):
        return False, None
    after = np.append(t[1:], end)
    long = (after - t > limit) & (after > onset)
    for p, a, seen in zip(t[long], after[long], ~_unobserved(t[long], t[long] + limit, silences)):
        harm = p + limit
        counts = seen and harm >= onset
        # a gap that cannot give the harm point must be clear to its end: a hidden PUBLISH could start one that does
        if _hidden(u, p, harm if counts else a):
            return False, None
        if counts:
            return True, float(harm)
    return True, None


def h2(ev, ips, mac, ref, onset, end, silences):
    """Retransmission burst. Retransmissions are found on the whole capture, so an original may be before the onset.
    Full blocks only, and H2 does not apply without one that was observed."""
    n = max(0, (end - onset) // H2_BLOCK_US)
    starts = onset + H2_BLOCK_US * np.arange(n)
    seen = ~_unobserved(starts, starts + H2_BLOCK_US, silences)
    if ref is None or ref["h2_n_blocks"] < H2_MIN_BLOCKS or not seen.any():
        return False, None
    counts = np.bincount(_block_of(ev["ts"][retransmissions(ev, ips, mac)], onset, n), minlength=n)
    over = np.flatnonzero((counts > ref["h2_thr"]) & seen)
    return True, float(onset + (over[0] + 1) * H2_BLOCK_US) if len(over) else None


def h3(ev, ips, ref, onset, end, silences):
    """Broker delay. The PUBLISH is at or after the onset, its PUBACK at or before the end. The harm time is the earliest
    PUBACK among the slow ones, not that of the first slow PUBLISH. Not assessable if a PUBACK from the onset to the result
    has no PUBLISH of its own, or a PUBLISH may be hidden between the slow one and its PUBACK."""
    if ref is None or ref["h3_n"] < H3_MIN_REF:
        return False, None
    pub, ack = _delays(ev, ips)
    slow = np.flatnonzero((pub >= onset) & (ack <= end) & (ack - pub > ref["h3_p999_us"]) & ~_unobserved(pub, ack, silences))
    first = slow[np.argmin(ack[slow])] if len(slow) else None
    stop = end if first is None else ack[first]
    pubacks = _us(ev["ts"][np.isin(ev["dst_ip"], _ips(ips)) & (ev["mqtt_type"] == PUBACK)])
    spare = Counter(pubacks.tolist()) - Counter(ack.tolist())      # counted: two PUBACKs can have one time
    if any(onset <= t <= stop for t in spare) or (first is not None and _hidden(_unclear(ev, ips), pub[first], stop)):
        return False, None
    return True, None if first is None else float(stop)


def harm_point(signs, has_reference):
    """(status, reason, harm time or None, first sign or signs). signs: {"H1": (applies, time), "H2": ..., "H3": ...}.
    Only H1 and H2 make the harm point; H3 is reported in its own columns."""
    if not has_reference:
        return "not_assessable", "no benign reference", None, ""
    point = {name: signs[name] for name in ("H1", "H2")}
    if not any(applies for applies, _ in point.values()):
        return "not_assessable", "only H3 applies" if signs["H3"][0] else "no sign applies", None, ""
    times = [t for _, t in point.values() if t is not None]
    if not times:
        return "no_harm", "", None, ""
    first = min(times)
    return "harm", "", first, "+".join(name for name, (_, t) in point.items() if t == first)


def framing_marks(gaps, ips, start=None, end=None):
    """(lost-byte gaps, unframed marks, unframed marks before start) on the device's connections, those inside
    [start, end] when given. They are reported and change no sign."""
    ips = np.asarray(sorted(ips), dtype=np.uint32)
    g = gaps[np.isin(gaps["sip"], ips) | np.isin(gaps["dip"], ips)]
    lost, unframed = g[g["kind"] == 0], g[g["kind"] == 1]
    if start is None:
        return len(lost), len(unframed), 0
    t = _us(unframed["ts0"])
    return (int(((_us(lost["ts1"]) >= start) & (_us(lost["ts0"]) <= end)).sum()),
            int(((t >= start) & (t <= end)).sum()), int((t < start).sum()))


def summarise(df):
    """One row per attack family. A tie counts under each of its signs."""
    rows = []
    for fam in sorted(COUNTED):
        g = df[df["family"] == fam]
        n = {s: int((g["status"] == s).sum()) for s in ("harm", "no_harm", "not_assessable")}
        rows.append({"family": fam, "n_streams": len(g), "n_harm": n["harm"], "n_none": n["no_harm"],
                     "n_not_assessable": n["not_assessable"],
                     **{f"first_{s}": int(g["first_sign"].str.contains(s).sum()) for s in ("H1", "H2")},
                     "h3_signs": int(g["h3_time_s"].notna().sum()),       # whether or not the stream has a harm point
                     "h2_reused_starts": int(g["h2_reused_starts"].sum()),       # changes no sign: see reused_starts
                     "case_study": n["harm"] < CASE_STUDY_BELOW})
    return pd.DataFrame(rows)


# ---- run ----

def guard():
    """Stop unless the rules, src, protocol, results/stage1 and results/handoff are committed and unchanged, protocol.yaml
    has the frozen hash, A10 is signed and the rules are signed in their own changelog row ("A10 harm rules,"). Returns
    (HEAD, rules SHA-256)."""
    from iomt.validity import run_length_k as K
    rev = K._git("rev-parse", "HEAD")
    for rel in (RULES, *("results/stage1/" + name for name in STAGE1_FILES), ONSETS):
        K.require_committed(rev, K.REPO_ROOT / rel)
    paths = ("src", "protocol", "results/stage1", "results/handoff")
    if K._git("status", "--porcelain", "--untracked-files=all", "--", *paths):
        raise SystemExit("src, protocol or results/{stage1,handoff} has uncommitted or untracked files; commit before running")
    if any(not line.startswith("H") for line in K._git("ls-files", "-v", "--", *paths).splitlines()):
        raise SystemExit("a file under src, protocol or results/{stage1,handoff} is assume-unchanged or skip-worktree")
    K.require_signed(rev)
    rules = K._head(rev, RULES)
    text = rules.decode("utf-8-sig")
    if "[B" in text or "[A:" in text:
        raise SystemExit(f"{RULES} still has a [B or [A: marker")
    rules_sha = K._signed_sha(rev, rules, "A10 harm rules")
    if P.sha256(K.REPO_ROOT / "protocol" / "protocol.yaml") != K.PROTOCOL_SHA:
        raise SystemExit(f"protocol.yaml is not the frozen protocol ({K.PROTOCOL_SHA[:8]})")
    return rev, rules_sha


def run(root=None, cache=HARM_DIR, outdir=AGG, jobs=None, force=False):
    """Stage 1 parses each capture once, in parallel and cached; stage 2 is this one process."""
    rev, rules_sha = guard()                       # before anything below reads a capture, a cache or an inventory
    from iomt.validity import run_length_k as K
    outdir = Path(outdir)
    for name in TABLES:                            # existence only; a run that stopped before the last table can resume
        if name == TABLES[-1] and (outdir / name).exists() or K._head(rev, f"results/aggregated/{name}") is not None:
            raise SystemExit(f"{name} exists: the extraction runs once (harm_rules section 7); a repeat needs a new dated amendment")
    protocol = K.REPO_ROOT / "protocol" / "protocol.yaml"          # the committed files, whatever IOMT_PROTOCOL says
    stage1 = K.REPO_ROOT / "results" / "stage1"
    psha = P.sha256(protocol)
    with open(stage1 / "attack_inventory.json", encoding="utf-8") as f:
        ai = json.load(f)
    if ai.get("protocol_sha256") != psha:
        raise SystemExit("attack_inventory.json is stale; re-run python -m iomt.streams.attack_inventory")
    attacks = sorted((a for a in ai["attacks"] if a["counts"]), key=lambda a: a["attack_id"])
    found = dict(Counter(a["family"] for a in attacks))
    if found != COUNTED:
        raise SystemExit(f"counted attacks {found}, the rules have {COUNTED}")
    inv = load_inventory(stage1 / "device_inventory.json")
    hosts = {h["device_id"]: h for h in usable_devices(inv)}
    macs = {d: int(h["mac"].replace(":", ""), 16) for d, h in hosts.items()}
    att = [int(m.replace(":", ""), 16) for m in P.require(P.load(protocol), "network.attacker_macs")]
    caps = by_id(root=root)

    targets = defaultdict(set)                     # capture -> its target devices; Benign_train has all of them
    for a in attacks:
        targets[a["capture_id"]].add(a["device_id"])
        targets[BENIGN].add(a["device_id"])
    parse_all([(cid, caps[cid].path, {ip for d in devs for ip in device_ips_in(inv, hosts[d], cid)},
                {macs[d] for d in devs}) for cid, devs in sorted(targets.items())],
              cache, jobs=jobs, force=force, tags={"protocol_sha256": psha, "git_sha": rev})

    data = {}
    for cid in sorted(targets):
        ev, meta = load_events(cache, cid)
        data[cid] = ev, load_gaps(cache, cid), meta, meta["silences"]
    cut = [cid for cid, d in data.items() if d[2]["truncated"]]
    if cut:
        raise SystemExit(f"truncated capture file, get a complete copy: {', '.join(cut)}")

    index = pd.read_csv(K.REPO_ROOT / ONSETS)
    origins = dict(zip(index["attack_id"], index["delay_origin_t"]))
    onsets, wrong = {}, []                          # every onset is compared before any sign is computed
    for a in attacks:
        cid, dev = a["capture_id"], a["device_id"]
        ev, _, meta, _ = data[cid]
        onset, end, n_att = onset_end(ev, device_ips_in(inv, hosts[dev], cid), macs[dev], att, meta["t_first"])
        if n_att != a["attacker_packets"]:
            raise SystemExit(f"{a['attack_id']}: {n_att} attacker packets, attack_inventory.json counts "
                             f"{a['attacker_packets']}; rebuild the inventory")
        onsets[a["attack_id"]] = onset, end
        here, there = (onset - int(_us(meta["t_first"]))) / 1e6, origins.get(a["attack_id"])
        if there != here:
            wrong.append(f"{a['attack_id']}: onset {here} s, delay_origin_t {there}")
    if wrong:
        raise SystemExit(f"onsets differ from {ONSETS} (None: not there):\n" + "\n".join(wrong))

    bev, bgaps, bmeta, bsil = data[BENIGN]
    bspan = bmeta["t_min"], bmeta["t_max"]
    refs = {}
    for dev in sorted(targets[BENIGN]):
        ips = device_ips_in(inv, hosts[dev], BENIGN)
        refs[dev] = (reference(bev, ips, macs[dev], bspan, bsil, bmeta["t_first"]), framing_marks(bgaps, ips)[:2])

    rows = []
    for a in attacks:
        cid, dev = a["capture_id"], a["device_id"]
        ev, gaps, meta, silences = data[cid]
        ips, mac = device_ips_in(inv, hosts[dev], cid), macs[dev]
        onset, end = onsets[a["attack_id"]]
        ref, (gaps_ref, unframed_ref) = refs[dev]
        signs = {"H1": h1(ev, ips, ref, onset, end, silences), "H2": h2(ev, ips, mac, ref, onset, end, silences),
                 "H3": h3(ev, ips, ref, onset, end, silences)}
        status, reason, harm, first = harm_point(signs, ref is not None)
        t0 = int(_us(meta["t_first"]))

        def sec(t):                                # seconds from the capture's first record
            return None if t is None else (t - t0) / 1e6

        r = ref or {}
        gaps_win, unframed_win, unframed_before = framing_marks(gaps, ips, onset, end)
        rows.append({
            "attack_id": a["attack_id"], "family": a["family"], "capture_id": cid, "device_id": dev,
            "onset_s": sec(onset), "end_s": sec(end), "status": status, "reason": reason, "harm_s": sec(harm),
            "first_sign": first, "signs_apply": "+".join(n for n, (applies, _) in signs.items() if applies),
            **{f"{n.lower()}_{k}": v for n, (applies, t) in signs.items()
               for k, v in (("applies", applies), ("time_s", sec(t)))},
            "h1_median_gap": None if r.get("h1_median_us") is None else r["h1_median_us"] / 1e6, "h1_n": r.get("h1_n"),
            "h1_benign_gaps_per_hour": r.get("h1_gaps_per_hour"), "mqtt_unclear": _hidden(_unclear(ev, ips), onset, end),
            "h2_threshold": r.get("h2_thr"), "h2_n_blocks": r.get("h2_n_blocks"),
            "h2_reused_starts": int((_us(ev["ts"][reused_starts(ev, ips, mac)]) <= end).sum()),
            "h2_reused_starts_ref": r.get("h2_reused_starts"),
            "h3_p999": None if r.get("h3_p999_us") is None else r["h3_p999_us"] / 1e6, "h3_n": r.get("h3_n"),
            "mqtt_gaps_window": gaps_win, "mqtt_unframed_window": unframed_win,
            "mqtt_unframed_before_onset": unframed_before, "mqtt_gaps_ref": gaps_ref, "mqtt_unframed_ref": unframed_ref,
            "capture_sha256": meta["tags"]["sha256"], "benign_sha256": bmeta["tags"]["sha256"]})
    df = pd.DataFrame(rows).astype(
        {c: "Int64" for c in ("h1_n", "h2_threshold", "h2_n_blocks", "h2_reused_starts_ref", "h3_n")})

    tags = {"protocol_sha256": psha, "harm_rules_sha256": rules_sha, "git_sha": rev}
    ensure(outdir)
    for name, table in zip(TABLES, (df, summarise(df))):
        path, data = outdir / name, table.assign(**tags).to_csv(index=False, lineterminator="\n").encode("utf-8")
        if not path.exists():
            K._replace(path, lambda tmp: tmp.write_bytes(data))
        elif path.read_bytes() != data:
            raise SystemExit(f"{name} on disk differs from this run: the extraction runs once (harm_rules section 7)")


def main(argv=None):
    ap = argparse.ArgumentParser(description="Harm points of the counted attack streams (protocol/harm_rules.md)")
    ap.add_argument("--jobs", type=int, help="parse workers (default: all cores)")
    ap.add_argument("--force", action="store_true", help="parse again even if the cache matches")
    a = ap.parse_args(argv)
    run(jobs=a.jobs, force=a.force)


if __name__ == "__main__":
    main()
