# Harm rules (X4), CICIoMT2024

Written on 22 Dec 2026 and made more exact on 23 and 25 Dec 2026, before any harm count. The changes of 23 Dec come from synthetic cases only. The changes of 25 Dec describe the existing code.
A CHANGELOG row that starts "A10 harm rules," gives the SHA-256 of this file. Both authors sign that row before any harm count. The code does not run without it.

## 1. Purpose and limits

This note sets how we find harm points in the attack captures. It sets the rules before anyone counts.

- We measure on the raw attack pcaps only. We do not use spliced streams, detector output or delay. The M4 onset fix therefore does not apply here.
- We count harm points. We do not compute a margin (harm time minus alarm time). A margin needs its own dated amendment (A12) and B's case-study plan (B14).
- A harm point is a network sign that the device stopped working normally. It is not proof of clinical harm. The paper says so.
- We do not change these rules after the count. A change needs a new dated note before a new count.

## 2. Units

- **Attack stream:** one attack against one target device. The counts are those in GATE_REPORT row 3: recon 31, arp_spoofing 7, malformed_mqtt 2.
- **Attacker packets:** packets from the MACs in `network.attacker_macs` (protocol.yaml).
- **Onset:** the start of the 1 s window that contains the first attacker packet to the target device. This is the A8 origin (`delay_origin: first_attacker_packet`). The windows start at the first record of the capture file. The onset must equal the delay origin of the same attack in the delay run.
- **End:** the last attacker packet to the target device in that capture.
- **Benign reference:** the full `Benign_train` capture of the same device. All thresholds below come from it. We do not use attack data to set a threshold. A device that sent no IPv4 packet in Benign_train has no benign reference.
- **Percentile:** the nearest-rank percentile.
- **Time without data:** a gap, a delay or a block that spans more than 300 s without any frame in the capture does not count, in the benign reference or in the attack. We did not observe that time. For a gap of H1 in the attack, section 3 says which part of the gap must be observed.

## 3. Harm signs

We check three harm signs on the traffic of the target device, from onset to end. H1 and H3 use only the PUBLISH messages that the device sends to TCP port 1883. A device that sends none has no H1 and no H3. A target that is the broker has only H2. Both malformed_mqtt attacks target the broker.

A PUBLISH belongs to the device by its source IP address, whatever its source MAC address. During ARP spoofing, the capture can hold only the copy that the attacker forwards. The time of a PUBLISH is the time of the TCP segment that completes it.

**H1. Telemetry gap.**
- Reference: the median time between consecutive PUBLISH messages of the device in its benign reference. Messages with the same time count as one. A device with fewer than 20 PUBLISH messages there has no H1.
- H1 applies only if the device sends a PUBLISH between 3 medians before the onset and the end.
- Harm sign: after a PUBLISH, more than 3 medians pass without another PUBLISH. The harm time is the time of the last PUBLISH plus 3 medians. The gap can start before the onset. It counts only if its harm time is at or after the onset and at or before the end. H1 uses the earliest harm time that counts.
- An open gap also counts: if no PUBLISH follows before the end, the gap runs to the end.
- **Evidence rule.** The gap counts only if the capture shows that no PUBLISH is hidden in it. Between the last PUBLISH and the harm time, no device data to port 1883 may be missing or out of order. The first segment of a connection that the capture shows without its start counts as missing data before it. A segment that is sent again with the same boundaries hides nothing. Each device segment with payload in that time must complete a framed PUBLISH or be a whole number of valid other MQTT messages. The same applies to data before the first PUBLISH of the window, and to the part of a gap before the onset. If the earliest gap does not meet this rule, H1 is not assessable for the stream, even if a later gap meets it.
- For a gap in the attack, only the time from the last PUBLISH to the harm time must be observed. A pause in the capture after the harm time does not remove the harm point.
- A gap of more than 3 medians can reach past the onset and still not count, because its harm time is before the onset or was not observed. Such a gap must meet the evidence rule up to the next PUBLISH, or up to the end. If it does not, H1 is not assessable for the stream.
- For the evidence rule, an old data segment that arrives late and a SYN that comes again after data also count as missing data.
- For each device, we also report the number of benign gaps longer than 3 medians for each hour of the benign reference, with the same rules. We read each H1 harm point beside this number. It changes no sign.

**H2. Retransmission burst.**
- A device segment has the IP address and the MAC address of the device as its source.
- A retransmission is a device TCP segment with payload that repeats the sequence number of an earlier device segment on the same connection (same 4-tuple). The first copy is the original.
- Blocks are 10 s long. We use full blocks only. In the attack, they start at the onset and end at or before the end. In the benign reference, they start at the first packet. A TCP block has one or more device segments with payload.
- Reference: the threshold is the larger of 1 and the 99.9th percentile of the count of retransmissions in the TCP blocks. A device with fewer than 100 TCP blocks has no H2.
- Harm sign: a block has more retransmissions than the threshold. The harm time is the end of that block. With no full block from onset to end, H2 does not apply.

**H3. Broker delay (reported, does not make a harm point alone).**
- Delay: the time from a device PUBLISH with QoS 1 to the broker PUBACK with the same packet identifier on the same connection. A PUBACK answers only the latest earlier PUBLISH with its identifier.
- The PUBLISH is at or after the onset. The PUBACK is at or before the end. A PUBLISH with no PUBACK is excluded. It is not a harm sign.
- Reference: the 99.9th percentile of the delay in the benign reference. A device with fewer than 20 matched delays has no H3.
- Sign: a delay is more than the reference value. The time is the time of that PUBACK.
- **Evidence rule.** The rule of H1 applies. Also, each PUBACK from the onset to the result must answer its own framed PUBLISH. If the earliest slow PUBACK does not meet these rules, H3 is not assessable for the stream.
- In synthetic checks, H3 gave more false signs than H1. We therefore report it in its own columns, and it does not make a harm point.

## 4. Harm point

The harm point of an attack stream is the earliest harm time from H1 or H2. An attack stream has one harm point or none. We record which sign came first. If two signs have the same time, we record both, in the order H1, H2. In the counts of a family, a tie counts once under each sign.

An attack stream is "not assessable" in two cases:
- the target device has no benign reference;
- H1 and H2 do not apply, or are not assessable, for the stream.

"Not assessable" is not the same as "no harm". If only H2 applies, the output shows this.

## 5. What we report

For each attack family:
- the number of attack streams with a harm point;
- the number with none;
- the number that are not assessable;
- the harm sign that came first;
- the H3 signs, separately.

A family with fewer than 5 harm points is a case study. It is not a main result.

Recon causes no harm by design. We expect no harm points for recon and report the count as it is. malformed_mqtt has 2 attack streams, so it is a case study in any result.

Ramps (ramp_syn_flood, ramp_mqtt_publish_flood) are not included. Their streams keep only attacker-side packets, so they hold no device response.

Every output file records the protocol.yaml SHA-256, the SHA-256 of this file and the commit of the extraction code.

**Known limits.** H1 can report a gap that did not occur in two cases. In the first, the capture lost messages and the connection sent nothing after that. In the second, a new connection uses the same port and the same first sequence number as an old one, and the capture does not hold its start. No rule can see these cases.

## 6. Declared values

We chose these values before any count. We did not estimate them from attack data:
- 3 times the median gap (H1);
- the 99.9th percentile (H2, H3);
- the minimum reference sizes: 20 messages for H1, 20 matched delays for H3, and 100 TCP blocks for H2;
- the 10 s block, from the block of 10 windows of 1 s (protocol.yaml `block_windows: 10`, CHANGELOG A2);
- 300 s without any frame as time that we did not observe.

## 7. Order

1. Both authors read this note and sign its CHANGELOG row.
2. We review and commit the extraction code before the count.
3. We run the extraction once and report the result as it is.

IoMT-TrafficData (slow-DoS) is not in this note. B moved that dataset to a later amendment on 21 Dec. That amendment gives its own harm rules.
