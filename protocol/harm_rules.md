# Harm rules (X4), CICIoMT2024

Status: draft for both authors. Written on 22 Dec 2026, before any harm count. The Stage 2 amendment (A10) cites the commit that adds this file. That commit comes before both authors sign off A10.

## 1. Purpose and limits

This note sets how we find harm points in the attack captures. It sets the rules before anyone counts.

- We measure on the raw attack pcaps only. We do not use spliced streams, detector output or delay. The M4 onset fix therefore does not apply here.
- We count harm points. We do not compute a margin (harm time minus alarm time). A margin needs its own dated amendment (A12) and B's case-study plan (B14).
- A harm point is a network sign that the device stopped working normally. It is not proof of clinical harm. The paper says so.
- We do not change these rules after the count. A change needs a new dated note before a new count.

## 2. Units

- **Attack stream:** one attack against one target device. The counts are those in GATE_REPORT row 3: recon 31, arp_spoofing 7, malformed_mqtt 2.
- **Attacker packets:** packets from the MACs in `network.attacker_macs` (protocol.yaml).
- **Onset:** the start of the 1 s window that contains the first attacker packet to the target device. This is the A8 origin (`delay_origin: first_attacker_packet`).
- **End:** the last attacker packet to the target device in that capture.
- **Benign reference:** the full `Benign_train` capture of the same device. All thresholds below come from it. We do not use attack data to set a threshold.
- **Percentile:** the nearest-rank percentile.

## 3. Harm signs

We check three harm signs on the target device's traffic, from onset to end.

**H1. Telemetry gap.** The device sends MQTT PUBLISH messages.
- Reference: the median time between consecutive PUBLISH messages from the device in its benign reference.
- Harm sign: a gap between two consecutive device PUBLISH messages is more than 3 times that median. The harm time is the last PUBLISH before the gap, plus 3 times the median.
- An open gap also counts: if no PUBLISH follows before the end, the gap runs to the end.
- A device with fewer than 20 PUBLISH messages in its benign reference has no H1.

**H2. Retransmission burst.** The device uses TCP.
- A retransmission is a device TCP segment with payload greater than 0 that repeats the sequence number of an earlier device segment on the same connection (same 4-tuple). The first copy is the original.
- Blocks are 10 s long and start at onset. Before onset, blocks in the benign reference start at the first packet.
- Reference: the count of retransmissions per 10 s block in the benign reference. The threshold is the larger of 1 and the 99.9th percentile of that count.
- Harm sign: a block after onset has more retransmissions than the threshold. The harm time is the end of that block.
- A device with fewer than 100 TCP blocks in its benign reference has no H2.

**H3. Broker delay.** The device sends MQTT PUBLISH messages with QoS 1.
- Delay: the time from a device PUBLISH to the first broker PUBACK with the same MQTT packet identifier on the same connection.
- A PUBLISH with no PUBACK before the end is excluded from H3. It is not a harm sign by itself. H1 covers lost telemetry.
- Reference: the 99.9th percentile of that delay in the benign reference.
- Harm sign: a delay after onset is more than the reference value. The harm time is the time of that PUBACK.
- A device with fewer than 20 QoS 1 PUBLISH messages in its benign reference has no H3.

## 4. Harm point

The harm point of an attack stream is the earliest harm time from H1, H2 or H3. An attack stream has one harm point or none. We record which harm sign came first.

An attack stream is "not assessable" in two cases:
- the target device has no benign reference;
- none of H1, H2 and H3 applies to the device.

"Not assessable" is not the same as "no harm".

## 5. What we report

For each attack family:
- the number of attack streams with a harm point;
- the number with none;
- the number that are not assessable;
- the harm sign that came first.

A family with fewer than about 5 harm points is a case study. It is not a main result.

Recon causes no harm by design. We expect no harm points for recon and report the count as it is. malformed_mqtt has 2 attack streams, so it is a case study in any result.

Ramps (ramp_syn_flood, ramp_mqtt_publish_flood) are not included. Their streams keep only attacker-side packets, so they hold no device response.

Every output file records the protocol.yaml SHA-256 and the commit of the extraction code.

## 6. Declared values

We chose these values before any count. We did not estimate them from attack data:
- 3 times the median gap (H1);
- the 99.9th percentile (H2, H3);
- the minimum reference sizes: 20 messages for H1 and H3, and 100 blocks for H2;
- the 10 s block, from the block of 10 windows of 1 s (protocol.yaml `block_windows: 10`, CHANGELOG A2).

## 7. Order

1. Both authors read this note. The commit that adds it comes before both authors sign off A10.
2. We review and commit the extraction code after this note and before the count.
3. We run the extraction once and report the result as it is.

IoMT-TrafficData (slow-DoS) is not in this note. B moved that dataset to a later amendment on 21 Dec. That amendment gives its own harm rules.
