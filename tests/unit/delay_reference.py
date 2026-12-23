"""Slow reference for the detection delay of one recorded attack, one detector, one seed.

Written from: CHANGELOG row A8, analysis_plan_A9.md section 7, A10 part M3a (open with the co-author),
protocol.yaml detectors, and the detector definitions. Imports no project code.
"""
import sys

import numpy as np

B = 10  # windows of 1 s per block


def reference_delay(detector, params, ref_scores, h, lead_in_scores, capture_scores,
                    origin_window, n_windows, uniforms):
    """Delay from the delay-origin window to the end of the first alarming block.

    detector        "conformal_e", "cusum" or "threshold"
    params          the `detectors` block of protocol.yaml: needs
                    detection_horizon_seconds and the sub-block of `detector`
    ref_scores      benign reference block scores
    h               alarm threshold; alarm when the statistic is >= h
    lead_in_scores  block scores before the capture (M3a, Q1 open: 359 blocks)
    capture_scores  block scores of the capture from its first window; only the
                    first n_windows // 10 are used (a partial last block is not)
    origin_window   0-based index of the delay-origin window in the capture
    n_windows       number of 1 s windows in the capture
    uniforms        one U(0,1) number per block of the sequence lead-in + used
                    capture blocks: uniforms[i] belongs to block i of that
                    sequence, whatever restarts happen. Reference blocks use none.
                    conformal_e: p = (#{bag > s} + U * #{bag = s}) / |bag|, bag
                    including s. cusum and threshold ignore uniforms.
    """
    if detector not in ("conformal_e", "cusum", "threshold"):
        raise ValueError("unknown detector")
    if not 0 <= origin_window < n_windows:
        raise ValueError("origin_window is outside the capture")
    n_blocks = n_windows // B
    if len(capture_scores) < n_blocks:
        raise ValueError("capture_scores is shorter than the capture")

    sequence = [float(s) for s in lead_in_scores]
    n_lead = len(sequence)
    for j in range(n_blocks):
        sequence.append(float(capture_scores[j]))
    if detector == "conformal_e" and len(uniforms) < len(sequence):
        raise ValueError("need one uniform per block")

    reference = [float(s) for s in ref_scores]
    mu = float(np.mean(reference))
    sigma = float(np.std(reference))  # population std
    if sigma == 0.0:
        sigma = 1.0

    origin_block = origin_window // B
    censoring = min(params["detection_horizon_seconds"], n_windows - origin_window)

    bag = list(reference)  # conformal_e: grows with every block, never reset
    thetas, rho = [], None
    if detector == "conformal_e":
        thetas = params["conformal_e"]["thetas"]
        rho = params["conformal_e"]["rho"]
    A = [0.0] * len(thetas)
    t = 0  # blocks since the last restart
    C = 0.0

    delay = None
    pre_origin_alarms = 0
    for i, s in enumerate(sequence):
        if detector == "conformal_e":
            bag.append(s)
            greater = 0
            equal = 0
            for b in bag:
                if b > s:
                    greater += 1
                elif b == s:
                    equal += 1
            p = (greater + float(uniforms[i]) * equal) / len(bag)
            p = max(p, 1e-300)  # U = 0 gives p = 0
            t += 1
            total = 0.0
            for m, theta in enumerate(thetas):
                f = theta * p ** (theta - 1.0)
                A[m] = f * (A[m] + 1.0)
                total += A[m]
            alarm = rho * t + (1.0 - rho) * total / len(thetas) >= h
        elif detector == "cusum":
            z = (s - mu) / sigma
            C = max(0.0, C + z - params["cusum"]["drift_k"])
            alarm = C >= h
        else:
            alarm = (s - mu) / sigma >= h

        if not alarm:
            continue
        # restart after every alarm, and nowhere else
        A = [0.0] * len(thetas)
        t = 0
        C = 0.0
        j = i - n_lead  # capture block index; negative in the lead-in
        if j < 0:
            continue
        if j < origin_block:
            pre_origin_alarms += 1
            continue
        delay = (j + 1) * B - origin_window
        break

    detected = delay is not None and delay <= censoring
    return {"delay_s": delay if detected else None,
            "censoring_value_s": censoring,
            "detected": detected,
            "pre_origin_alarms": pre_origin_alarms}


# ---------------------------------------------------------------- hand cases

PARAMS = {"detection_horizon_seconds": 1800,
          "conformal_e": {"thetas": [0.15, 0.30, 0.50, 0.75, 1.0], "rho": 0.5},
          "cusum": {"drift_k": 0.5}}
ONE_THETA = dict(PARAMS, conformal_e={"thetas": [1.0], "rho": 0.5})
HALF_THETA = dict(PARAMS, conformal_e={"thetas": [0.5], "rho": 0.5})
REF = [-1.0, 1.0]  # mu = 0, population sigma = 1, so z = s

failures = []


def check(name, expected, detector, h, lead, capture, origin, n,
          params=PARAMS, ref=REF, uniforms=()):
    delay, censor, pre = expected
    want = {"delay_s": delay, "censoring_value_s": censor,
            "detected": delay is not None, "pre_origin_alarms": pre}
    got = reference_delay(detector, params, ref, h, lead, capture, origin, n, uniforms)
    ok = got == want
    if not ok:
        failures.append(name)
    print("PASS" if ok else "FAIL", name, got, "" if ok else "expected %s" % want)


def main():
    print(sys.executable)

    # 1. Mid-block origin, alarm in the same block. n=40: 4 blocks. o=13: block 1.
    #    z = 5 >= 3 in block 1. delay = 2*10 - 13 = 7. censor = 40 - 13 = 27.
    check("1 origin mid-block", (7, 27, 0),
          "threshold", 3, [0, 0], [0, 5, 0, 0], 13, 40)

    # 2. Origin on a block boundary, z exactly equal to h. o=20: block 2.
    #    z = 3 >= 3. delay = 3*10 - 20 = 10. censor = 20.
    check("2 boundary origin, z = h", (10, 20, 0),
          "threshold", 3, [], [0, 0, 3, 0], 20, 40)

    # 3. Alarm counting. Lead-in alarms (3) are not counted. o=30: block 3.
    #    Capture blocks 0 and 1 alarm (consecutive, both count). Block 3 alarms:
    #    delay = 4*10 - 30 = 10. censor = 50 - 30 = 20.
    check("3 lead-in vs pre-origin", (10, 20, 2),
          "threshold", 3, [9, 9, 9], [9, 9, 0, 9, 0], 30, 50)

    # 4. Population sigma. ref [0, 2]: mu = 1, sigma = 1 (sample sigma = 1.414).
    #    z = (3 - 1)/1 = 2 >= 2. With sample sigma z = 1.414: miss. delay = 10.
    check("4 population sigma", (10, 10, 0),
          "threshold", 2, [], [3], 0, 10, ref=[0, 2])

    # 5. CUSUM carried across the splice. Lead-in: C = 2-0.5 = 1.5, then 3.0 < 4.
    #    Capture block 0: C = 4.5 >= 4. delay = 10. A reset at the splice: miss.
    check("5 cusum across splice", (10, 10, 0),
          "cusum", 4, [2, 2], [2], 0, 10)

    # 6. CUSUM restart after a pre-origin alarm. o=20: block 2. h=3.
    #    Block 0: C=2. Block 1: C=4, alarm (pre-origin), C=0. Block 2: C=1.5.
    #    Block 3: C=3.0, alarm. delay = 40 - 20 = 20 = censor (40-20): detected.
    #    Without the restart block 2 would alarm (delay 10).
    check("6 cusum restart, delay = censor", (20, 20, 1),
          "cusum", 3, [], [2.5, 2.5, 2, 2], 20, 40)

    #    6b. No restart at the origin. o=10: block 1. Block 0: C=1.5. Block 1:
    #    C=3.0 >= 3, delay = 20 - 10 = 10, censor = 30 - 10 = 20.
    #    A restart at the origin would give C = 1.5, then 1.0: miss.
    check("6b no restart at origin", (10, 20, 0),
          "cusum", 3, [], [2, 2, 0], 10, 30)

    # 7. Horizon edge, inside. o=0, alarm in block 179: delay = 1800 - 0 = 1800.
    #    censor = min(1800, 1900) = 1800: detected.
    long_capture = [0] * 190
    long_capture[179] = 9
    check("7 delay = 1800", (1800, 1800, 0),
          "threshold", 3, [], long_capture, 0, 1900)

    # 8. Horizon edge, outside. o=5, alarm in block 180: delay = 1810 - 5 = 1805
    #    > 1800: miss, although the block starts inside the horizon.
    long_capture = [0] * 190
    long_capture[180] = 9
    check("8 delay = 1805", (None, 1800, 0),
          "threshold", 3, [], long_capture, 5, 1900)

    # 9. Partial last block. n=57: 5 full blocks. o=12: censor = 57 - 12 = 45.
    #    (a) alarm in block 4: delay = 50 - 12 = 38 <= 45.
    #    (b) high score only in the 7 s partial block: not used, miss.
    #    (c) o=52 is inside the partial block: miss, censor = 5.
    check("9a last full block", (38, 45, 0),
          "threshold", 3, [], [0, 0, 0, 0, 9, 0], 12, 57)
    check("9b partial block only", (None, 45, 0),
          "threshold", 3, [], [0, 0, 0, 0, 0, 9], 12, 57)
    check("9c origin in partial block", (None, 5, 0),
          "threshold", 3, [], [0, 0, 0, 0, 0, 9], 52, 57)

    # 10. conformal_e with theta = [1]: f = 1, A_t = t, S_t = 0.5t + 0.5t = t.
    #     h=5: an alarm on every 5th block after a restart. 7 lead-in blocks:
    #     alarm at lead block 4; lead blocks 5, 6 give t = 1, 2. Capture blocks
    #     0, 1, 2 give t = 3, 4, 5: alarm at block 2 (pre-origin, o=35: block 3).
    #     Capture blocks 3..7 give t = 1..5: alarm at block 7.
    #     delay = 80 - 35 = 45 = censor (80 - 35).
    #     A reset at the splice would give block 4: delay 15, no pre-origin alarm.
    check("10 e-detector restart and lead-in", (45, 45, 1),
          "conformal_e", 5, [0] * 7, [0] * 8, 35, 80,
          params=ONE_THETA, uniforms=[0.5] * 15)

    # 11. conformal_e ties and bag growth, theta = 0.5: f = 0.5 / sqrt(p).
    #     Lead block s=3, U=.5: bag {1,2,3,3}: p = (0 + .5*2)/4 = .25, f = 1,
    #     A = 1, S = .5 + .5 = 1.
    #     Capture s=3, U=.25: bag {1,2,3,3,3}: p = .25*3/5 = .15,
    #     f = .5/sqrt(.15) = 1.290994, A = f*2 = 2.581989,
    #     S = 1 + .5*2.581989 = 2.290994.
    #     (A bag frozen at the reference would give p = .125, S = 2.414214.)
    for name, h, delay in (("11a S >= 2.29", 2.29, 10), ("11b S < 2.35", 2.35, None)):
        check(name, (delay, 10, 0),
              "conformal_e", h, [3], [3], 0, 10,
              params=HALF_THETA, ref=[1, 2, 3], uniforms=[0.5, 0.25])

    # 12. conformal_e, protocol grid, two capture blocks of s=10, ref [1,2,3].
    #     Block 0, U=.4: p = .4*1/4 = .1.
    #       f = .15*10^.85, .30*10^.70, .50*10^.50, .75*10^.25, 1
    #         = 1.061919, 1.503562, 1.581139, 1.333710, 1   (= A1)
    #       S1 = .5 + .5*6.480329/5 = 1.148033
    #     Block 1, U=.6: p = .6*2/5 = .24.
    #       f = 0.504559, 0.814654, 1.020621, 1.071540, 1
    #       A2 = f*(A1+1) = 1.040359, 2.039538, 2.634364, 2.500664, 2
    #       S2 = 1 + .5*10.214925/5 = 2.021493
    for name, h, delay in (("12a S2 >= 2.02", 2.02, 20), ("12b S2 < 2.03", 2.03, None)):
        check(name, (delay, 20, 0),
              "conformal_e", h, [], [10, 10], 0, 20,
              ref=[1, 2, 3], uniforms=[0.4, 0.6])

    print("failures:", failures or "none")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
