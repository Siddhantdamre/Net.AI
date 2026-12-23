"""python -m unittest discover -s tests   (no download needed: a hand-written capture is used)"""
import unittest

import numpy as np

from ctu.detect import PeerTail, Signs, Tail, machines, outcome, smooth, threshold
from ctu.triage import cases
from ctu.flows import BOTNET, FEATURES, NORMAL, failed, ip, ip_text, label_of, parse, windows

HEAD = "StartTime,Dur,Proto,SrcAddr,Sport,Dir,DstAddr,Dport,State,sTos,dTos,TotPkts,TotBytes,SrcBytes,Label"


def row(t, src, dst, dport=80, dur=1.0, proto="tcp", state="FSPA_FSPA", by=1000, out=400, label="flow=Background"):
    return (f"2011/08/15 {10 + t // 3600:02d}:{t // 60 % 60:02d}:{t % 60:02d}.000000,{dur},{proto},{src},1234,   ->,"
            f"{dst},{dport},{state},0,0,5,{by},{out},{label}\n")


def capture(rows):
    return windows(parse([HEAD + "\n"] + rows)[0])


def feature(c, host, name, w=0):
    return c["x"][(c["host"] == ip(host)) & (c["w"] == w)][0, FEATURES.index(name)]


A, B, WEB = "147.32.84.1", "147.32.84.2", "8.8.4.4"


class Flows(unittest.TestCase):
    def test_addresses_round_trip_and_junk_is_skipped(self):
        self.assertEqual(ip_text(ip(A)), A)
        self.assertIsNone(ip("fe80::1"))
        f, skipped = parse([HEAD + "\n", row(0, A, WEB), row(1, "00:11:22", WEB), "short,line\n"])
        self.assertEqual((len(f["src"]), skipped), (1, 2))

    def test_failed_states(self):
        for proto, state, want in [(6, "S_", True), (6, "S_RA", True), (6, "S_SA", False), (6, "FSPA_FSPA", False),
                                   (6, "PA_", False), (17, "INT", True), (17, "CON", False), (1, "ECO", True)]:
            self.assertEqual(failed(proto, state), want, (proto, state))

    def test_only_from_labels_count(self):
        self.assertEqual(label_of("flow=From-Botnet-V42-TCP"), BOTNET)
        self.assertEqual(label_of("flow=From-Normal-V42-Grill"), NORMAL)
        self.assertEqual(label_of("flow=To-Botnet-V42-UDP"), 0)

    def test_a_flow_counts_only_once_it_has_ended(self):
        c = capture([row(0, A, WEB), row(10, A, WEB, dur=900, by=10**6)])
        self.assertEqual(feature(c, A, "flows", 0), 1)
        self.assertEqual(feature(c, A, "flows", 3), 1)

    def test_the_future_does_not_change_the_past(self):
        rows = [row(t, A, f"9.9.9.{t % 7}", state="S_" if t % 3 else "FSPA_FSPA") for t in range(0, 1500, 20)]
        full, cut = capture(rows), capture([r for r in rows if r < "2011/08/15 10:09:58"])
        early = full["w"] < 1
        np.testing.assert_array_equal(full["x"][early], cut["x"][cut["w"] < 1])

    def test_counts(self):
        rows = [row(i, A, WEB, 6667, state="S_") for i in range(12)]
        rows += [row(20 + i, A, f"9.9.{i}.1", 25) for i in range(5)] + [row(40, A, WEB)]
        rows += [row(50 + i, A, B, 0, proto="icmp", state="ECO") for i in range(9)]
        rows += [row(60, "1.2.3.4", A), row(61, "1.2.3.5", A)]
        c = capture(rows)
        for name, want in dict(flows=27, stubborn_retries=12, mail_servers=5, ping_flood=9, ping_targets=1,
                               destinations=7, new_destinations=7, clients_served=2, failed=21).items():
            self.assertEqual(feature(c, A, name), want, name)

    def test_metronome_is_regular_and_random_is_not(self):
        r = np.random.default_rng(0)
        t = np.sort(r.integers(0, 299, 20))
        c = capture([row(i * 15, A, WEB) for i in range(19)] + [row(int(i), B, WEB) for i in t])
        self.assertGreater(feature(c, A, "regularity"), .99)
        self.assertLess(feature(c, B, "regularity"), .8)

    def test_outside_addresses_are_never_called_infected(self):
        c = capture([row(0, A, WEB, label="flow=From-Botnet-V1"), row(1, WEB, A, label="flow=From-Botnet-V1")])
        self.assertEqual([ip_text(h) for h in c["infected"]], [A])


class Cases(unittest.TestCase):
    def test_same_dead_service_is_one_case_and_mail_stays_apart(self):
        rows = [row(i * 2, h, "9.9.9.9", 1712, state="S_") for h in (A, B) for i in range(60)]
        rows += [row(i * 2, "147.32.84.3", "9.9.9.8", 1712, state="S_") for i in range(60)]
        rows += [row(i, h, f"8.{i}.1.1", 25) for h in ("147.32.84.4", "147.32.84.5") for i in range(60)]
        flows = parse([HEAD + "\n"] + rows)[0]
        cap, det = windows(flows), Signs()
        det.ref = np.array([20., 5, 22])
        g = cases(flows, cap, det, det.score(cap["x"]), 1.4)
        self.assertEqual(sorted(len(v) for v in g.values()), [1, 1, 1, 2])
        self.assertEqual(g["stubborn_retries", ip("9.9.9.9"), 1712], [ip(B), ip(A)])


class Detect(unittest.TestCase):
    def setUp(self):
        self.r = np.random.default_rng(1)
        self.x = self.r.exponential(size=(2000, len(FEATURES)))
        self.y = np.zeros(2000, int)

    def test_tail_scores_by_the_rarest_feature(self):
        m, x = Tail().fit(self.x, self.y), np.median(self.x, axis=0)[None].repeat(2, 0)
        x[1, 4] = 1e6                                    # one wild feature, everything else ordinary
        s = m.score(x)
        self.assertAlmostEqual(s[1], np.log10(2001))
        self.assertLess(s[0], .5)

    def test_peer_tail_forgives_what_is_normal_for_a_busy_machine(self):
        x = self.x.copy()
        x[:, FEATURES.index("flows")] = np.where(np.arange(2000) < 1000, 5, 1000)
        j = FEATURES.index("failed")
        x[1000:, j] += 500
        m, probe = PeerTail(k=1).fit(x, self.y), np.zeros((2, len(FEATURES)))
        probe[:, FEATURES.index("flows")], probe[:, j] = (5, 1000), 500.5
        s = m.score(probe)
        self.assertGreater(s[0], s[1] + 1)

    def test_signs_name_their_reason(self):
        m, x = Signs().fit(self.x * 0, self.y), np.zeros((1, len(FEATURES)))
        x[0, FEATURES.index("mail_servers")] = 50
        self.assertEqual((m.score(x)[0], m.why(x)), (10.0, ["mail_servers"]))

    def test_smoothing_uses_only_the_machines_own_past(self):
        cap = dict(host=np.array([1, 1, 1, 2]), w=np.array([0, 1, 2, 0]))
        np.testing.assert_allclose(smooth(cap, np.array([3., 0, 6, 9]), 3), [1, 1, 3, 3])

    def test_alarm_level_respects_its_budget(self):
        s = [self.r.normal(size=500)]
        for b in (2, 5, 20):
            self.assertEqual((s[0] >= threshold(s, 24, b)).sum(), b)

    def test_time_to_alarm(self):
        cap = dict(host=np.array([7, 7, 7, 8]), w=np.array([0, 5, 6, 6]), infected=np.array([7]), first_bad=np.array([1500.]))
        clean, sick = machines(cap, np.array([9., 1, 5, 2]))
        self.assertEqual(clean.tolist(), [2])             # the score before the infection is ignored
        self.assertAlmostEqual(outcome(sick[0], 4), (7 * 300 - 1500) / 3600)
        self.assertIsNone(outcome(sick[0], 99))


if __name__ == "__main__":
    unittest.main()
