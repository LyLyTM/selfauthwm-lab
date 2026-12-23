import unittest
from fractions import Fraction as F
from itertools import product

from selfauthwm.core import (VALUES, agg_err, decode_err, embed_costs,
                             embed_pair, flip_prob, logodds_weight,
                             majority_err, margin_dist, pairing_census,
                             parity_err, tamper_precision_recall)


class TestEmbed(unittest.TestCase):
    def test_swap_preserves_multiset(self):
        for a in VALUES:
            for b in VALUES:
                for bit in (0, 1):
                    self.assertEqual(sorted(embed_pair(a, b, bit)), sorted((a, b)))

    def test_order_encodes_bit(self):
        for a in VALUES:
            for b in VALUES:
                if a == b:
                    continue
                x, y = embed_pair(a, b, 1)
                self.assertGreater(x, y)
                x, y = embed_pair(a, b, 0)
                self.assertLess(x, y)

    def test_equal_pair_cannot_encode(self):
        self.assertEqual(embed_pair(2, 2, 1), embed_pair(2, 2, 0))

    def test_costs(self):
        swap, sign, pos = embed_costs()
        self.assertEqual(swap, F(28, 5))
        self.assertEqual(sign, F(28, 3))
        self.assertEqual(pos, F(2, 5))


class TestFlip(unittest.TestCase):
    def test_flip_values(self):
        self.assertEqual(flip_prob(0), F(1, 2))
        self.assertEqual(flip_prob(1), F(19, 64))
        self.assertEqual(flip_prob(2), F(9, 64))
        self.assertEqual(flip_prob(3), F(3, 64))
        self.assertEqual(flip_prob(4), F(1, 128))
        self.assertEqual(flip_prob(5), F(0))
        self.assertEqual(flip_prob(6), F(0))

    def test_flip_decreasing(self):
        vals = [flip_prob(d) for d in range(7)]
        self.assertEqual(vals, sorted(vals, reverse=True))

    def test_margin_dist_sums_to_one(self):
        self.assertEqual(sum(margin_dist().values()), F(1))

    def test_mean_vote_correct(self):
        qbar = sum(pd * (1 - flip_prob(d)) for d, pd in margin_dist().items())
        self.assertEqual(qbar, F(1699, 1920))


class TestAggregation(unittest.TestCase):
    def test_majority_err_r1(self):
        self.assertEqual(majority_err(1, F(1699, 1920)), F(221, 1920))

    def test_majority_err_decreasing_in_r(self):
        q = F(1699, 1920)
        errs = [majority_err(r, q) for r in (1, 3, 5, 7, 9)]
        self.assertEqual(errs, sorted(errs, reverse=True))

    def test_margin_weight_never_worse_than_majority_r3(self):
        for m in product(range(1, 7), repeat=3):
            self.assertLessEqual(agg_err(m, [F(d) for d in m]),
                                 agg_err(m, [F(1)] * 3))

    def test_margin_weight_suboptimal_vs_logodds(self):
        m = (1, 2, 3)
        self.assertGreater(agg_err(m, [F(d) for d in m]),
                           agg_err(m, [logodds_weight(d) for d in m]))

    def test_strong_pair_dominates(self):
        self.assertEqual(agg_err((1, 1, 6), [F(1), F(1), F(6)]), F(0))
        self.assertGreater(agg_err((1, 1, 6), [F(1)] * 3), F(0))


class TestSecondPass(unittest.TestCase):
    def test_signflag_is_fixed_point(self):
        for tamper in ("swap", "repl"):
            for d in (1, 2, 3):
                for r, t in [(3, 1), (5, 1), (5, 2), (7, 3)]:
                    self.assertEqual(
                        decode_err(r, t, d, "signflag", tamper=tamper),
                        decode_err(r, t, d, "pass1", tamper=tamper))

    def test_magflag_helps_light_tamper(self):
        self.assertLess(decode_err(5, 1, 2, "magflag", 1),
                        decode_err(5, 1, 2, "pass1"))

    def test_magflag_hurts_heavy_tamper(self):
        self.assertGreater(decode_err(5, 2, 3, "magflag", 1),
                           decode_err(5, 2, 3, "pass1"))

    def test_obsw_hurts_under_swap_tamper(self):
        self.assertGreater(decode_err(5, 2, 3, "obsw"),
                           decode_err(5, 2, 3, "pass1"))

    def test_more_tamper_more_error(self):
        errs = [decode_err(7, t, 2, "pass1") for t in range(5)]
        self.assertEqual(errs, sorted(errs))


class TestTamperMap(unittest.TestCase):
    def test_precision_low_at_low_tamper_rate(self):
        prec, rec, ff = tamper_precision_recall(F(1, 20))
        self.assertLess(prec, F(1, 3))
        self.assertEqual(rec, F(1699, 1920))
        self.assertEqual(ff, F(221, 1920))

    def test_margin_threshold_trades_recall_for_precision(self):
        p1, r1, _ = tamper_precision_recall(F(1, 10), 1)
        p3, r3, _ = tamper_precision_recall(F(1, 10), 3)
        self.assertGreater(p3, p1)
        self.assertLess(r3, r1)

    def test_high_margin_flags_are_certain(self):
        prec, rec, ff = tamper_precision_recall(F(1, 10), 5)
        self.assertEqual(prec, F(1))
        self.assertEqual(ff, F(0))
        self.assertEqual(rec, F(1, 5))


class TestPairingAndParity(unittest.TestCase):
    def test_pairing_census(self):
        n, adj_opt, ext_opt, adj_gap, ext_gap = pairing_census(6)
        self.assertEqual(n, 462)
        self.assertEqual(adj_opt, 56)
        self.assertEqual(ext_opt, 231)
        self.assertGreater(adj_gap, ext_gap)
        self.assertGreater(ext_gap, 0)

    def test_parity_helps_clean(self):
        no, par = parity_err(5, 2, 0)
        self.assertLess(par, no)

    def test_parity_partially_rescues_coherent_flip(self):
        no, par = parity_err(5, 2, 1)
        self.assertGreater(no, F(9, 10))
        self.assertLess(par, no)
        self.assertGreater(par, F(1, 2))


if __name__ == "__main__":
    unittest.main()
