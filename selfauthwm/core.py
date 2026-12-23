"""Exact census model for self-authenticating diffusion watermarking.

Self-defined toy model (only the abstract of arXiv:2612.37383 was read):
latent values in VALUES, a payload bit is embedded in a pair by ordering
(retain/swap), inversion adds discrete noise per coordinate, decoding
aggregates pair votes, tamper evidence is sign mismatch against the
reference reconstructed from the provisional payload, and a second pass
suppresses flagged pairs.  All probabilities are exact Fractions.
"""
from collections import Counter, defaultdict
from fractions import Fraction as F
from itertools import combinations_with_replacement, product
from math import comb, log

VALUES = (-3, -2, -1, 1, 2, 3)
NOISE = ((-2, F(1, 8)), (-1, F(1, 4)), (0, F(1, 4)), (1, F(1, 4)), (2, F(1, 8)))


def delta_dist():
    """Distribution of eps1 - eps2 for one pair's observed difference."""
    out = {}
    for a, pa in NOISE:
        for b, pb in NOISE:
            out[a - b] = out.get(a - b, F(0)) + pa * pb
    return out


DELTA = delta_dist()


def flip_prob(d):
    """P(vote wrong) for a pair with margin d (tie counts as half)."""
    return sum(p for k, p in DELTA.items() if k < -d) + F(1, 2) * DELTA.get(-d, F(0))


def margin_dist():
    """Margin distribution of a uniform ordered pair of distinct values."""
    c = Counter(abs(a - b) for a in VALUES for b in VALUES if a != b)
    tot = sum(c.values())
    return {d: F(n, tot) for d, n in sorted(c.items())}


def embed_pair(a, b, bit):
    """Order the pair descending for bit 1, ascending for bit 0 (swap only)."""
    if a == b:
        return (a, b)
    hi, lo = max(a, b), min(a, b)
    return (hi, lo) if bit else (lo, hi)


def embed_costs():
    """Mean per-coordinate squared displacement: swap vs sign-forcing."""
    swap = sign = pos_change = F(0)
    n = 0
    for a in VALUES:
        for b in VALUES:
            if a == b:
                continue
            for bit in (0, 1):
                n += 1
                x, y = embed_pair(a, b, bit)
                swap += F((x - a) ** 2 + (y - b) ** 2, 2)
                x2, y2 = (abs(a), -abs(b)) if bit else (-abs(a), abs(b))
                sign += F((x2 - a) ** 2 + (y2 - b) ** 2, 2)
                pos_change += abs((x2 > 0) + (y2 > 0) - ((a > 0) + (b > 0)))
    return swap / n, sign / n, pos_change / n


def majority_err(r, q):
    """Error of majority vote, r iid votes each correct with prob q."""
    return sum(F(comb(r, k)) * (1 - q) ** k * q ** (r - k)
               for k in range(r // 2 + 1, r + 1))


def agg_err(margins, weights):
    """Exact weighted-vote error for one bit carried by pairs with margins.

    Integer arithmetic: vote-correct probabilities share denominator 128,
    weights are scaled to integers, result is an exact Fraction.
    """
    from math import gcd
    scale = 1
    for w in weights:
        scale = scale * w.denominator // gcd(scale, w.denominator)
    iw = [int(w * scale) for w in weights]
    # correct-vote numerator over 128: q = 1 - flip, flip denominator | 128
    qc = [int((1 - flip_prob(d)) * 128) for d in margins]
    err_num = 0
    for bits in product((0, 1), repeat=len(margins)):
        num, score = 1, 0
        for b, q, w in zip(bits, qc, iw):
            num *= q if b else (128 - q)
            score += w if b else -w
        if score < 0:
            err_num += 2 * num
        elif score == 0:
            err_num += num
    return F(err_num, 2 * 128 ** len(margins))


def logodds_weight(d):
    """Optimal vote weight log(q/(1-q)) as a Fraction (float log, capped)."""
    q = flip_prob(d)
    if q == 0:
        return F(100)
    return F(log(float((1 - q) / q))).limit_denominator(10 ** 6)


def _sgn(x):
    return 1 if x > 0 else -1 if x < 0 else 0


_REPL_DIST = None


def _obs_dist(d, tampered, tamper):
    global _REPL_DIST
    if tampered and tamper == "repl":
        if _REPL_DIST is not None:
            return _REPL_DIST
        out = {}
        for dd, pd in margin_dist().items():
            for sg in (1, -1):
                for k, p in DELTA.items():
                    key = sg * dd + k
                    out[key] = out.get(key, F(0)) + pd * F(1, 2) * p
        _REPL_DIST = out
        return out
    sd = -d if tampered else d
    return {sd + k: p for k, p in DELTA.items()}


def decode_err(r, t, d, mode, tau=1, tamper="swap"):
    """Exact bit error: r pairs of margin d, t tampered, decoding mode.

    Modes: pass1 (margin-weighted), signflag (suppress pairs whose sign
    disagrees with the provisional payload, then re-decode), magflag
    (suppress pairs with |observed diff| <= tau), obsw (weight votes by
    observed |diff| instead of true margin).
    """
    joint = defaultdict(F)
    joint[(0, 0, 0)] = F(1)  # s1, positive-vote sum / kept sum, negative sum
    for i in range(r):
        dist = _obs_dist(d, i < t, tamper)
        new = defaultdict(F)
        for (s1, pos, neg), p in joint.items():
            for obs, po in dist.items():
                v = d * _sgn(obs)
                if mode == "magflag":
                    new[(s1 + v, pos + (v if abs(obs) > tau else 0), neg)] += p * po
                elif mode == "obsw":
                    new[(s1 + abs(obs) * _sgn(obs), pos, neg)] += p * po
                else:
                    new[(s1 + v, pos + (v if v > 0 else 0),
                         neg + (v if v < 0 else 0))] += p * po
        joint = new
    err = F(0)
    for (s1, pos, neg), p in joint.items():
        if mode in ("pass1", "obsw"):
            s = s1
        elif mode == "magflag":
            s = pos if pos != 0 else s1
        elif mode == "signflag":
            s = pos if s1 > 0 else neg if s1 < 0 else 0
        else:
            raise ValueError(mode)
        if s < 0:
            err += p
        elif s == 0:
            err += p / 2
    return err


def tamper_precision_recall(f, tau=1):
    """Flag = sign mismatch (and margin >= tau), payload assumed correct.

    f is the tampered fraction (swap-tamper).  Returns (precision, recall,
    false-flag rate) averaged over the margin distribution.
    """
    ff = sum(pd * flip_prob(d) for d, pd in margin_dist().items() if d >= tau)
    det = sum(pd * (1 - flip_prob(d)) for d, pd in margin_dist().items() if d >= tau)
    prec = f * det / (f * det + (1 - f) * ff) if (f * det + (1 - f) * ff) else F(0)
    return prec, det, ff


def pairings(vals):
    if not vals:
        yield []
        return
    a = vals[0]
    for i in range(1, len(vals)):
        rest = vals[1:i] + vals[i + 1:]
        for rp in pairings(rest):
            yield [(a, vals[i])] + rp


def pairing_census(size=6):
    """Over all multisets: how often adjacent/extremes pairing is optimal
    (minimises total flip probability), and mean optimality gap."""
    n = adj_opt = ext_opt = 0
    adj_gap = ext_gap = F(0)
    for vals in combinations_with_replacement(VALUES, size):
        def score(p):
            return sum(flip_prob(abs(a - b)) for a, b in p)
        best = min(score(p) for p in pairings(list(vals)))
        adj = score([(vals[i], vals[i + 1]) for i in range(0, size, 2)])
        ext = score([(vals[i], vals[size - 1 - i]) for i in range(size // 2)])
        n += 1
        adj_opt += adj == best
        ext_opt += ext == best
        adj_gap += adj - best
        ext_gap += ext - best
    return n, adj_opt, ext_opt, adj_gap / n, ext_gap / n


def parity_err(r, d, tampered_bits=0):
    """2 data bits + 1 parity bit, each carried by r pairs of margin d.

    ML decode over the 4 codewords from vote counts.  tampered_bits coded
    bits have all pairs swap-tampered (coherent bit flip).  Returns
    (error without parity, error with parity) for data bit 1.
    """
    q = 1 - flip_prob(d)
    dists = []
    for i in range(3):
        qq = (1 - q) if i < tampered_bits else q
        dists.append([F(comb(r, k)) * qq ** k * (1 - qq) ** (r - k)
                      for k in range(r + 1)])
    err_par = err_no = F(0)
    for k1, p1 in enumerate(dists[0]):
        for k2, p2 in enumerate(dists[1]):
            for k3, p3 in enumerate(dists[2]):
                ks, p = (k1, k2, k3), p1 * p2 * p3
                scores = {}
                for b1 in (0, 1):
                    for b2 in (0, 1):
                        b3 = b1 ^ b2
                        scores[(b1, b2)] = sum(
                            ks[i] if b == 0 else r - ks[i]
                            for i, b in enumerate((b1, b2, b3)))
                best = max(scores.values())
                winners = [b for b, s in scores.items() if s == best]
                err_par += p * F(sum(1 for b in winners if b[0] == 1), len(winners))
                if k1 * 2 < r:
                    err_no += p
                elif k1 * 2 == r:
                    err_no += p / 2
    return err_no, err_par
