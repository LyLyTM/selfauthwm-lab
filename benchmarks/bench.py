"""Benchmark 8 bang cho selfauthwm-lab. Chay: python3 -m benchmarks.bench"""
from fractions import Fraction as F
from itertools import product

from selfauthwm.core import (agg_err, decode_err, embed_costs, flip_prob,
                             logodds_weight, majority_err, margin_dist,
                             pairing_census, parity_err, tamper_precision_recall)


def pct(x):
    return f"{100 * float(x):.2f}%"


def main():
    print("== 1. Margin va xac suat lat phieu ==")
    md = margin_dist()
    for d in range(0, 7):
        print(f"  margin {d}: flip={flip_prob(d)} ({pct(flip_prob(d))})"
              + (f", ti le cap={pct(md[d])}" if d in md else ""))
    qbar = sum(pd * (1 - flip_prob(d)) for d, pd in md.items())
    print(f"  vote dung trung binh (cap phan biet): {qbar} = {pct(qbar)}")
    print("  P(cap trung gia tri, khong ma hoa duoc bit): 1/6 = 16.67%")

    print("== 2. Chi phi nhung: swap vs ep dau ==")
    swap, sign, pos = embed_costs()
    print(f"  dich chuyen binh phuong/toa do: swap={swap} ({float(swap):.2f}), "
          f"ep dau={sign} ({float(sign):.2f})")
    print(f"  swap giu nguyen multiset/marginal; ep dau doi so luong duong "
          f"trung binh {float(pos):.2f}/cap")

    print("== 3. Du thua r cap/bit: loi majority ==")
    for r in (1, 3, 5, 7, 9, 15):
        print(f"  r={r}: loi={pct(majority_err(r, qbar))}")

    print("== 4. Trong so gop phieu: majority vs margin vs log-odds ==")
    for m in [(1, 2, 3), (1, 1, 6), (1, 1, 2, 2, 6), (4, 4, 1)]:
        print(f"  margins={m}: majority={pct(agg_err(m, [F(1)] * len(m)))}, "
              f"margin={pct(agg_err(m, [F(d) for d in m]))}, "
              f"log-odds={pct(agg_err(m, [logodds_weight(d) for d in m]))}")
    for r in (3, 5):
        worse = better = equal = subopt = 0
        for m in product(range(1, 7), repeat=r):
            maj = agg_err(m, [F(1)] * r)
            mw = agg_err(m, [F(d) for d in m])
            lo = agg_err(m, [logodds_weight(d) for d in m])
            worse += mw > maj
            better += mw < maj
            equal += mw == maj
            subopt += mw > lo
        print(f"  census r={r} ({6 ** r} bo margin): margin-weight thua "
              f"majority {worse}, thang {better}, bang {equal}; "
              f"thua log-odds toi uu {subopt}")

    print("== 5. Vong hai tu xac thuc: co dau la diem co dinh ==")
    for tamper in ("swap", "repl"):
        for d, r, t in [(2, 5, 1), (2, 5, 2), (3, 5, 2), (1, 7, 2)]:
            print(f"  {tamper} d={d} r={r} t={t}: pass1="
                  f"{pct(decode_err(r, t, d, 'pass1', tamper=tamper))}, "
                  f"signflag={pct(decode_err(r, t, d, 'signflag', tamper=tamper))}, "
                  f"magflag1={pct(decode_err(r, t, d, 'magflag', 1, tamper))}, "
                  f"obsw={pct(decode_err(r, t, d, 'obsw', tamper=tamper))}")

    print("== 6. Dinh vi tamper: precision/recall theo ti le tamper va nguong margin ==")
    for f in (F(1, 20), F(1, 10), F(1, 4), F(1, 2)):
        prec, rec, ff = tamper_precision_recall(f)
        print(f"  f={f}: precision={pct(prec)}, recall={pct(rec)}, "
              f"false-flag={pct(ff)}")
    for tau in range(1, 7):
        prec, rec, ff = tamper_precision_recall(F(1, 10), tau)
        print(f"  nguong margin>={tau} (f=1/10): precision={pct(prec)}, "
              f"recall={pct(rec)}, false-flag={pct(ff)}")

    print("== 7. Ghep cap latent: ke nhau vs cuc tri vs toi uu ==")
    n, adj_opt, ext_opt, adj_gap, ext_gap = pairing_census(6)
    print(f"  census {n} multiset 6 gia tri: ke nhau toi uu {adj_opt}/{n}, "
          f"cuc tri toi uu {ext_opt}/{n}")
    print(f"  gap tong flip trung binh: ke nhau {float(adj_gap):.4f}, "
          f"cuc tri {float(ext_gap):.4f}")

    print("== 8. Parity cheo bit va gia mao mach lac ==")
    for d, r in [(1, 5), (2, 3), (2, 5)]:
        for tb in (0, 1):
            no, par = parity_err(r, d, tb)
            print(f"  d={d} r={r} bit bi swap toan bo={tb}: khong parity="
                  f"{pct(no)}, co parity={pct(par)}")
    print("  swap toan bo r cap cua mot bit: payload lat, tham chieu lat theo,")
    print("  ti le co = ti le false-flag sach -> khong phan biet duoc voi sach.")


if __name__ == "__main__":
    main()
