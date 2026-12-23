"""Real-traffic benchmark on CTU-13.

  python -m ctu.bench design   choose window-smoothing and alarm level (never opens the test captures)
  python -m ctu.bench test     run the frozen choices once on three unseen malware families
  python -m ctu.bench second   the pre-registered second test (docs/PREREGISTRATION.md)
"""
import json
import sys
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

import numpy as np

from .detect import DETECTORS, machines, outcome, smooth, stack, threshold
from .flows import BOTNET, CAPTURES, FEATURES, ip_text, prepare

ROOT = Path(__file__).resolve().parent.parent
DESIGN = [s for s in CAPTURES if CAPTURES[s][2] == "design"]
TEST = [s for s in CAPTURES if CAPTURES[s][2] == "test"]
SECOND = [s for s in CAPTURES if CAPTURES[s][2] == "second"]
BUDGETS, KEEPS, MAIN = (2, 5, 10, 20), (1, 3, 6), 5      # clean machines named per day


def held_out(job):
    """Score one malware family with a model that never saw that family."""
    name, fam = job
    train = [prepare(s) for s in DESIGN if CAPTURES[s][1] != fam]
    m = DETECTORS[name]().fit(*stack(train))
    return name, {s: m.score(prepare(s)["x"]) for s in DESIGN if CAPTURES[s][1] == fam}


def random_split(name="boosted trees"):
    """The shortcut protocol: shuffle windows from every capture together, then split."""
    from sklearn.metrics import roc_auc_score
    x, y = stack([prepare(s) for s in DESIGN])
    fold = np.random.default_rng(0).permutation(len(y)) % 5
    s = np.zeros(len(y))
    for k in range(5):
        s[fold == k] = DETECTORS[name]().fit(x[fold != k], y[fold != k]).score(x[fold == k])
    hit = s > 0
    return dict(auc=roc_auc_score(y, s), recall=float(hit[y == 1].mean()),
                precision=float(y[hit].mean()), accuracy=float((hit == y).mean()))


def design(ex):
    caps = dict(zip(DESIGN, ex.map(prepare, DESIGN)))
    hours = float(sum(c["hours"] for c in caps.values()))
    fams = sorted({CAPTURES[s][1] for s in DESIGN})
    shuffled = ex.submit(random_split)
    scores = {}
    for n, r in ex.map(held_out, [(n, f) for n in DETECTORS for f in fams]):
        scores.setdefault(n, {}).update(r)
    table = {}
    for n in DETECTORS:
        rows = []
        for keep in KEEPS:
            res = [machines(caps[s], smooth(caps[s], scores[n][s], keep)) for s in DESIGN]
            sick = [q for r in res for q in r[1]]
            row = dict(keep=keep, thresholds={}, found={}, median_hours={})
            for b in BUDGETS:
                t = threshold([r[0] for r in res], hours, b)
                got = [o for o in (outcome(q, t) for q in sick) if o is not None]
                row["thresholds"][b], row["found"][b] = float(t), len(got)
                row["median_hours"][b] = float(np.median(got)) if got else None
            rows.append(row)
        # Fixed rule: most machines found over the four alarm budgets; ties go to less smoothing.
        table[n] = max(rows, key=lambda r: (sum(r["found"].values()), -r["keep"]))
    best = max(table, key=lambda n: (sum(table[n]["found"].values()), -list(DETECTORS).index(n)))
    return dict(hours=hours, infected=len(sick), windows=int(sum(len(c["w"]) for c in caps.values())),
                chosen=best, detectors=table, shuffled_split=shuffled.result())


def final(job):
    """Fit on every design capture, apply the frozen smoothing, score the test captures.
    The alarm level is reset the same way for every detector: on design captures, scored out of family."""
    name, keep, stems = job
    m = DETECTORS[name]().fit(*stack([prepare(s) for s in DESIGN]))
    return name, {s: smooth(prepare(s), m.score(prepare(s)["x"]), keep) for s in stems}


def test(ex, frozen, stems=TEST, tag=lambda s: CAPTURES[s][1]):
    caps = dict(zip(stems, ex.map(prepare, stems)))
    hours = float(sum(c["hours"] for c in caps.values()))
    out = {}
    for name, sc in ex.map(final, [(n, d["keep"], stems) for n, d in frozen["detectors"].items()]):
        out[name] = dict(keep=frozen["detectors"][name]["keep"], budgets={}, same_load={})
        res = {s: machines(caps[s], sc[s]) for s in stems}
        for b in BUDGETS:
            for kind, t in (("budgets", frozen["detectors"][name]["thresholds"][str(b)]),
                            ("same_load", threshold([r[0] for r in res.values()], hours, b))):
                known = 0
                for s in stems:
                    c, bad = caps[s], set(caps[s]["infected"].tolist())
                    named = set(c["host"][sc[s] >= t].tolist()) - bad
                    known += len(named & set(c["host"][c["label"] == 1].tolist()))
                out[name][kind][b] = dict(
                    hours_to_alarm={tag(s): [outcome(q, t) for q in res[s][1]] for s in stems},
                    clean_named=int(sum((r[0] >= t).sum() for r in res.values())),
                    clean_named_per_day=float(sum((r[0] >= t).sum() for r in res.values()) * 24 / hours),
                    of_which_known_normal=known)
    return dict(hours=hours, infected=int(sum(len(c["infected"]) for c in caps.values())),
                captures={s: dict(family=CAPTURES[s][1], hours=float(caps[s]["hours"]),
                                  machines=int(len(np.unique(caps[s]["host"]))), windows=int(len(caps[s]["w"])))
                          for s in stems}, detectors=out)


def grouped(stem):
    """Alarms of the chosen detector as machines and as separate causes, split by whether a case holds an infection."""
    from .flows import load
    from .triage import cases, model
    det, m = model()
    c = prepare(stem)
    sc, bad = smooth(c, det.score(c["x"]), m["keep"]), set(c["infected"].tolist())
    out = {}
    for b in BUDGETS:
        g = cases(load(stem), c, det, sc, m["levels"][str(b)], m["keep"])
        out[b] = dict(clean_machines=sum(h not in bad for v in g.values() for h in v),
                      clean_cases=sum(not bad & set(v) for v in g.values()),
                      infected_cases=sum(bool(bad & set(v)) for v in g.values()))
    return stem, out


def second(ex, frozen):
    out = test(ex, frozen, SECOND, lambda s: f"{CAPTURES[s][1]} (scenario {CAPTURES[s][0]})")
    out["grouping"] = dict(ex.map(grouped, SECOND))
    return out


def main():
    what = sys.argv[1] if len(sys.argv) > 1 else "design"
    path = ROOT / "docs" / f"ctu13_{what}.json"
    with ProcessPoolExecutor(6) as ex:
        out = design(ex) if what == "design" else dict(test=test, second=second)[what](
            ex, json.loads((ROOT / "docs/ctu13_design.json").read_text()))
    path.write_text(json.dumps(out, indent=1) + "\n", newline="\n")
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
