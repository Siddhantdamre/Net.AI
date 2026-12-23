"""Rank the machines on your own network from an Argus flow export.

  python -m ctu.triage flows.binetflow --inside 10.0.0.0/8 --per-day 5
  python -m ctu.triage --build          refit the committed model and the replay page's data

Argus:  argus -r capture.pcap -w - | ra -r - -c , -s stime,dur,proto,saddr,sport,dir,daddr,dport,state,stos,dtos,pkts,bytes,sbytes
with CTU-13's header names. Use it only on traffic you are allowed to inspect.
"""
import argparse
import ipaddress
import json
from pathlib import Path

import numpy as np

from .detect import F, Signs, smooth, stack
from .flows import BOTNET, CAPTURES, FEATURES, WINDOW, WORDS, ip_text, parse, prepare, windows

DOCS = Path(__file__).resolve().parent.parent / "docs"


def model():
    m = json.loads((DOCS / "signs_model.json").read_text())
    s = Signs()
    s.ref = np.array([m["limits"][k] for k in Signs.use])
    return s, m


def queue(cap, scores, level):
    """Machines at or above the alarm level: first alarm window, worst window, reason."""
    out = []
    for h in np.unique(cap["host"][scores >= level]):
        i = np.nonzero((cap["host"] == h) & (scores >= level))[0]
        first, worst = i[np.argmin(cap["w"][i])], i[np.argmax(scores[i])]
        out.append((float(scores[worst]), int(h), int(cap["w"][first]), int(worst)))
    return sorted(out, reverse=True)


def reason(det, cap, h, until):
    """The sign that is furthest over its limit so far, in words."""
    m = (cap["host"] == h) & (cap["w"] <= until)
    r = cap["x"][m][:, [F[k] for k in Signs.use]]
    i, j = np.unravel_index(np.argmax(r / det.ref), r.shape)
    return f"{r[i, j]:.0f} {WORDS[Signs.use[j]]} in 5 minutes (clean machines rarely pass {det.ref[j]:.0f})"


def cause(flows, h, w, sign, keep=3, window=WINDOW):
    """What the machine was hitting in the windows that raised the alarm: (sign, address, port).
    Direct mail has no single target, so each such machine stays its own case."""
    if sign == "mail_servers":
        return sign, int(h), 0
    t = flows["end"] - flows["start"].min()
    m = (flows["src"] == h) & (t >= (w - keep + 1) * window) & (t < (w + 1) * window)
    m &= flows["fail"] == 1 if sign == "stubborn_retries" else flows["proto"] == 1
    port = flows["dport"][m] if sign == "stubborn_retries" else np.zeros(m.sum(), np.uint32)
    pairs, n = np.unique(np.stack([flows["dst"][m], port]), axis=1, return_counts=True)
    return sign, int(pairs[0, n.argmax()]), int(pairs[1, n.argmax()])


def cases(flows, cap, det, scores, level, keep=3):
    """Group alarmed machines that raised the same sign at the same target into one case to look at.
    Nothing is dropped: an outage and a botnet with one control server both become one case."""
    out = {}
    for _, h, w, _ in queue(cap, scores, level):
        m = (cap["host"] == h) & (cap["w"] <= w) & (cap["w"] > w - keep)
        r = (cap["x"][m][:, [F[k] for k in Signs.use]] / det.ref).max(axis=0)
        out.setdefault(cause(flows, h, w, Signs.use[int(r.argmax())], keep), []).append(h)
    return out


def build():
    from .bench import DESIGN, TEST
    frozen = json.loads((DOCS / "ctu13_design.json").read_text())["detectors"]["three signs"]
    det = Signs().fit(*stack([prepare(s) for s in DESIGN]))
    m = dict(limits=dict(zip(Signs.use, det.ref.tolist())), keep=frozen["keep"], levels=frozen["thresholds"],
             window_seconds=WINDOW)
    (DOCS / "signs_model.json").write_text(json.dumps(m, indent=1) + "\n", newline="\n")
    names = np.random.default_rng(7)
    out = dict(levels=m["levels"], limits=m["limits"], words={k: WORDS[k] for k in Signs.use}, captures=[])
    for s in TEST:
        c = prepare(s)
        sc = smooth(c, det.score(c["x"]), m["keep"])
        hosts = [q[1] for q in queue(c, sc, min(m["levels"].values()))]
        for h in c["infected"].tolist():
            if h not in hosts:
                hosts.append(h)                 # misses are shown too
        numbers = names.permutation(np.arange(101, 101 + len(hosts)))
        rows = []
        for h, no in sorted(zip(hosts, numbers.tolist()), key=lambda p: p[1]):
            i = np.nonzero(c["host"] == h)[0]
            i = i[np.argsort(c["w"][i])]
            sick = h in c["infected"]
            rows.append(dict(name=f"Machine {no}", truth="infected" if sick else
                             "known clean" if (c["label"][i] == 1).any() else "not labelled",
                             w=c["w"][i].tolist(), score=[round(v, 5) for v in sc[i].tolist()],
                             **{k: c["x"][i][:, F[k]].astype(int).tolist() for k in Signs.use},
                             flows=c["x"][i][:, F["flows"]].astype(int).tolist(),
                             since=float(c["first_bad"][list(c["infected"]).index(h)]) if sick else None))
        out["captures"].append(dict(family=CAPTURES[s][1], hours=float(c["hours"]), windows=int(c["w"].max()) + 1,
                                    machines=int(len(np.unique(c["host"]))), rows=rows))
    (DOCS / "replay.json").write_text(json.dumps(out, separators=(",", ":")) + "\n", newline="\n")


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    a.add_argument("file", nargs="?")
    a.add_argument("--inside", default="147.32.0.0/16", help="your own address range")
    a.add_argument("--per-day", default="5", choices=["2", "5", "10", "20"], help="false alarms you accept per day")
    a.add_argument("--build", action="store_true")
    a = a.parse_args()
    if a.build:
        return build()
    if not a.file:
        raise SystemExit("Give a flow file, or --build.")
    net = ipaddress.ip_network(a.inside)
    with open(a.file, encoding="latin-1") as fh:
        flows, skipped = parse(fh)
    cap = windows(flows, inside_net=(int(net.network_address) >> (32 - net.prefixlen), net.prefixlen))
    if not len(cap["w"]):
        raise SystemExit(f"No flows started from {net}. Set --inside to your own range.")
    det, m = model()
    sc = smooth(cap, det.score(cap["x"]), m["keep"])
    q = queue(cap, sc, m["levels"][a.per_day])
    print(f"{len(flows['src'])} flows ({skipped} skipped), {len(np.unique(cap['host']))} machines, "
          f"{cap['hours']:.1f} hours. {len(q)} to check, "
          f"{len(cases(flows, cap, det, sc, m['levels'][a.per_day]))} separate causes:")
    for n, (s, h, w, _) in enumerate(q, 1):
        print(f"{n:3d}. {ip_text(h):15s} alarm {(w + 1) * WINDOW / 60:.0f} min in: {reason(det, cap, h, w)}")


if __name__ == "__main__":
    main()
