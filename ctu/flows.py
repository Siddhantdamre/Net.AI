"""CTU-13 flow records -> per-host, per-window features, using only the past.

A flow record's byte and packet totals are known only when the flow ENDS, so each flow is counted in
the window that contains its end time. Counting it at its start (the usual shortcut) would let a
detector act on up to an hour of traffic that has not happened yet.
"""
from array import array
from calendar import timegm
from pathlib import Path

import numpy as np

DATA = Path(__file__).resolve().parent.parent / "data" / "ctu13"
WINDOW = 300                      # seconds
CAMPUS = (147 << 8) | 32          # 147.32.0.0/16

# file stem -> (scenario, malware family, role). Roles were fixed before any model was run.
CAPTURES = {
    "capture20110815":   (4, "Rbot", "design"),
    "capture20110815-2": (5, "Virut", "design"),
    "capture20110816-2": (7, "Sogou", "design"),
    "capture20110818-2": (11, "Rbot", "design"),
    "capture20110819":   (12, "NSIS.ay", "design"),
    "capture20110815-3": (13, "Virut", "design"),
    "capture20110810":   (1, "Neris", "test"),
    "capture20110816":   (6, "Menti", "test"),
    "capture20110816-3": (8, "Murlo", "test"),
    "capture20110811":   (2, "Neris", "second"),
    "capture20110812":   (3, "Rbot", "second"),
    "capture20110817":   (9, "Neris", "second"),
    "capture20110818":   (10, "Rbot", "second"),
}
PROTO = {"tcp": 6, "udp": 17, "icmp": 1}
BACKGROUND, NORMAL, BOTNET = 0, 1, 2


def ip(s):
    a = s.split(".")
    if len(a) != 4:
        return None
    try:
        return (int(a[0]) << 24) | (int(a[1]) << 16) | (int(a[2]) << 8) | int(a[3])
    except ValueError:
        return None


def ip_text(v):
    v = int(v)
    return ".".join(str(v >> s & 255) for s in (24, 16, 8, 0))


def port(s):
    try:
        return int(s, 16) if s.startswith("0x") else int(s or 0)
    except ValueError:
        return 0


def failed(proto, state):
    """The other side never answered, or only refused."""
    if proto == 6:
        reply = state.partition("_")[2]
        return "_" in state and "S" in state.partition("_")[0] and (reply == "" or set(reply) <= set("RA") and "R" in reply)
    if proto == 17:
        return state == "INT"
    return state in ("ECO", "URP", "URH", "URN")


def label_of(text):
    """Only flows sent FROM a machine describe it; the dataset authors say To-* labels do not."""
    if "From-Botnet" in text:
        return BOTNET
    if "From-Normal" in text:
        return NORMAL
    return BACKGROUND


COLS = dict(start="d", end="d", src="L", dst="L", dport="L", proto="B", pkts="d", bytes="d",
            out="d", fail="B", label="B")


def parse(lines):
    """Read binetflow lines. Returns ({column: array}, number of skipped rows)."""
    c = {k: array(t) for k, t in COLS.items()}
    add = [c[k].append for k in COLS]
    lines = iter(lines)
    head = next(lines).strip().split(",")
    ix = [head.index(k) for k in ("StartTime", "Dur", "Proto", "SrcAddr", "DstAddr", "Dport", "State",
                                  "TotPkts", "TotBytes", "SrcBytes", "Label")]
    days, skipped = {}, 0
    for line in lines:
        f = line.rstrip("\r\n").split(",")
        if len(f) < len(head):
            skipped += 1
            continue
        t, dur, proto, src, dst, dp, state, pk, by, sb, lab = (f[i] for i in ix)
        p, s, d = PROTO.get(proto), ip(src), ip(dst)
        if p is None or s is None or d is None:
            skipped += 1            # ARP, IPv6 and rare protocols
            continue
        day = t[:10]
        if day not in days:
            days[day] = timegm((int(day[:4]), int(day[5:7]), int(day[8:10]), 0, 0, 0))
        start = days[day] + int(t[11:13]) * 3600 + int(t[14:16]) * 60 + float(t[17:])
        row = (start, start + float(dur or 0), s, d, port(dp), p, float(pk or 0), float(by or 0),
               float(sb or 0), failed(p, state), label_of(lab))
        for a, v in zip(add, row):
            a(v)
    kinds = dict(L=np.uint32, B=np.uint8, d=np.float64)
    return {k: np.frombuffer(c[k], dtype=np.dtype(COLS[k])).astype(kinds[COLS[k]]) for k in COLS}, skipped


def load(stem, data=DATA):
    cache = data / f"{stem}.npz"
    if cache.exists():
        with np.load(cache) as z:
            return {k: z[k] for k in z.files}
    with open(data / f"{stem}.binetflow", encoding="latin-1") as fh:
        flows, skipped = parse(fh)
    flows["skipped"] = np.array(skipped)
    np.savez(cache, **flows)
    return flows


FEATURES = ["flows", "destinations", "networks", "ports", "failed", "failed_share", "new_destinations",
            "bytes_out", "out_share", "mail_servers", "dns_lookups", "web_flows", "ping_targets",
            "busiest_service", "regularity", "bytes_per_flow", "clients_served",
            "stubborn_retries", "failed_services", "same_size_share", "outside_resolvers", "ping_flood"]
WORDS = {
    "flows": "connections started", "destinations": "different machines contacted",
    "networks": "different networks contacted", "ports": "different ports tried",
    "failed": "connections that got no answer", "failed_share": "share of connections that got no answer",
    "new_destinations": "machines contacted for the first time", "bytes_out": "bytes sent",
    "out_share": "share of traffic that was sent", "mail_servers": "mail servers contacted directly",
    "dns_lookups": "name lookups", "web_flows": "web connections", "ping_targets": "machines pinged",
    "busiest_service": "connections to one service", "regularity": "clock-like regularity",
    "bytes_per_flow": "bytes per connection", "clients_served": "outside machines served",
    "stubborn_retries": "failed tries at one dead service", "failed_services": "different services that never answered",
    "same_size_share": "share of connections of identical size", "outside_resolvers": "name servers outside the campus",
    "ping_flood": "pings at one machine",
}


def _regularity(start, pair, need=8):
    """1 - (spread / mean) of the last `need` gaps between connections to one service; 0 if fewer."""
    out = np.zeros(len(start))
    order = np.lexsort((start, pair))
    s, p = start[order], pair[order]
    if len(s) <= need:
        return out
    gap = np.diff(s, prepend=s[0])
    c1, c2 = np.cumsum(gap), np.cumsum(gap ** 2)
    i = np.arange(need, len(s))
    ok = p[i] == p[i - need]
    i = i[ok]
    m = (c1[i] - c1[i - need]) / need
    v = np.maximum((c2[i] - c2[i - need]) / need - m ** 2, 0)
    # Gaps under 5 s are one page load or one transfer, not a beacon.
    out[order[i]] = np.where(m >= 5, np.maximum(0, 1 - np.sqrt(v) / np.maximum(m, 1e-9)), 0)
    return out


def windows(f, window=WINDOW, inside_net=(CAMPUS, 16)):
    """One row per (campus machine, window) in which it finished at least one flow it started."""
    t0 = f["start"].min()
    out = {}
    net, shift = inside_net[0], 32 - inside_net[1]
    inside = (f["src"] >> shift) == net
    g = {k: v[inside] for k, v in f.items() if np.ndim(v)}
    order = np.argsort(g["end"], kind="stable")
    g = {k: v[order] for k, v in g.items()}
    w = ((g["end"] - t0) // window).astype(np.int64)
    key = (g["src"].astype(np.int64) << 20) | w
    keys, row = np.unique(key, return_inverse=True)
    n = len(keys)
    total = lambda v: np.bincount(row, weights=v, minlength=n)

    def distinct(v, mask=None):
        r, v = (row, v) if mask is None else (row[mask], v[mask])
        u = np.unique((r.astype(np.int64) << 32) | v.astype(np.int64))
        return np.bincount(u >> 32, minlength=n).astype(float)

    pair = (g["src"].astype(np.uint64) << np.uint64(32)) | g["dst"]
    first = np.zeros(len(pair))
    first[np.unique(pair, return_index=True)[1]] = 1        # rows are in end-time order
    service = np.unique(np.stack([pair, g["dport"].astype(np.uint64)]), axis=1, return_inverse=True)[1].ravel()
    u, cnt = np.unique((row.astype(np.int64) << 32) | service, return_counts=True)
    busiest = np.zeros(n)
    np.maximum.at(busiest, u >> 32, cnt)

    def largest(v, mask):
        """Most rows sharing one value of v within a (machine, window)."""
        u, cnt = np.unique((row[mask].astype(np.int64) << 32) | v[mask].astype(np.int64), return_counts=True)
        top = np.zeros(n)
        np.maximum.at(top, u >> 32, cnt)
        return top
    reg = np.zeros(n)
    np.maximum.at(reg, row, _regularity(g["start"], service))
    tcp = g["proto"] == 6
    flows, by, sent = total(np.ones(len(row))), total(g["bytes"]), total(g["out"])

    served = np.zeros(n)
    m = ((f["dst"] >> shift) == net) & ~inside
    if m.any():
        k2 = (f["dst"][m].astype(np.int64) << 20) | ((f["end"][m] - t0) // window).astype(np.int64)
        at = np.searchsorted(keys, k2)
        hit = (at < n) & (keys[np.minimum(at, n - 1)] == k2)
        u = np.unique((at[hit].astype(np.int64) << 32) | f["src"][m][hit].astype(np.int64))
        served = np.bincount(u >> 32, minlength=n).astype(float)

    x = dict(flows=flows, destinations=distinct(g["dst"]), networks=distinct(g["dst"] >> 16),
             ports=distinct(g["dport"]), failed=total(g["fail"]), failed_share=total(g["fail"]) / flows,
             new_destinations=total(first), bytes_out=sent, out_share=sent / np.maximum(by, 1),
             mail_servers=distinct(g["dst"], tcp & (g["dport"] == 25)), dns_lookups=total(g["dport"] == 53),
             web_flows=total(tcp & np.isin(g["dport"], (80, 443))), ping_targets=distinct(g["dst"], g["proto"] == 1),
             busiest_service=busiest, regularity=reg, bytes_per_flow=by / flows, clients_served=served,
             stubborn_retries=largest(service, g["fail"] == 1), failed_services=distinct(service, g["fail"] == 1),
             same_size_share=np.where(flows >= 5, largest(np.minimum(g["bytes"], 2**31), flows[row] > 0) / flows, 0),
             outside_resolvers=distinct(g["dst"], (g["dport"] == 53) & ((g["dst"] >> shift) != net)),
             ping_flood=largest(g["dst"], g["proto"] == 1))
    label = np.zeros(n, np.uint8)
    np.maximum.at(label, row, g["label"])
    out["x"] = np.stack([x[k] for k in FEATURES], axis=1)
    out["host"], out["w"], out["label"] = (keys >> 20).astype(np.uint32), keys & ((1 << 20) - 1), label
    bot = f["label"] == BOTNET
    out["t0"] = t0
    # Scenario 12 also labels some outside addresses "From-Botnet"; only campus machines can be cleaned up.
    out["infected"] = np.unique(f["src"][bot & inside])
    out["first_bad"] = np.array([f["start"][bot & (f["src"] == h)].min() - t0 for h in out["infected"]])
    out["hours"] = (f["start"].max() - t0) / 3600
    return out


def prepare(stem, data=DATA):
    cache = data / f"{stem}.win.npz"
    if cache.exists():
        with np.load(cache) as z:
            return {k: z[k] for k in z.files}
    out = windows(load(stem, data))
    np.savez(cache, **out)
    return out
