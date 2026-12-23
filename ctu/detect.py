"""Detectors that score (machine, window) rows, and the machine-level alarm built on them."""
import numpy as np
from sklearn.ensemble import HistGradientBoostingClassifier, IsolationForest

from .flows import BOTNET, FEATURES

F = {k: i for i, k in enumerate(FEATURES)}


class Tail:
    """The repo's tail detector: score = -log10 of the rarest feature's upper-tail p-value."""
    def fit(self, x, y):
        self.cols = np.sort(x[y == 0], axis=0)
        return self

    def p(self, x):
        n = len(self.cols)
        return np.stack([(1 + n - np.searchsorted(self.cols[:, j], x[:, j], side="left")) / (n + 1)
                         for j in range(x.shape[1])], axis=1)

    def score(self, x):
        return (-np.log10(self.p(x))).max(axis=1)


class TailSum(Tail):
    """Adds up the evidence of the `k` rarest features, so several mild oddities also count."""
    def __init__(self, k=4):
        self.k = k

    def score(self, x):
        return np.sort(-np.log10(self.p(x)), axis=1)[:, -self.k:].sum(axis=1)


class PeerTail:
    """Tail detector that asks "rare for a machine this busy?" instead of "rare for the whole campus?".
    Peers are the clean training windows with a similar number of connections and of outside clients,
    so a file-sharing machine or a server is judged against its own kind."""
    rate = [F[k] for k in ("mail_servers", "failed", "failed_share", "stubborn_retries", "regularity",
                           "ping_targets", "ports", "same_size_share", "outside_resolvers", "new_destinations")]

    def __init__(self, k=3):
        self.k = k

    def group(self, x):
        busy = np.digitize(x[:, F["flows"]], [10, 40, 150, 600])
        return busy + 5 * (x[:, F["clients_served"]] >= 5)

    def fit(self, x, y):
        x = x[y == 0]
        g = self.group(x)
        self.ref = {i: np.sort(x[g == i][:, self.rate], axis=0) for i in range(10)}
        return self

    def logp(self, x):
        out, g = np.zeros((len(x), len(self.rate))), self.group(x)
        for i, ref in self.ref.items():
            m = g == i
            for j, c in enumerate(self.rate):
                n = len(ref)
                out[m, j] = -np.log10((1 + n - np.searchsorted(ref[:, j], x[m, c], side="left")) / (n + 1))
        return out

    def score(self, x):
        return np.sort(self.logp(x), axis=1)[:, -self.k:].sum(axis=1)


class Forest:
    def fit(self, x, y):
        self.m = IsolationForest(n_estimators=200, random_state=0).fit(np.log1p(x[y == 0]))
        return self

    def score(self, x):
        return -self.m.score_samples(np.log1p(x))


class RepoRecipe(Forest):
    """The original pipeline's idea on flow records: packet size and time gap only."""
    cols = None

    def cut(self, x):
        return x[:, [F["bytes_per_flow"], F["flows"]]]

    def fit(self, x, y):
        return super().fit(self.cut(x), y)

    def score(self, x):
        return super().score(self.cut(x))


class Rules:
    """What a careful admin writes first: direct mail, scanning, ping sweeps, one service hammered.
    Each count is divided by its 99.9th percentile among normal machines, so one threshold fits all."""
    use = ["mail_servers", "failed", "ping_targets", "ports", "busiest_service"]

    def fit(self, x, y):
        self.ref = np.maximum(np.quantile(x[y == 0][:, [F[k] for k in self.use]], .999, axis=0), 5)
        return self

    def score(self, x):
        return (x[:, [F[k] for k in self.use]] / self.ref).max(axis=1)


class Signs(Rules):
    """Three things a healthy desktop does not do: keep retrying one dead service, talk to many mail
    servers directly, or flood one machine with pings. Picked by looking at the design captures."""
    use = ["stubborn_retries", "mail_servers", "ping_flood"]

    def why(self, x):
        r = x[:, [F[k] for k in self.use]] / self.ref
        return [self.use[i] for i in r.argmax(axis=1)]


class Boosted:
    """Supervised gradient boosting, given every labelled infection in the training captures."""
    def fit(self, x, y):
        w = np.where(y == 1, (y == 0).sum() / max((y == 1).sum(), 1), 1.0)
        self.m = HistGradientBoostingClassifier(max_iter=150, learning_rate=.06, max_leaf_nodes=15,
                                                min_samples_leaf=20, l2_regularization=1.0,
                                                random_state=0).fit(x, y, sample_weight=w)
        return self

    def score(self, x):
        return self.m.decision_function(x)


DETECTORS = {"repo recipe": RepoRecipe, "isolation forest": Forest, "simple rules": Rules,
             "tail": Tail, "tail sum": TailSum, "peer tail": PeerTail, "boosted trees": Boosted, "three signs": Signs}


def stack(caps):
    return (np.concatenate([c["x"] for c in caps]),
            np.concatenate([(c["label"] == BOTNET).astype(int) for c in caps]))


def smooth(cap, score, keep):
    """Mean score of a machine's last `keep` active windows (fewer at the start count as the lowest seen)."""
    if keep == 1:
        return score
    out, low = np.empty_like(score), score.min()
    order = np.lexsort((cap["w"], cap["host"]))
    h, s = cap["host"][order], score[order]
    pad = np.zeros(len(s))
    for k in range(keep):
        prev = np.full(len(s), low)
        prev[k:] = np.where(h[k:] == h[:len(h) - k], s[:len(s) - k], low)
        pad += prev
    out[order] = pad / keep
    return out


def machines(cap, score, window=300):
    """Per machine: highest score, and for infected ones only windows after the infection starts.
    Returns (scores of clean machines, [(score per window, hours since infection)] for infected ones)."""
    bad = {int(h): t for h, t in zip(cap["infected"], cap["first_bad"])}
    clean = {}
    hosts, at = np.unique(cap["host"], return_inverse=True)
    top = np.full(len(hosts), -np.inf)
    np.maximum.at(top, at, score)
    clean = np.array([s for h, s in zip(hosts, top) if int(h) not in bad])
    sick = []
    for h, t in bad.items():
        m = (cap["host"] == h) & ((cap["w"] + 1) * window > t)
        o = np.argsort(cap["w"][m])
        sick.append((score[m][o], ((cap["w"][m][o] + 1) * window - t) / 3600))
    return clean, sick


def threshold(clean_scores, hours, per_day):
    """Lowest alarm level that names at most `per_day` clean machines a day."""
    s = np.sort(np.concatenate(clean_scores))[::-1]
    k = int(np.floor(per_day * hours / 24))
    return np.nextafter(s[k], np.inf) if k < len(s) else -np.inf


def outcome(sick, thr):
    """Hours from first infected flow to the alarm, or None."""
    s, t = sick
    hit = np.nonzero(s >= thr)[0]
    return float(t[hit[0]]) if len(hit) else None
