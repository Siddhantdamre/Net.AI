# Net.AI: which machine on this network is infected?

[![Live Demo](https://img.shields.io/badge/Live_Demo-open-2DA44E?style=for-the-badge&logo=githubpages)](https://siddhantdamre.github.io/Net.AI/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

Net.AI looks at network traffic and names the machines most likely to be infected.

## On real traffic

On my own simulated attacks, the tail detector caught 90 to 100% of attack windows. Then I ran the same idea on
[CTU-13](https://www.stratosphereips.org/datasets-ctu13): real traffic from a Czech university network in 2011, with real
malware running on known machines. At five false alarms a day it found **1 of 10** infected machines.

So I rebuilt it for real traffic and tested it twice, each time with everything fixed beforehand:

- **First test:** three recordings of malware it had never seen (Neris, Menti, Murlo). Choices committed first in `2ac753b`.
- **Second test:** four more recordings of Neris and Rbot, with 22 infected machines. [Predictions](docs/PREREGISTRATION.md) were
  pushed first in `70bbcce`. [Three of my six were wrong](docs/SECOND_TEST.md).

Alarm levels were set on the tuning recordings for about five false alarms a day.

| detector | tuning: found of 10 | first test: of 3 | second test: of 22 | false alarms a day, both tests |
|---|--:|--:|--:|--:|
| original Net.AI method (its size and timing features, rebuilt for flow records) | 0 | 0 | 0 | 3.1 |
| isolation forest, 22 per-machine features | 0 | 0 | 0 | 1.5 |
| tail detector, summed evidence | 0 | 1 | 11 | 2.0 |
| tail detector | 1 | 2 | 14 | 2.6 |
| tail detector, compared with similar machines | 3 | 2 | 12 | 2.6 |
| simple rules (mail, scans, pings, one busy service) | 2 | 2 | 11 | 1.1 |
| boosted trees, trained on labelled infections | 3 | 2 | 21 | 6.4 |
| **three signs** (chosen before both tests) | 5 | 2 | 21 | 4.2 |

- **Three signs found 23 of 25 infected machines across both tests.** Boosted trees found as many, faster, with more false alarms.
  Simple rules found 13 with the fewest false alarms.
- **That is weaker evidence than it looks.** Twenty of those machines are two groups of ten identical bots. Counted by recording,
  three signs and boosted trees each succeed in 5 of 7 and simple rules in 4 of 7, which does not separate them.
- **How it works.** It counts three things healthy desktops rarely do: retry one dead service, contact many mail servers
  directly, or flood one machine with pings. In the first test it named two machines within 13 minutes. In the second
  it usually took about two hours, because it waits until a bot gets loud.
- **What it misses.** It missed quiet malware in both tests: a slow scanner in scenario 3, and Murlo, which made about five identical, evenly spaced connections every five minutes. In
  tuning it also missed bots that behaved like file sharing and one that was nearly silent.
- **One idea failed its test.** Half of the first test's false alarms came from one server outage, so I grouped alarms by shared
  target. On the second test that removed no false alarms. It did turn ten bots attacking one target into a single case.
- **Shuffled tests flatter detectors.** Mix the windows from all tuning recordings and split them at random, and boosted trees
  score 0.99 AUC and catch 93% of infected windows. On malware families it was not trained on, the same model finds 3 of 10 machines.

[**Open the replay**](https://siddhantdamre.github.io/Net.AI/): move the clock, see which machines the detector names and why,
then reveal the answers. Network addresses are removed.

### Use it on your own network

```bash
pip install numpy scikit-learn
python -m ctu.triage flows.binetflow --inside 10.0.0.0/8 --per-day 5
```

The input is an Argus flow export with CTU-13's columns; `ctu/triage.py` shows the command. The alarm levels come from one
university in 2011, so expect to reset them. Only inspect traffic you are allowed to.

### Reproduce it

Put the 13 `.binetflow` files listed in `ctu/flows.py` (2.73 GB, CC BY, from
[mcfp.felk.cvut.cz](https://mcfp.felk.cvut.cz/publicDatasets/)) in `data/ctu13/`, then:

```bash
python -m ctu.bench design     # tuning, about 1 minute
python -m ctu.bench test       # first test, about 1 minute
python -m ctu.bench second     # second test, about 2 minutes
python -m ctu.triage --build   # data for the replay page
python -m unittest discover -s tests
```

### Limits

- Thirty-five infections, all on the researchers' own Windows XP machines, from 2011. Modern malware is quieter and mostly encrypted.
- "False alarm" means nobody labelled the machine as infected. Most machines were never checked, so some could be real.
- The three signs were picked by looking at the tuning recordings, so their 5 of 10 is optimistic. The two tests are the fair ones.
- Three of the tuning recordings last about half an hour or less, which makes "per day" rates rough.
- A flow is counted when it ends, because its size is unknown until then. That delays some alarms but never uses the future.

Data: García, Grill, Stiborek and Zunino, *An empirical comparison of botnet detection methods*, Computers & Security 45, 2014.

## The synthetic lab

The [lab page](https://siddhantdamre.github.io/Net.AI/lab.html) and the results below use traffic I simulated. They explain why
packet size and timing alone cannot work. They are not detection rates.

Net.AI captures packets (pyshark), turns them into features, and flags anomalies with an Isolation Forest.
Before building a dashboard on top of it, this repo asks a blunter question: **can the detector's
per-packet features `[packet_length, time_delta]` see a common attack at all?**

### Synthetic result

Synthetic, labelled traffic. 5 seeds, 30-minute traces, 12 hosts. Each detector is trained on a clean trace,
and the alarm threshold is the 99th percentile of its clean-training scores (a 1% false-alarm budget, chosen
without looking at any attack). Cells give recall, with ROC-AUC in brackets.

| detector | port scan | beacon (C2) | exfiltration | DNS tunnel | false alarms / hour |
|---|---|---|---|---|---|
| **repo recipe**: Isolation Forest, per-packet `[length, Δt]` | **0%** (0.27) | 4% (0.74) | **0%** (0.77) | **0%** (0.68) | **764** |
| Isolation Forest, per-host 10 s windows (volume, fan-out) | 95% (0.98) | 0% (0.40) | 100% (1.00) | 94% (1.00) | 37 |
| + outbound size, destination novelty, periodicity | 88% (0.99) | 1% (0.83) | 96% (1.00) | 92% (0.99) | 31 |
| same 9 features, **per-feature tail detector** | 98% (1.00) | **90%** (0.94) | 100% (1.00) | 98% (0.99) | 39 |

Reproduce with `npm run bench` (about 15 s). The output is committed as [`docs/results.json`](docs/results.json),
and a test checks that the committed numbers match the code.

What this shows:

1. **The repo's features cannot carry these attacks.** They have no direction and no host, so a 1514-byte
   outbound exfiltration packet is the same row as a 1514-byte packet in a download. Scan packets (60 B, millisecond
   gaps) look *more* typical than normal traffic (AUC 0.27, below chance). This part is structural, not an artefact
   of the generator, and a test pins it.
2. **`contamination=0.1` sets the alarm rate. It does not detect anything.** The repo fits the forest on the
   capture itself and flags the top 10%. On traffic with **zero** attacks, that flags about **8,500 packets an hour**
   (5 seeds, range 6,972 to 9,906).
3. **AUC hides the failure.** Per-packet AUC for the DNS tunnel is 0.68, yet recall at a usable threshold is 0%.
   For that reason the table above reports results at a fixed alarm budget.
4. **The non-obvious one: adding the right feature to an Isolation Forest did not help.** A periodicity feature
   separates beacons cleanly: it explains 265 of the 269 beacon alarms below. But a forest that picks one of nine
   features at random per split dilutes a single-feature anomaly, so beacon recall stays at 1%. A forest also cannot
   use a feature that never varied in clean training: it never splits on it, which a unit test demonstrates. A simple
   per-feature tail detector fixes both, and it explains every alarm with the single rarest feature, for example
   *"10.0.0.13: periodicity = 0.993, p = 5e-4"*. That explanation is what an analyst needs to triage.

### Run the lab (no Python, no capture, no keys)

```bash
npm test          # 16 tests, about 2 s (Node 20+)
npm run bench     # 5-seed benchmark -> docs/results.json
npm run demo      # http://localhost:8080 : run any seed live in the browser, see why each alarm fired
```

The [lab page](https://siddhantdamre.github.io/Net.AI/lab.html) runs the same engine client-side.

## How the lab works ([`docs/engine.mjs`](docs/engine.mjs), dependency-free)

- **Traffic model.** Each client browses at its own Poisson rate: DNS lookup, small request, download burst with
  ACKs. 5% of sessions go to never-seen destinations, and background chatter of single small request/response
  pairs runs throughout.
- **Attacks.** Three episodes each of a port scan (250 SYNs), exfiltration (400 × 1514 B outbound) and a DNS tunnel
  (200 oversized queries), plus one host beaconing to C2 every 30 ± 0.5 s for the whole trace.
- **Detectors.** An Isolation Forest (Liu, Ting and Zhou 2008: subsample 256, 100 trees, normaliser c(n)) and a tail
  detector. The tail detector computes each feature's empirical upper-tail p-value against training, and a window's
  score is -log10 of its minimum p.
- **Window features** (per client host, 10 s): packets, bytes out, mean length, unique destinations, unique
  destination ports, DNS queries, largest outbound packet, share to first-seen destinations (computed online), and
  periodicity: 1 - CV of burst-start gaps per destination over the last 10 minutes, needing at least 8 bursts.

## Limits of the lab

- **The traffic is synthetic, and I wrote both the attacks and the window features.** The window-level rows show
  what *could* be detected under this traffic model. They are not a detection rate on real networks. Only the
  per-packet result transfers, because it follows from what the features cannot encode.
- The tail detector sees only "too high". It misses attacks that are unusual only in combination, or that are
  unusually low. Its false alarms come mostly from novelty, mean length and outbound size (see `falseAlarmsFiredBy`
  in `results.json`).
- Window recall rests on a few units per seed: about 6 scan windows, 3 to 6 exfiltration windows and 60 beacon
  windows. The table gives means, and `results.json` holds the min and max.
- Real traffic is covered above. Not evaluated: attackers who randomise their timing.

## The Python pipeline

| file | role |
|---|---|
| `traffic_capturer.py` | live capture with pyshark/tshark into `data/packets.csv` |
| `data_preprocessor.py` | adds `time_delta` and `packet_length` |
| `model_trainer.py` | fits `IsolationForest(contamination=0.1)` and pickles it |
| `anomaly_detector.py` | scores the capture and writes `data/anomaly_results.csv` |
| `api.py`, `dashboard.py`, `run.py` | Flask `/predict` API and a Dash packet-length chart (`python run.py api` or `python run.py dashboard`) |
| `run_pipeline.py` | runs the four steps in order |

This branch fixed bugs found while building the lab. Training read float seconds as whole nanoseconds, so every
sub-second gap became 0 while the detector scored raw seconds. `run_pipeline.py` and `run.py` pointed at
directories that do not exist. `train_model.py` used an incompatible feature set. The bundled third-party USBPcap
driver binaries were removed. **These Python changes have not been executed yet:** CI byte-compiles them, and a
real capture run is still to do. `anomaly_detector.pkl` is a pickled model from an earlier run. Only unpickle files
you trust.

**Safe use:** live capture needs administrator rights and the network owner's permission. The lab and the demo need
neither: they never touch a network interface.

## License

MIT
