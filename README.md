# Net.AI: find the infected machine

[![CI](https://github.com/Siddhantdamre/Net.AI/actions/workflows/ci.yml/badge.svg)](https://github.com/Siddhantdamre/Net.AI/actions/workflows/ci.yml)

**[Play it in your browser](https://siddhantdamre.github.io/Net.AI/)**

[![A network of 419 machines, with the infected one marked](docs/media/hunt.jpg)](https://siddhantdamre.github.io/Net.AI/)

Hundreds of machines share a network and one is infected. Net.AI reads the traffic records, names the machines to check first and says why. The live page replays real recordings from a university network.

## Results on real traffic

Tested on seven recordings from [CTU-13](https://www.stratosphereips.org/datasets-ctu13), with real malware running on known machines. Every choice was fixed before each test.

| Detector | First test, of 3 | Second test, of 22 | False alarms a day |
|---|--:|--:|--:|
| **Three signs (used here)** | 2 | 21 | 4.2 |
| Boosted trees, trained on infections | 2 | 21 | 6.4 |
| Simple rules | 2 | 11 | 1.1 |
| My original method | 0 | 0 | 3.1 |

Three signs found 23 of 25 infected machines across both tests. **That is weaker evidence than it looks.** Twenty of those machines are two groups of ten identical bots. Counted by recording, three signs and boosted trees both work in 5 of 7 and simple rules in 4 of 7. That is too close to call a winner.

## How it works

Every five minutes, it counts three things healthy machines rarely do:

- retry one dead service over and over
- contact many mail servers directly
- flood one machine with pings

A machine is named when a count passes the level set for the number of false alarms you accept. So each alarm comes with a reason, such as "101 mail servers contacted directly in 5 minutes. Clean machines rarely pass 5."

## Use it on your own network

```bash
git clone https://github.com/Siddhantdamre/Net.AI
cd Net.AI
pip install numpy scikit-learn
python -m ctu.triage flows.binetflow --inside 10.0.0.0/8 --per-day 5
```

The input is an Argus flow export with CTU-13's columns; [`ctu/triage.py`](ctu/triage.py) shows how to make one. Alarm levels come from one university in 2011, so expect to reset them. Only inspect traffic you are allowed to.

## What went wrong, and what I learned

- **My first version failed on real data.** It caught 90 to 100% of the attacks I had simulated and none of the real infections in these tests. That is why this version exists.
- **Half my predictions were wrong.** I [published six](docs/PREREGISTRATION.md) before the second test, and [three failed](docs/SECOND_TEST.md).
- **Shuffled tests flatter detectors.** Mixing all recordings and splitting at random, boosted trees score 0.99 AUC. On malware they were not trained on, they find 3 of 10 machines.
- **Quiet malware gets away.** Murlo made about five evenly spaced connections every five minutes and was never named. It is the third recording on the live page.

## Limits

- Thirty-five infections across tuning and tests, all on researchers' Windows XP machines in 2011. Modern malware is quieter and mostly encrypted.
- "False alarm" means nobody labelled the machine as infected. Most were never checked, so some could be real.
- The three signs were picked by looking at the tuning recordings, where they found 5 of 10. The two tests are the fair ones.
- It often waits until a bot gets loud: about two hours in the second test.

## Reproduce it

```bash
python -m unittest discover -s tests   # Python tests, no download
npm test                               # page and lab tests, Node 20+
npm run demo                           # the live page at http://localhost:8080
```

For the full benchmark, put the 13 `.binetflow` files listed in [`ctu/flows.py`](ctu/flows.py) (2.73 GB, from [mcfp.felk.cvut.cz](https://mcfp.felk.cvut.cz/publicDatasets/)) in `data/ctu13/`, then run each of these. They take one to two minutes each.

```bash
python -m ctu.bench design
python -m ctu.bench test
python -m ctu.bench second
python -m ctu.triage --build
```

| Path | What is there |
|---|---|
| [`ctu/`](ctu) | detector, benchmark and command line tool for real traffic |
| [`docs/`](docs) | the live page and every result as JSON |
| [`docs/LAB.md`](docs/LAB.md) | earlier work: the simulated lab and the original capture pipeline |

## Credits

Data: García, Grill, Stiborek and Zunino, *An empirical comparison of botnet detection methods*, Computers & Security 45, 2014. CC BY. Addresses are removed from the live page.

MIT License.
