# Second test: predictions written before opening the data

Written 2026-12-23. The commit that adds this file comes before any result from these four recordings. While it was written
the files were downloading; none had been parsed, plotted or read.

## What is tested

Four CTU-13 recordings not used so far: scenario 2 (Neris), 3 (Rbot), 9 (Neris) and 10 (Rbot). The dataset's description gives
1, 1, 10 and 10 infected machines: 22 in total. Both families have been seen before (Rbot in tuning, Neris in the first test),
so this measures **reliability on more machines, not detection of new malware**.

Everything is frozen: models fitted on the six tuning recordings, smoothing and alarm levels from `docs/ctu13_design.json`.
One command, run once: `python -m ctu.bench second`. The main setting is "about 5 false alarms a day".

## What I already know, and how it shapes the guesses

From the published description of the dataset: scenarios 2 and 9 send spam and commit click fraud, scenario 3 scans ports under
its IRC control channel, and scenario 10 is a UDP flood. The "three signs" detector watches for mail, dead services and *ping* floods. It has no
sign for a UDP flood. "Simple rules" does: it counts connections to the busiest service.

## Predictions at about 5 false alarms a day

| | scenario 2 (of 1) | scenario 3 (of 1) | scenario 9 (of 10) | scenario 10 (of 10) | total of 22 | 80% range |
|---|--:|--:|--:|--:|--:|--:|
| three signs | 1 | 0 | 9 | 1 | **11** | 8 to 16 |
| simple rules | 1 | 0 | 9 | 7 | **17** | 9 to 21 |
| boosted trees | 1 | 0 | 9 | 5 | **15** | 9 to 21 |
| original Net.AI method | 0 | 0 | 0 | 0 | **0** | 0 to 2 |

1. **Simple rules finds more infected machines than three signs**, my own chosen detector. Confidence 65%.
2. Three signs finds at least 8 of the 10 machines in scenario 9. Confidence 75%.
3. Three signs finds at most 3 of the 10 in scenario 10. Confidence 65%.
4. No detector in the table finds the scenario 3 machine. Confidence 55%.
5. Three signs names 3 to 9 clean machines a day. Confidence 70%.
6. Grouping alarms by shared target cuts three signs' clean cases by at least 25% compared with clean machines. Confidence 55%.
   It was 8 machines to 5 cases on the first test, where the idea came from, so that number does not count as evidence.

## How it will be read

- The ten machines within scenario 9, and within scenario 10, ran the same malware at the same time. They are close to one
  observation repeated ten times. I will report results per recording and make no significance claim from the total of 22.
- If simple rules wins, the README will recommend simple rules.
- No detector, level or sign will be changed and rerun on these recordings. Ideas that come from them are listed as untested.
