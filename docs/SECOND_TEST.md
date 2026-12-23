# Second test: results against the predictions

Predictions: [PREREGISTRATION.md](PREREGISTRATION.md), pushed in `70bbcce` before the files were opened. Results:
[ctu13_second.json](ctu13_second.json), from one run of `python -m ctu.bench second` over 81.8 hours of traffic.

## Infected machines found at about 5 false alarms a day

| | scenario 2 | scenario 3 | scenario 9 | scenario 10 | total of 22 | predicted | clean machines a day |
|---|--:|--:|--:|--:|--:|--:|--:|
| **three signs** | 1 of 1 | 0 of 1 | 10 of 10 | 10 of 10 | **21** | 11 (8 to 16) | 3.2 |
| boosted trees | 1 | 0 | 10 | 10 | 21 | 15 (9 to 21) | 5.0 |
| tail detector | 1 | 0 | 10 | 3 | 14 | none made | 1.8 |
| tail, compared with similar machines | 1 | 1 | 10 | 0 | 12 | none made | 2.3 |
| simple rules | 1 | 0 | 10 | 0 | 11 | 17 (9 to 21) | 0.9 |
| tail, summed evidence | 1 | 0 | 0 | 10 | 11 | none made | 1.5 |
| isolation forest | 0 | 0 | 0 | 0 | 0 | none made | 1.2 |
| original Net.AI method | 0 | 0 | 0 | 0 | 0 | 0 (0 to 2) | 2.3 |

## The six predictions

| | prediction | confidence | outcome |
|---|---|--:|---|
| 1 | Simple rules finds more than three signs | 65% | **Wrong.** 11 against 21 |
| 2 | Three signs finds at least 8 of 10 in scenario 9 | 75% | Right: 10 |
| 3 | Three signs finds at most 3 of 10 in scenario 10 | 65% | **Wrong.** 10 |
| 4 | No detector in the prediction table finds the scenario 3 machine | 55% | Right. The similar-machines tail detector, which was not in that table, did find it, after 30 hours |
| 5 | Three signs names 3 to 9 clean machines a day | 70% | Right: 3.2 |
| 6 | Grouping cuts three signs' clean cases by at least 25% | 55% | **Wrong.** No reduction: 11 machines, 11 cases |

Three right and three wrong. The total for three signs also fell outside its 80% range.

## Why I was wrong

- **Scenario 10 is a ping flood, not a UDP flood.** I wrote the UDP claim from memory of the dataset's description. Each bot sent
  over 6,000 pings at one machine in five minutes, and a ping flood is one of the three signs. The same family did the same thing in a
  tuning recording (scenario 11), so this shows the sign is reliable, not that it generalises.
- **Grouping solved one outage, not false alarms in general.** It made no difference to clean machines here. It did turn the ten
  scenario 10 bots into a single case, because they shared one target.

## What this does and does not show

- Twenty of the 22 machines sit in two recordings where ten copies of one bot ran together. Counted by recording, across both
  tests, three signs finds infections in 5 of 7, boosted trees in 5 of 7 and simple rules in 4 of 7. That does not separate them.
- Simple rules catches all ten scenario 10 bots at its next alarm level, for 2.1 clean machines a day. Its miss is about where the alarm level sat.
- Boosted trees is far quicker on these recordings, often within 5 minutes, against 1.6 to 2.6 hours for three signs. It had
  labelled Rbot traffic to learn from. Three signs waits until a bot does something loud.
- At its strictest level three signs still finds 21 of 22 and names no clean machine in 81.8 hours. I set "about 5 a day" as the
  main setting beforehand, so that is the result to quote.

## Untested ideas from this data

- One campus machine is named in most recordings, always for pings. A list of machines already checked would remove it.
- Combining boosted trees (fast) with the similar-machines detector (caught the slow scanner) might cover scenario 3.
