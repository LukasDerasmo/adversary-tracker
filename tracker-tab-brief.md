# Brief: "Adversary Tracker" tab for lukasderasmo.com

Paste this into the lukasderasmo.com chat. Everything below is checked against eval run 47993620054 (main, commit aefcd0e, 2026-12-08).

## The ask

Add an **Adversary Tracker** tab right after Projects. It should show what the tool does, how it beats asking an LLM with web search, and how it was tested. Keep the site's voice: plain sentences, numbers up front, no hype.

## What the tool does (3–4 sentences)

Adversary Tracker follows one threat group, Lazarus Group, the North Korean state hackers, and drafts a weekly intelligence report for an analyst to finish. Every Monday it reads 14 security publishers and runs 20 web searches. It keeps only articles where the group is the actor, and quotes them word for word with a link to each source. It also pulls checked indicators (hashes, domains, CVEs) and MITRE ATT&CK techniques. A GitHub Actions workflow runs it on a schedule and opens the draft as a pull request. The analyst writes the judgments; the tool does the collection and the evidence.

## Tool vs plain LLM search (30 days of Lazarus reporting)

The plain baseline is Gemini with Google Search grounding, asked the question an analyst would type, sampled 3 times. Both are scored against the same answer key of 9 stories a human picked as the month's real Lazarus news.

| Measure | Adversary Tracker | Plain LLM search |
| --- | --- | --- |
| Real stories found (recall) | 89% (8 of 9) | 19% (mean of 33%, 22%, 0%) |
| Items actually about the group (precision) | 94%* | 67% |
| Quotes found word for word in the cited source | 100% (enforced) | 0% |
| Cited source names the group | 100% (enforced) | 86% |
| Wikipedia/profile pages cited as news | 0 | 1 |
| Checked ATT&CK IDs and indicators | yes | no |

Plain search kept landing on the one big headline (the DOJ/FBI action on the $6.3B Binance theft). It missed the vendor research from Unit 42, Cisco Talos, Microsoft, AhnLab and Arctic Wolf. It also can't show that its sentences came from its sources.

\* 88% as first scored; 94% after one unreviewed article (crypto.news on the stolen Binance funds moving) was labeled relevant under the answer key's existing rule.

Fairness note to keep on the page: plain search wasn't told to quote word for word, so the 0% shows what you get by default, not the most it could do. Recall is the fairest comparison.

## How it was tested

- An answer key (gold file) of 9 real stories from the 30 days before Dec 8, 2026, plus labels for articles that are off-topic.
- A scorecard with six checks, each with a target:

| Check | Result | Target |
| --- | --- | --- |
| Recall | 89% | ≥ 80% |
| Precision | 94%, 0 known-irrelevant kept | ≥ 90% |
| Indicator integrity | 9 of 9 verbatim, 0 fake CVEs, 0 benign platforms listed as IOCs | 100% |
| Model errors | 0 of 45 calls rejected | < 15% |
| What's New | 8 of 8 stories have a verified quote, grouped by story | all |
| Runtime | 11.5 min, 20 searches, 45 model calls | < 15 min |

- From the first measured run to the final one, precision rose from 62% to 94% and model errors fell from 52% to 0%.
- 163 offline tests. Each fix was re-run live against the answer key, and an independent review pass checked the scoring.
- Honest limits, worth a line on the page: run to run, precision moves a few points, because the model reads the same article slightly differently each time. The one missed story, a CYFIRMA report, was never found by any source. The same code on a second group (Volt Typhoon) found 0 of 4 stories, so the tool is tuned for Lazarus for now.

## Links

- Repo: https://github.com/LukasDerasmo/adversary-tracker
- Eval run: https://github.com/LukasDerasmo/adversary-tracker/actions/runs/47993620054
- A sample weekly draft: https://github.com/LukasDerasmo/adversary-tracker/pull/26

## Site notes (from reading the source; the site chat should confirm)

- A tab is a `Section` in `src/data.ts` (`sections` array). Its `entries` each have `id`, `org`, `role`, `dates`, `bullets` (résumé lines) and `writeup` (paragraphs shown when opened). Put it right after `projects`.
- Every card needs a `looks` entry and a drawing in `src/components/Cover.tsx` (the `looks` and `drawings` records). A missing drawing would likely break the card. The drawings share one style: hairline edges, small round nodes and a lime accent. A small graph of sources feeding one ringed node would fit.
- Add a page description in `src/routes.ts` under `descriptions`.
- Preview with `npm run dev`, then `npm run qa`. Publishing goes through the `source` branch. The local checkout is on `deploy-tmp`, which tracks `origin/source`.
- A possible split into three entries: "What it does", "Tool vs plain LLM search", "How it was tested".
