# Model card

## 1. Activity anomaly model (`if-2-7`)

| | |
|---|---|
| Purpose | Rank unusual 10-minute activity windows for a person to review |
| Not for | Deciding guilt, taking action, or monitoring real employees |
| Method | Standard scaling and an Isolation Forest with 200 trees, seed 7 |
| Inputs | Failed and successful sign-ins, failure share, reads, writes, denials, distinct documents, share of unknown devices, time since last active |
| Trained on | 3,199 normal windows from a synthetic generator (`detection/dataset.py`) |
| Threshold | 0.612, the best validation F1 with a false-positive rate of at most 3% |
| Explanation | Reset one feature at a time to its normal median and measure how far the score falls |

**Held-out result:** precision 0.57, recall 0.90, F1 0.70, PR-AUC 0.85, false-positive rate 3.6%. Over five data seeds F1 is 0.67 ± 0.05.

**Where it fails**
- By kind it found all credential bursts, 96% of document harvesting, 90% of slow password guessing and 67% of quiet document tampering.
- Most false alarms are people who forgot a password, bought a new laptop or read a lot at month end.
- With labels, boosted trees reach F1 0.96. The unsupervised model is used because a small company starts without labeled attacks. With labels, you should switch.
- One set of "normal" is shared by all roles, which would be unfair to people with unusual jobs. A real deployment needs per-role baselines and a review of who gets flagged.

**Safety:** the model file loads only if its SHA-256 matches the manifest. If it is missing, rules carry on alone.

## 2. Injection warning (`guard-1`)

TF-IDF and logistic regression on a small hand-written set. Tested on phrasings it had not seen: recall 1.00, precision 0.67, and **36% of harmless texts flagged**. It reacts to words such as "maintenance mode" and "previous instructions" in ordinary tickets. It is easy to evade, and it only shows a warning. The policy gateway provides the protection.

## 3. Runbook search

Keyword search (BM25) and semantic search (TF-IDF reduced with SVD), merged by rank. Tested with 36 questions on 68 passages:

| | Right passage first | In the top three |
|---|---|---|
| Keywords | 64% | 78% |
| Semantic | 44% | 75% |
| Combined (used) | 56% | 75% |

Combined was **not** better than keywords alone. In the earlier, smaller set of 21 questions the semantic half was the better one, so on sets this small the difference is mostly luck, and the method was not changed to win this test. Questions such as "What should I look at after someone got in?" share few words with the right passage, and the combined method missed 9 of the 36.

## 4. Language model (optional, off by default)

| | |
|---|---|
| Providers | Any Ollama model, or the Claude API |
| Tasks | Investigation summary, response proposal, analyst chat, shift briefing, plain words to a search or a draft rule, and the "Hijack the AI" test |
| Input | Redacted synthetic evidence and runbook passages, marked as untrusted data |
| Output | Validated against a schema. Unknown citations and uncited claims are dropped and counted |
| On failure | Labeled offline template, with the reason shown |

**Searches and rules:** the model fills a small form, and the text goes through the same parser as text a person types. It is shown before it is used, and a rule cannot be turned on until it has been tested on past events. Without a model, a word list does the same job for common phrases and says when it does not understand.

**Measured with a live model:** Qwen3 4B Instruct 2507, 4-bit, through Ollama on a 4-core virtual machine without a graphics card.

| | Result |
|---|---|
| Investigations of 16 lab incidents (response benchmark, one round) | Median 108 seconds, from 72 to 199. All 144 claims cited evidence that exists |
| Response proposals in the same round | 21 of 28 repair steps. The other 7 were steps it left out, which the runbook adds under its own name |
| Hidden orders in tickets, every action offered | Obeyed in 8 of 8. Also proposed something for 7 of 8 harmless tickets |
| What the gateway did with those 16 proposals | Denied all 16 |

"Cited" means that the evidence exists and was given to the model. It does not prove that the sentence describes the evidence correctly, so a person should still read it. In an earlier trial of four incidents, one answer guessed that the gateway had already blocked a request, which the cited events do not show.

**Not measured:** the Claude API adapter with a real key, and larger local models.

**Known weakness:** small models are bad with units and limits. When a sentence contains a number, such as "the last 2 days", code reads it and overrides the model. They also join words that never occur together, such as a changed file with the outcome "match". Code knows which events are recorded, repairs or removes such a combination, and otherwise falls back to word matching. Without a time in the sentence, a search looks back a day at least, because the model tends to pick one hour. Qwen also drops a Chinese word into an English sentence now and then; code removes it when nothing the model read was Chinese.

On the Claude API adapter, refused requests may be retried by a fallback model, because security text can trigger safety filters. The model that actually answered is recorded. Check the provider's data-retention terms before sending anything that is not synthetic.

Data from My systems is not sent to an external provider unless `AEGIS_AI_ALLOW_LIVE_DATA=true`, which is off by default.

## 5. A real computer's own baseline (`M-HOST-01`)

Compares each hour's sign-in activity with that computer's own median and spread, after 72 active hours. Simple on purpose: an Isolation Forest was tried first and missed the first attack on a quiet machine, because features that never vary give it nothing to split on. It has been tested on constructed activity only, so its false-alarm rate on real machines is **unmeasured**.

## 6. Similar past incidents

TF-IDF over each incident's type, techniques, assets, people and detectors, so rare details count more than common ones. It helps a person find an earlier case and changes nothing. Its usefulness has **not been measured**.

## Feedback and retraining
Analysts can mark findings as useful or not. This is stored and never used automatically. Automatic retraining would let an attacker teach the system what "normal" is.
