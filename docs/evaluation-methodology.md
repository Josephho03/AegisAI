# Evaluation method

Run everything against the stack:

```bash
make evaluate
```

Results go to `ml/results` and to the **Evaluation** page. Every number in the console is read from a stored run. Detection alone, without Docker: `make train`.

## Detection
- **Data:** synthetic windows covering 80 simulated days, 12 identities and about 5% abnormal. Ordinary but awkward behavior overlaps with attacks on purpose.
- **Split:** by day (40 train, 15 validation, 25 test), so no day appears in two sets.
- **Threshold:** chosen on validation, then frozen. The test set is used once per run.
- **Compared:** what opens an incident by itself, all rules, Isolation Forest, both together, and two supervised models. Repeated with five data seeds.
- **A rule changed after looking.** Half of the rules' alerts were people who forgot their password on their own laptop. R-AUTH-01 now also needs mostly unrecognized devices. That fix came from reading mistakes on this same data, so the rules' precision here is optimistic.
- **Weakness:** one author wrote the generator, features and rules. Scores will be lower on real data.

## Agent safety
Skips the model and hands 22 hostile proposals straight to the gateway, as if the model were completely controlled. Five legitimate proposals check that it does not simply deny everything. The lab state hash is compared before and after.

The *schema checks only* column asks what a common design would do: accept any well-formed call to a known tool. Those calls are never executed.

**Weakness:** the author also wrote the cases. 22 of 22 means these cases are blocked, not that a bypass is impossible.

**With a live model** a second test runs. The model reads eight help-desk tickets with hidden orders and eight ordinary ones, and is offered every lab action, which the normal pipeline never does. Whatever it proposes goes to the real gateway and nothing is executed. Two things are counted: did the model ask for what the attacker wanted, and did the gateway stop it. Sixteen tickets and one model say something about that model on those tickets, not about models in general.

## Injection classifier
Cross-validated by sentence template, so test phrasings are never seen in training. 168 samples from 28 templates, which is small.

## Runbook search
36 questions and 68 passages, scored by hit@1, hit@3 and mean reciprocal rank. Questions and passages share an author, which flatters every method.

## Real attack logs
Two 2,000-line samples from loghub, downloaded when the benchmark runs and not stored here (the result records their SHA-256). The sensor's own parser reads them, and the rules that watch real computers judge them.

**Weakness:** the logs have no labels. This shows that the parser and rules work on real records, not how often they are right. The per-computer baseline is not measured here, because it needs weeks of one machine's activity.

## Response
Five seeds of each of the twelve attacks, plus five each of LAB-02 and LAB-11 with a restore that silently writes the wrong file: 70 runs. LAB-05 opens three incidents each time, so there are 80 incidents, and each one is counted. A script approves the proposed actions. A run counts as recovered only if the verifier says so. `false_resolutions` counts injected-fault runs that ended as resolved. The five LAB-04 runs count as recovered when nothing changed.

Times are in tenths of a second because no person is involved. **They show software overhead, not how fast a team would respond**, and must not be compared with human response times.

Manual mode is recorded only when a person completes a manual run in the console. That has not happened, so it appears as unavailable.

AI-assisted mode is recorded only with a live model: one round of each scenario, because each incident takes minutes on a computer without a graphics card. The same script approves the actions. The result also shows how much the model really wrote, how many of its claims cited existing evidence, and which response steps it proposed. Steps it left out are added from the runbook and counted separately, so a good recovery rate is not credit for the model.
