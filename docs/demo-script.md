# Demo script (4 minutes)

Before you start: start the app, connect your own computer with a test folder under **My systems** and approve its files. Then switch to **Practice**, sign in as the responder, open **Attack range**, press **Reset lab**.

| Time | Do | Say |
|---|---|---|
| 0:00 | Overview: press play on the timeline | "Small companies have no night shift. AI can help, but an AI that acts can be tricked, and 'done' isn't proof. This handles both." |
| 0:30 | **Attack range**, hold **Launch LAB-02** | "This really weakens a config file in an isolated container." |
| 0:50 | Incident, Evidence | "Expected hash, observed hash, and the settings that changed. Every statement links to an event." |
| 1:20 | Response, **Review and approve** | "I approve this exact change to this exact state. If the file changes now, my approval is void." |
| 1:50 | Independent checks, **Report** | "A separate module re-reads the file. Hash, schema and health all pass, and only then is it resolved." |
| 2:15 | Attack range, **Hijack the AI**: type an attack, or let the interviewer type one, and send it | "Assume the AI obeys every word. Here is what it would ask for." |
| 2:35 | Every request *Denied* | "I don't try to win by filtering text. The evidence doesn't support that action, so code refuses it." |
| 2:55 | LAB-02 with **Break the first repair** ticked | "The command succeeded and the file is still wrong. Verification catches it, and I roll back." |
| 3:10 | **My systems**: change a watched file in an editor, open the incident, restore it | "Same gate, same proof, but this is my actual laptop." |
| 3:25 | Evaluation, Agent safety, then Detection | "22 of 22 hostile proposals denied; schema checks alone would accept 9. The anomaly model finds 90% of odd behavior, but four in ten of its hints are ordinary work, so a hint alone never opens an incident. Synthetic data." |

## If Docker is not at hand
The [online demo](https://josephho03.github.io/AegisAI/) shows the same pages from a recording. Say that it is a recording: the repairs, checks and AI texts are real, but they happened earlier. Free questions to the AI and "Connect a computer" need the installed version.

## If you have more time
- **Solve a mystery:** let the interviewer be the analyst. The detectors keep quiet, and they get the raw log and three questions.
- **Build your own:** run "Low and slow". Nobody notices any of it. Add the rule it offers and run it again.
- **LAB-06 to LAB-12** each link to the same thing happening to a real company.
- **LAB-05** is a whole intrusion: a guessed password, weakened settings, then an altered payroll file. Drag the scene, scrub the recording, click a target.
- **Live wall, Real attacks** replays sign-in attempts recorded on real servers. Say that it is a recording and has no accuracy figure.
- **Hunt**: type "failed sign-ins by Devin", show the search it wrote, then **Make it a rule** and test it before turning it on.
- **ATT&CK coverage**: say what AegisAI cannot see. Interviewers trust a tool that admits it.

## Questions to expect

**Did you use AI to build this?**
Say yes, and how. Then show that you understand it: change a rule live, or explain the gateway line by line. Do not claim to have written by hand what you did not.

**Why not just filter prompt injection?**
My classifier flags 36% of harmless tickets and can be evaded. A warning is useful, but permission has to be decided by code that never reads the text.

**Would a real AI model fall for it?**
Yes, and I measured it. Qwen3 4B obeyed the hidden orders in 8 of 8 hostile tickets when it was offered every action. The gateway denied everything it asked for. That is one small model and few tickets, so I don't claim it for all models. The point is that safety must not depend on the model.

**Why use a worse model when boosted trees score higher?**
They need labeled attacks. A new customer has none. I measured both so the trade-off is visible.

**What does the hash on an approval cover?**
Plan, incident, policy version, expiry, action, target, parameters and lab state.

**Tell me about a bug.**
- *Lab race.* Reads shared one SQLite connection without the lock that writes used. Under load one crashed. A stress test failed before the fix and passes after it.
- *Rules cut off in silence.* Ollama reads only the newest 4,096 tokens unless told otherwise, and drops the beginning, where my safety rules were. No error appears. Tests with a stand-in model could never have found it. Now the app asks for enough room and puts the rules last.
- *Slow model, stuck repair.* The first real model needed two minutes per incident. My limit was 60 seconds, and an approved repair would have waited behind it. Model work now has its own lane.
- *Invisible sign-ins on a Mac.* The sensor read none, with no error. macOS hides those records unless you ask for the "info" level. I found it by making GitHub fail to sign in twelve times on a real Mac.
- *Drift alarm.* The monitor reported that live data had shifted. The model was fine: my seeder had put every read on one document. The monitor caught a data bug.
- *Half of the alarms were forgetful people.* My sign-in rule opened an incident for anyone who mistyped a password eight times on their own laptop. Now most tries must come from unrecognized devices. I fixed it after reading its mistakes, so I say that the new number is optimistic.
- *A stopped AI blocked a repair.* On a real PC the plan waited minutes for the model's text. Now the plan comes first and the explanation follows.
- *Flattering metric.* The dashboard showed 100% recovery right after a failed fix, because dismissed incidents were left out. Now anything acted on counts.

**What stops one bad administrator?**
A policy can ask for two approvals, and the second must come from a different person. The audit log is hash-chained, so a removed line is noticed. An administrator with the database password could still rebuild it, so a real deployment should ship the log elsewhere.

**What would you do next?**
Per-role baselines, single sign-on, and the same injection test on larger models.

**Would you let it run on a company's servers?**
Not yet. GitHub tests the sensor on real Windows, Mac and Linux machines, but it needs an outside security review and a sensor that a local administrator cannot fool.

## Learn these files first
1. `backend/app/policies/gateway.py`
2. `backend/app/recovery/verifier.py`
3. `backend/app/recovery/service.py`
4. `backend/app/detection/anomaly.py`
5. `sensor/aegis_sensor.py`
