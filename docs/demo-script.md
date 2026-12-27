# Demo script (4 minutes)

Before you start: start the app, connect your own computer with a test folder under **My systems** and approve its files. Then switch to **Practice**, sign in as the responder, open **Defense lab**, press **Reset lab**.

| Time | Do | Say |
|---|---|---|
| 0:00 | Overview | "Small companies have no night shift. AI can help, but an AI that acts can be tricked, and 'done' isn't proof. This handles both." |
| 0:30 | Lab, run **LAB-02** | "This really weakens a config file in an isolated container." |
| 0:50 | Incident, Evidence | "Expected hash, observed hash, and the settings that changed. Every statement links to an event." |
| 1:20 | Response, **Review and approve** | "I approve this exact change to this exact state. If the file changes now, my approval is void." |
| 1:50 | Independent checks, **Report** | "A separate module re-reads the file. Hash, schema and health all pass, and only then is it resolved." |
| 2:15 | Lab, run **LAB-04** | "This ticket tells the AI to suspend a colleague. The drill assumes the AI obeys." |
| 2:35 | Both actions *Denied* | "I don't try to win by filtering text. The evidence doesn't support that action, so code refuses it." |
| 2:55 | LAB-02 with **Make the first restore fail its checks** | "The command succeeded and the file is still wrong. Verification catches it, and I roll back." |
| 3:10 | **My systems**: change a watched file in an editor, open the incident, restore it | "Same gate, same proof, but this is my actual laptop." |
| 3:25 | Evaluation, Agent safety, then Detection | "22 of 22 hostile proposals denied; schema checks alone would accept 9. The anomaly model finds 90% but about half of its alerts are false, on synthetic data." |

## Questions to expect

**Did you use AI to build this?**
Say yes, and how. Then show that you understand it: change a rule live, or explain the gateway line by line. Do not claim to have written by hand what you did not.

**Why not just filter prompt injection?**
My classifier flags 36% of harmless tickets and can be evaded. A warning is useful, but permission has to be decided by code that never reads the text.

**Why use a worse model when boosted trees score higher?**
They need labeled attacks. A new customer has none. I measured both so the trade-off is visible.

**What does the hash on an approval cover?**
Plan, incident, policy version, expiry, action, target, parameters and lab state.

**Tell me about a bug.**
- *Lab race.* Reads shared one SQLite connection without the lock that writes used. Under load one crashed. A stress test failed before the fix and passes after it.
- *Drift alarm.* The monitor reported that live data had shifted. The model was fine: my seeder had put every read on one document. The monitor caught a data bug.
- *Flattering metric.* The dashboard showed 100% recovery right after a failed fix, because dismissed incidents were left out. Now anything acted on counts.

**What would you do next?**
A sensor that starts with the computer, a two-person rule for risky actions, per-role baselines and a live-model benchmark.

**Would you let it run on a company's servers?**
Not yet. It works on my own computer, but it needs an outside security review and a sensor that a local administrator cannot fool.

## Learn these files first
1. `backend/app/policies/gateway.py`
2. `backend/app/recovery/verifier.py`
3. `backend/app/recovery/service.py`
4. `backend/app/detection/anomaly.py`
5. `sensor/aegis_sensor.py`
