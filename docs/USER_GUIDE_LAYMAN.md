# PulseCheck in plain words

## What it is
A watchman that tests the NAS, Blaze, your local network and the internet every minute, from a machine placed like an editor's. When something is slow it works out which area is the likely cause, names the team responsible, and prepares the proof to hand them.

## After installation: do I need to run anything?
**No.** It keeps monitoring by itself, every 30-60 seconds, 24 hours a day, as long as:
1. the computer is on and the user stays logged in (autostart installed: Part 5 of the installation guide),
2. the NAS share is mounted on that computer,
3. the computer can reach the NAS, Blaze and the internet.
You only open the dashboard to look, or when someone complains. When a problem lasts more than about a minute it opens an incident and e-mails the right team automatically. When it clears, it marks it recovered and tells them.

**First days:** it learns what is normal for your setup (about a day or more of data). Until then it uses fixed limits (for example NAS reading slower than 50 MB/s), which may be too strict or too loose; adjust `THRESH_*` in `.env` after you have seen real numbers.

## An editor says "the NAS is slow" (or Blaze, or the internet). What do I do?
1. **Open Overview.** Look at **Current diagnosis** and the **Responsibility** cards.
   - A red/amber card with a likely culprit and team is your answer.
2. **Open the incident** (Incidents > click it). You get the timeline, evidence and next action. Press **Evidence report (PDF) for the team** and **Message to send**, then e-mail both to the named team (NAS team, Blaze vendor or internet provider).
3. **Everything looks green but they still complain right now?** Press **RUN FULL DIAGNOSTIC**. It repeats every test immediately, compares with normal, and gives a diagnosis plus a PDF in a minute or two.
4. **It was slow earlier** (for example at 3:15 pm)? Incidents > **What was happening at a given time?** > pick the time > Look up (PDF available).

## Is the result enough to give to the NAS team or the vendor?
You get: when it started and ended; the measured numbers now versus normal (for example folder listing 40 ms -> 900 ms, read speed 120 -> 15 MB/s); which stage was slow (for Blaze: connection fast but first answer slow; for the NAS: connection fast but file operations slow); proof that the other areas were normal at the same time; the machine(s) it was measured from; and a ready-to-send message. See `sample/PulseCheck_Sample.html` (simulated data) for exactly how this looks.

What it **cannot** prove: what is broken inside the NAS or Blaze (a disk, a database, a rebuild) or inside the provider's network. It shows *where* the delay happens; the owner investigates *why*. If the measuring machine is the only one installed, the report says the results come from one location, and confidence stays at "medium" at most. If a vendor argues "it's your network", the report shows gateway and connection times were normal at that moment.

## What the words mean
| Word | Meaning |
|---|---|
| ok | Within normal. |
| watch | One bad result; not yet counted as a problem. |
| degraded | Slow for several checks in a row (or far worse than its own normal). |
| failed | Failed several checks in a row. |
| unverified | Could not tell (for example ping is blocked); not a failure. |
| skipped | Not tested (for example the share is not mounted); the reason is shown. |
| Likely cause / Possible cause | Our inference from measurements, with confidence. |
| Insufficient evidence | Not enough data to decide; it says what to run next. |

## "Everything is green but editors still say it is slow"
Possible reasons: the problem only appears under heavy multi-editor media load (the test reads one small file); it is in another network area (add a probe there); it lasts less than a minute between checks (lower the `INTERVAL_*` values); or it is inside the editing software itself. Run the full diagnostic *while* it is slow, and look up that time afterwards.

## Who can do what
Admins: run diagnostics, edit incident notes, manage users. Viewers: look at everything, download reports.
