# Storigen ON / OFF test (PulseCheck Stage 6)

Question answered: **do Blaze and the NAS get slower when Storigen is running?** (Storigen's watcher scans NAS folders constantly, so it can load the NAS as well as Blaze.)

## One-time setup (admin)
1. In `.env` set `BLAZE_BASE_URL`, `BLAZE_API_ENABLED=true`, and the login of a **dedicated Blaze user** (`BLAZE_API_USERNAME`, `BLAZE_API_PASSWORD_HASH`). Optionally add a database-backed path to `BLAZE_API_PATHS` (see `.env.example`).
2. Run PulseCheck on a machine that is **not** the Storigen machine. Restart it.
3. Open **Application Health**: you should see `blazeapi` rows (about one reading every 10 s) next to the Blaze home-page check.

## Running the test
1. Open **Storigen Test**. Let PulseCheck measure for 30 minutes with Storigen in its normal state and press **Storigen is now ON** (or OFF), so it knows the starting state.
2. Stop Storigen on its machine, then press **Storigen is now OFF**. If you stopped it a few minutes ago, enter "minutes ago".
3. Leave it 30-60 minutes. Start Storigen, press **Storigen is now ON**. Leave it the same time.
4. Repeat OFF/ON once more at a similar time of day. Then open the report (or **Download report**).

## NAS in the report
If a NAS is configured in `.env` (`NAS_1_HOST`, share path, a pre-placed test file), the report also compares, ON vs OFF: connection time (network), folder listing, read speed and, only if write tests are enabled, write speed. Read speed is "higher is better", so it is judged on the lowest 5% of readings. If no NAS data exists, the report says so instead of leaving it out silently.

## Reading the report
- **No meaningful difference**: Storigen is not what slows these Blaze requests.
- **Storigen ON was slower**: median, 95th percentile or failures clearly worse with Storigen on, in every ON period. Reduce Storigen's load (`BLAZE_SCRIPTS=0`, longer `BLAZE_POLL_SECS`) and test again.
- **Mixed**: slower only in some ON periods: other load at those times; repeat.
- The table "first 10 minutes after a switch" shows whether Blaze speeds up **immediately** when Storigen stops, or only gradually (which points to something other than Storigen).
- "Connect" is network time; "Wait for answer" is Blaze's own time.

## Fair-test rules
- Same time of day and workload for ON and OFF. Avoid 06:30-06:35 if Blaze freezes then.
- Do not restart Storigen during a period; start it without a backlog (dry mode) if many clips are waiting.
- Wrong clicks: delete the record on the Storigen Test page. **Incidents > What was happening at a given time?** also says whether Storigen was ON or OFF.

## Limits
The test measures how fast Blaze answers PulseCheck's requests from one machine. It cannot see what each editor feels or load inside Blaze that does not affect those requests; Blaze's own server logs are the final proof.
