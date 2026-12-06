# Job states: what every event does to a job

The one table the job state machine is checked against. Code: `JobService` (offer, report, sweep, cancel), `SuspensionStore` (cancelQueued, fence),
`ExecutionGate`. The test `tests/Integration/Rmm/JobStateTableTest.php` walks every row below; change a rule here and in the test first.

## Rules the table encodes

1. **No path reaches `running` while the device is suspended** (or its suspension state cannot be read): a `running` report for an execution job (`powershell`,
   `shell`, `python`) of such a device is answered 409 `start_refused`; the job ends `cancelled` / `execution_suspended` (state unreadable: the row is left as it
   is). The agent launches a job only after a 2xx to its `running` report.
2. **A delivered job at the moment of a suspension is fenced**: it stays `queued` with reason `suspended_after_delivery`, is never offered again and never swept
   to a guess; its `running` report is refused (rule 1). If the agent ran it anyway (an agent that ignored the 409), its final result is recorded as
   `ran_after_suspension` with the audit line `Job Ran After Suspension`.
3. **The sweep only guesses.** `never_started` (non-destructive, offered at least `job_max_attempts` times, no `running` report) and `result_lost` (destructive,
   offered, no `running` report) are guesses; the job may still start (the agent may be busy with another job). Such a job is REOPENED by its `running` report:
   `running` / `late_start`, `started_at` set, and its result is stored `late_result`. A destructive job is not swept while its device has a `running` job, and is
   reopened only within 600 s of the guess. Nothing is reopened past `expires_at`.
4. **Expiry is a decision, not a guess**: a queued job past `expires_at` is `expired` / `expired_before_run` (fenced: `expired_while_fenced`); its `running`
   report is 409. A FINAL result for it is still kept (the agent ran it before it expired locally): `late_result`, or `ran_after_suspension` for a fenced one.
5. **Final results are recorded once**: a replay of the same final state changes nothing and writes no outcome row. A late result writes its own outcome row
   (`late: true`) next to the sweep's guess row, so statistics must filter on `late`.
6. A result is accepted for a `cancelled` / `execution_suspended` job only when the job was delivered (`offered_count > 0`); never for `cancelled_by_user`.
7. `cancel` (a technician) closes a queued job, and also a job the sweep only guessed lost (`never_started` / `result_lost`, never started): the agent is then told
   409 at its start. A real late result of such a job (an agent from before round 4 ran it anyway) is refused 409: accepted loss, documented.

Legend: S = the device is suspended; U = suspension state unreadable; "row" = state/reason of the job row; offered = `offered_count > 0`.

## Running report (agent: "I am about to launch")

| # | Job before | Answer | Job after |
|---|---|---|---|
| R1 | queued, offered, not S | 200 | running |
| R2 | queued, offered, S | 409 start_refused | cancelled / execution_suspended |
| R3 | queued, fenced | 409 start_refused | cancelled / execution_suspended |
| R4 | queued, expired | 409 start_refused | expired / expired_before_run |
| R5 | queued, fenced, expired | 409 start_refused | expired / expired_while_fenced |
| R6 | failed / never_started, never started | 200 | running / late_start |
| R7 | failed / never_started, S | 409 start_refused | cancelled / execution_suspended |
| R8 | failed / never_started, expired | 409 start_refused | unchanged |
| R9 | failed / result_lost, destructive, guessed 30 s ago | 200 | running / late_start |
| R10 | failed / result_lost, destructive, guessed 2 h ago | 409 start_refused | unchanged |
| R11 | expired / expired_before_run | 409 start_refused | unchanged |
| R12 | cancelled / cancelled_by_user | 409 start_refused | unchanged |
| R13 | cancelled / execution_suspended | 409 start_refused | unchanged |
| R14 | succeeded | 409 start_refused | unchanged |
| R15 | timed_out / no_result_by_deadline (it did start) | 200 (replay) | unchanged |
| R16 | queued, offered, U | 409 start_refused | unchanged |

## Final report (agent: "succeeded")

| # | Job before | Answer | Job after | Outcome rows |
|---|---|---|---|---|
| F1 | running | 200 | succeeded | 1 |
| F2 | running / late_start | 200 | succeeded / late_result | 1 (late) |
| F3 | queued, fenced | 200 | succeeded / ran_after_suspension | 1 + audit |
| F4 | cancelled / execution_suspended, offered | 200 | succeeded / ran_after_suspension | 1 + audit |
| F5 | cancelled / execution_suspended, never offered | 409 | unchanged | 0 |
| F6 | cancelled / cancelled_by_user | 409 | unchanged | 0 |
| F7 | failed / result_lost | 200 | succeeded / late_result | 1 (late) |
| F8 | failed / never_started | 200 | succeeded / late_result | 1 (late) |
| F9 | expired / expired_before_run | 200 | succeeded / late_result | 1 (late) |
| F10 | expired / expired_while_fenced, offered | 200 | succeeded / ran_after_suspension | 1 + audit |
| F11 | queued, past expires_at | 200 | succeeded / late_result | 1 (late) |
| F12 | succeeded (replay) | 200 | unchanged | 0 |

## Sweep

| # | Job before | Job after |
|---|---|---|
| W1 | queued, non-destructive, offered max times, ack window over | failed / never_started |
| W2 | queued, destructive, offered, ack window over, no running job on the device | failed / result_lost |
| W3 | same, the device has a running job | queued (unchanged) |
| W4 | queued, fenced, offered, aged | queued (unchanged) |
| W5 | queued, past expires_at | expired / expired_before_run |
| W6 | queued, fenced, past expires_at | expired / expired_while_fenced |

## Suspension (suspend) and cancel

| # | Event | Job before | Job after |
|---|---|---|---|
| S1 | suspend | queued, never offered | cancelled / execution_suspended |
| S2 | suspend | queued, offered | queued / suspended_after_delivery |
| S3 | suspend | failed / never_started, never started, not expired | cancelled / execution_suspended |
| S4 | suspend | failed / never_started, expired | unchanged |
| S5 | suspend | running | unchanged |
| C1 | cancel | queued | cancelled / cancelled_by_user |
| C2 | cancel | failed / never_started, never started | cancelled / cancelled_by_user |
| C3 | cancel | running | unchanged (cancel answers false) |

## Offer (agent polls)

| # | Job | Offered? |
|---|---|---|
| O1 | queued, fenced (also after the suspension is lifted) | never |
