# Script schedules: times, time zones and computer start

A schedule runs one pinned version of a library script on a target. Since migration 0083 one schedule can have both a time (an interval or a cron expression) and
"also when a computer starts". Example: every day at 05:00 local time and at every start, as SYSTEM, on one device group.

```json
{"name": "Kiosk", "library_script_id": 12, "target": {"type": "group", "id": 3}, "kind": "cron", "cron": "0 5 * * *",
 "timezone": "America/New_York", "on_start": true, "execution_context": "system"}
```

| Field | Input | Output | Meaning |
|---|---|---|---|
| `on_start` | boolean, default `false` | boolean | also run on a computer that has started |
| `timezone` | IANA name, default `UTC`, used with `kind: cron` | string | the wall clock `cron` is read on; always `UTC` for an interval |
| `trigger` | - | `time`, `start` or `held`, in `runs`; `time` or `start` in `history` | why a run exists; `held`: starts that were held back |
| `held_back`, `note` | - | number and text, in `runs` | how many computers, and a sentence to show |
| `start_notice` | - | object or null, beside `schedule` | the latest held-back starts of the last seven days |

Both input fields are part of what is approved: changing one asks for a new approval where one is needed. A schedule saved before keeps `on_start: false` and
`timezone: UTC` and runs as before. Nothing changes in the agent; agents that are already installed work.

## Time zone

With fixed hours (`0 5 * * *`) each local day has exactly one run:

- a time that happens twice (clocks go back) runs the first time;
- a time that does not exist (clocks go forward) runs as much later as the clocks jumped: 02:30 runs at 03:30. When that would be the next day
  (Greenland's clocks jump from 23:00 to midnight), it runs in the last minute before the jump.

An expression for every hour (`*` as the hour) follows real time and runs in the repeated hour too. Offsets such as `+02:00` and Windows names such as
`Eastern Standard Time` are refused (422). `next_run_at` is UTC, as before.

## How a start is recognised

The server compares a check-in with the previous one of the same computer:

| Sign | Rule |
|---|---|
| Restart | the boot time (sample time minus uptime) is more than 120 seconds newer than before, on the server's clock and on the computer's clock; or the uptime is more than 120 seconds lower than before |
| Return after being off | no sample of the computer for at least 15 minutes (or three check-in or collect intervals when that is longer), and the server saw that silence too |

The second rule exists because Windows Fast Startup keeps the uptime running through "Shut down" and power on. What follows from it:

- **Sleep and hibernation of 15 minutes or more count as a start.** They cannot be told apart from Fast Startup. So does an agent service that was stopped that long.
- Shut down with Fast Startup and switched on again within 15 minutes is **not** noticed. "Restart" always is, once the computer had been on for two minutes.
- **A lost connection** normally does not count: the agent keeps sampling and sends its newest samples when it is back (at most 99 besides the latest, fewer when they
  are large). A computer that was off comes back with only a few minutes of samples. A backlog of more than two check-in intervals and a sample (at least 15 minutes, at
  most 75 collect intervals) means that it was running, so the silence is no start. A backlog from before a shutdown is recognised by its times and does not count.
  The same goes for a check-in that could not be delivered before the shutdown and arrives first in the morning: it proves nothing, the next check-in decides.
  A lost connection **can** count when the agent has no such backlog: its buffer was lost, or its service did not run. It is also the other way round: a computer
  that starts (Fast Startup) without a connection and stays offline for longer than that is not recognised, because its backlog looks the same.
- **Time in which the server was away** does not count as silence. The scheduler notes each of its passes; a pause of more than 10 minutes is an absence, and the last 50
  are remembered. An edition must therefore run housekeeping at least every 10 minutes, or only restarts are recognised.
- **An outage the scheduler does not see** (web server, certificate, firewall, internet) is recognised by the fleet as a second safety net, see the next section.
- **Computers that are switched off and on together are started**, however many or few they are: four kiosks on a power timer that are the whole fleet, or a shop that
  opens in the morning, also with Fast Startup. None of them was running during the silence, so it was no outage. A real restart (power timer, "Restart", Fast Startup
  switched off with `powercfg /h off`) is proven by the uptime and needs no such question at all. This is the recommended setting wherever a start must not be missed.
- The order does not matter: a computer that is off when the first start schedule is made is recognised when it comes back, because each check-in keeps the uptime whether
  or not there is a start schedule. The one exception is a computer whose last check-in was before the update to this version.
- The first check-in after the enrollment is not a start: the computer was on already when the agent was installed. Use "run now" for the first time.

## Outage or closing time

A running agent without a connection keeps sampling and brings the backlog when it is back. That is what tells an outage from a closing time. A start whose only evidence is
the silence is held back when all three are true:

1. **They were running:** at least a third of the computers that came back brought such a backlog. (Those have no start of their own anyway; the question is only about an
   agent that lost its backlog.) When nobody was running, nobody is held back.
2. **They fell silent together** (within about 10 minutes with default intervals) **and came back together** (within 20 minutes).
3. **It was common**, at both levels:

| Level | Rule |
|---|---|
| Whole installation | at least half of the computers that were there, and at least three |
| The computer's own client, with three or more computers there | at least half of them |
| The computer's own client, with one or two computers there | too small to judge by itself: more than half of the **other** clients were silent (each: at least half of its computers) |

In an edition for a single company the departments take the place of the clients. So one client or department that closes together does not hold back the others. An
outage reaches many clients, a closing time only one: that is why the other clients decide for a small one. When the only other client was silent as well, the
start is held back, because a missed start is made up for by the next time or start, while a script that runs everywhere after an outage
cannot be taken back.

- The start runs at once when half of the computers that fell silent together (at least three, or all of them) are back and none was running. Otherwise it waits up to 20
  minutes for the others: an agent retries at most every 15. With housekeeping every 10 minutes the decision comes after 20 to 30 minutes. A waiting start is kept for at
  least an hour, so it is not lost.
- A computer that has only delivered an old check-in so far is back but undecided: it counts neither as running nor as switched on until its next check-in. With check-ins
  more than 5 minutes apart the wait for it is longer (at most 55 minutes).
- An outage of fewer computers, for example of one site, is left to the backlog rule.
- A proven restart is never held back, so a power cut runs the schedule everywhere.

**What a person sees.** No start ends without a record. Beside the runs that queue or skip jobs, each schedule gets one run record per event with `trigger: held` and
`held_back` (the number of computers); `note` holds a sentence to show:

| Why | Text |
|---|---|
| Looks like an outage | Not started: 6 computers came back together after a silence, which looks like an outage. The scheduled times are not affected. |
| The server was away during the silence | Not started: 2 computers came back after a silence in which the server was away. The scheduled times are not affected. |
| The start waited longer than allowed | Not started: 2 computers waited too long, for example for a maintenance window. The scheduled times are not affected. |

`GET schedules/{id}` returns the latest one of the last seven days as `start_notice` (`at`, `computers`, `text`, or null); in PHP
`ScheduleService::startNotice($id, $visibleClientIds)`. The audit log gets one line per event ("Starts Held Back"). An event is a reason and the time the silence (or
the server's absence) began; its computers may come back over 40 minutes.

A viewer limited to some clients sees only the computers of those clients in the records of starts (`start` and `held`) and in `start_notice`, and no record or notice
when none of theirs is in it: use `ScheduleService::runsFor($id, $visibleClientIds)`, as the REST route does. The counts of timed runs are for the whole target, as before.

## What happens then

The next housekeeping pass (usually within a minute) queues the pinned version for that computer only, through the same steps as a timed run: active and approved
schedule, computer in the target and on the right platform, script text hash, rights of the creator, suspension, maintenance window, overlap, load shedding and the
`jobs` and `scripts` switches. In addition:

- **One job is enough.** When a job of the schedule still waits for the computer (the 05:00 run it missed), or the computer has begun one since it started, the start
  queues nothing. This holds for `overlap: queue` too.
- **At most one start run every 15 minutes** per schedule and computer, whatever the computer reports; a start that got no job (for example because the creator has no
  rights any more) counts too. A start that comes sooner waits and runs when the 15 minutes
  are over, so updates that restart a computer twice do not swallow the run.
- A job that was running when the computer restarted is waited for until the agent has reported it (with `overlap: skip`).
- A start that has to wait (maintenance window, load, the 15 minutes) is dropped after `expires_s`, or after an hour when `expires_s` is shorter.
- A suspended computer gets no job and the start is not made up for later.
- Starts from before the approval are not run. `jitter_s` applies to the times only.

**Do not use `on_start` for a script that restarts the computer**: every restart would run it again, 15 minutes apart.

A start run is one record per schedule and pass with `trigger: start`; a pass without starts writes none. Audit lines, run records and logs hold the schedule, version
and hash, never the script text.

## Computers managed by another RMM

`include_other_rmm` (on for a new schedule, off for one from before 1.0.0-rc.92) decides about the times and the starts alike: with it off, a start of such a computer runs
nothing. See docs/modules/rmm.md.

## When nobody ran

`GET schedules/{id}` has `last_result` beside `runs` (null when the schedule never ran): the latest run, `can_run` (computers of the target that can run the script now) and
`reasons` for the others, each with `reason`, `count` and `text`. `text` is a sentence when nobody can run it. The reasons are those of the moment the page is opened, not of
the moment of the run. A viewer limited to some clients gets numbers for the computers of those clients only, and no hint of others. In PHP:
`ScheduleService::lastResult($id, $visibleClientIds)`. `POST runs` answers with the same `reasons`, and the sentence in `detail`, when a run on a target queued nothing.

| `reason` | Meaning |
|---|---|
| `not_enrolled` | retired or revoked |
| `not_linked` | waits for approval, was rejected, or has no asset |
| `archived_client` | the client is archived |
| `automation_disabled` | managed by another RMM, and the run or schedule does not include such computers (`include_other_rmm`) |
| `wrong_os` | the script is not for its operating system |
| `suspended` | script execution is suspended there |
| `agent_too_old` | the agent did not announce the job type or the execution context |

The texts use the edition's word for a client, the module option `client_label` (default `client`; `department` gives "1 belongs to an archived department"). The same goes for
the reason of an app that is not installed there and the audit lines about archived clients. Field names and `reason` codes, such as `archived_client`, never change: decide by
the code, show the text.

A computer counts once, with the first reason that applies in this order.

## Archived clients

When the edition says which clients are archived (`RmmArchivedClientsInterface`), a schedule never runs on their computers, at a time or at a start, whatever its target.
A run on a tag, group, client, site, policy or on all computers leaves them out too. A person can still start a script on one single computer.

Nothing piles up: a time or a start that passes while the client is archived is over. The next scheduler pass cancels jobs of a schedule that have not started on such a
computer (reason `client_archived`). Two things are not taken back: a job that is running, and a bulk run that was queued before the client was archived (it waits
until it expires; cancel it on the computer). When the archived clients cannot be read, the pass queues nothing and what is due stays due.
That stops the schedules of ALL clients, so it is shown: housekeeping answers `schedule_archived_unknown` 1 (`patch_archived_unknown` for automatic updates, `deploy_archived_unknown` for software deployment), and one audit line
"Archived Clients Unknown" is written when it begins.

## State of the schedulers

`GET schedules/state` answers in one call what a page or a banner shows; in PHP `RmmModule::schedulerWatch()->state($visibleClientIds)`:

| Field | Meaning |
|---|---|
| `last_pass_at` | when the script scheduler last ran, or null; it runs only while the module and the `jobs` and `scripts` switches are on |
| `archived_unknown` | one entry (`part`: `scripts`, `patching` or `software`; `since`; `text`) for each part that is stopped because the archived clients cannot be read; empty when all work, and without the parts that are switched off |
| `start_notices` | `schedule_id`, `name`, `at`, `computers` and `text` of the latest held-back starts of each schedule in the last seven days, newest first |

A viewer limited to some clients gets the start notices for the computers of those clients only. Do not read the table `rmm_scheduler_watch`: its rows are internal and can change.

## Cost

A check-in learns from the settings row it reads anyway whether there is an active start schedule. `uptime_s` is kept in the device's last metrics either way, in the same
statement. Without a start schedule it does nothing more. With one it compares values already in memory and writes one row only when the computer has started, or comes back
from a long silence in which it was running. A scheduler pass costs three small statements more
(four with an active start schedule); the pass that queues the job of one started computer took 23 in all. `tests/Integration/Rmm/ScheduleAtStartTest.php` pins these counts. The fleet question is one statement for all
computers whose silence began and ended at the same time, about 30 ms with 5,000 computers and 1.5 million check-in rows. Times are rounded to
5 minutes for a silence of an hour or more, and a pass asks at most 50 of these questions; the computers not
asked about come first in the next pass, and a start that is cleared once (it now waits for a maintenance window) asks no more.

## Not tested

The rules are proven with a simulation of the agent's loop (sampling, buffer, repeated request, backoff) and with a real database. They have not been tried on a real Windows computer yet: try Restart, Shut down with Fast Startup,
and sleep on one kiosk before relying on them.
