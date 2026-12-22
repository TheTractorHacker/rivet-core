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
| `trigger` | - | `time` or `start`, in `runs` and `history` | why a run exists |

Both input fields are part of what is approved: changing one asks for a new approval where one is needed. A schedule saved before keeps `on_start: false` and
`timezone: UTC` and runs as before. Nothing changes in the agent; agents that are already installed work.

## Time zone

With fixed hours (`0 5 * * *`) each local day has exactly one run:

- a time that happens twice (clocks go back) runs the first time;
- a time that does not exist (clocks go forward) runs as much later as the clocks jumped: 02:30 runs at 03:30.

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
- A lost connection does not count, however long: the agent keeps sampling and sends the samples later (up to 100), which proves that the computer was on.
- Time in which the server was away does not count as silence. The scheduler notes each of its passes; a pause of more than 10 minutes is an absence. An
  edition must therefore run housekeeping at least every 10 minutes, or only restarts are recognised.
- The first check-in after the enrollment is not a start: the computer was on already when the agent was installed. Use "run now" for the first time.

## What happens then

The next housekeeping pass (usually within a minute) queues the pinned version for that computer only, through the same steps as a timed run: active and approved
schedule, computer in the target and on the right platform, script text hash, rights of the creator, suspension, maintenance window, overlap, load shedding and the
`jobs` and `scripts` switches. In addition:

- **One job is enough.** When a job of the schedule still waits for the computer (the 05:00 run it missed), or the computer has begun one since it started, the start
  queues nothing. This holds for `overlap: queue` too.
- **At most one start run every 15 minutes** per schedule and computer, whatever the computer reports. A start that comes sooner waits and runs when the 15 minutes
  are over, so updates that restart a computer twice do not swallow the run.
- A job that was running when the computer restarted is waited for until the agent has reported it (with `overlap: skip`).
- A start that has to wait (maintenance window, load, the 15 minutes) is dropped after `expires_s`, or after 30 minutes when `expires_s` is shorter.
- A suspended computer gets no job and the start is not made up for later.
- Starts from before the approval are not run. `jitter_s` applies to the times only.

**Do not use `on_start` for a script that restarts the computer**: every restart would run it again, 15 minutes apart.

A start run is one record per schedule and pass with `trigger: start`; a pass without starts writes none. Audit lines, run records and logs hold the schedule, version
and hash, never the script text.

## Cost

A check-in learns from the settings row it reads anyway whether there is an active start schedule. Without one it does nothing more. With one it compares values already in
memory, keeps `uptime_s` in the device's last metrics, and writes one row only when the computer has started. A scheduler pass costs three small statements more
(four with an active start schedule); the pass that queues the job of one started computer took 23 in all. `tests/Integration/Rmm/ScheduleAtStartTest.php` pins these counts.

## Not tested

The rules are proven with simulated check-ins and a real database. They have not been tried on a real Windows computer yet: try Restart, Shut down with Fast Startup,
and sleep on one kiosk before relying on them.
