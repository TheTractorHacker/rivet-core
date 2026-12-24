# Instant job delivery

Goal: a job a person queues (run a script, "run now", a remote action) starts on an online device within about 2 seconds, not at the next check-in (300 s by default). It is a shortcut and nothing else: if any part of it is missing or broken, jobs are delivered at the check-in exactly as before. Off until an administrator turns on the `instant_jobs` switch.

## 1. How it works

```
 agent ── one waiting HTTPS request ──> web server ──> instant delivery service (small PHP CLI process, local sockets only)
   │                                                          ^
   │  "check for jobs now"                                    │ one local datagram: device id and time, after the commit
   │                                                          │
   └── GET agent_jobs (device token, signed jobs) ──> PHP-FPM ┘  a person queues a job
```

1. A device's agent announces `instant:jobs` at its check-in. If the switch is on and the service was seen recently, the answer carries a **ticket**: device id, issue and expiry time and an HMAC. The ticket says who is connected and is good for nothing else; the job path does not accept it.
2. The agent sends `GET /api/v1/agent_instant?hold=50&after=<n>` with the ticket. The web server passes it to the service, which keeps it open for up to 55 s and then answers `{"check_jobs": false}`; the agent asks again over the same connection. No PHP-FPM worker is involved.
3. When a person queues a job, Core commits it and then sends the device id to the service. The service answers that device's waiting request with `{"check_jobs": true, "at": <n>}`.
4. The agent asks the ordinary job path. Authentication, signature, expiry, device binding, approvals and suspension are what they were.

The signal holds no job id, script or parameter. A forged, replayed or repeated signal costs one extra poll, and the agent limits those itself: 20 at once, then one every 2 s.

What is signalled: every job that has a user behind it, in every job type. Jobs of a recurring schedule or of the background schedulers (patch and software scans) are not; they wait for the check-in as before.

## 2. The choice

**Transport: a held HTTP request (long poll).**

| | Long poll (chosen) | Server-sent events | WebSocket |
|---|---|---|---|
| Proxies that inspect TLS or buffer answers | works: every answer is complete | the message can sit in the proxy's buffer | often blocked, or needs an exception |
| Idle limits (nginx 60 s, Cloudflare 100 s, others) | an answer comes at least every 55 s; the agent shortens the wait when something cuts it, and tries longer ones again after a quiet time | needs keep-alive messages | needs ping frames |
| Web server configuration | an ordinary location | buffering must be off everywhere on the way | upgrade headers everywhere on the way |
| Client code | the agent's existing HTTPS client, with its CA file, key pin and proxy settings | a stream parser | a new protocol or library |
| Cost | about 20 small requests a second per 1,000 agents, none of them to PHP-FPM or the database | none | none |

A message that comes between two requests is not lost: the service remembers it for 10 minutes, and `after` tells it what the agent already has.

**Process: the PHP command line, not a Go binary.** Every server that runs the product has the PHP command line already, in the same version, and `composer`, git or the image already bring the script and its updates. A Go binary would hold more connections per process, but would have to be built for two architectures, published, verified, installed by hand on servers that exist, and updated for every Go security fix, separately from the application. The one limit of PHP matters: `stream_select()` stops at 1,024 descriptors. So the service runs one process per about 600 agents; they share one listening socket, and the web application sends each signal to all of them. Several processes need the `pcntl` extension, which the PHP command line of Ubuntu and Debian has. The plain Docker image of PHP has not; there the service is one process for at most 900 agents (`docker-php-ext-install pcntl` lifts that).

**Web server to service: a Unix socket, never a port.** Any user of the server could listen on a local port while the service is down and collect the agents' tickets. The socket `agents.sock` and the signal sockets are in one directory (mode 0750) that only the service, the web application and nginx can enter; the service refuses to start in a directory that is open to everyone. In the Docker image nginx runs in the same container, so it needs no port either; an nginx in another container mounts the directory. There is therefore no TCP option.

**Telling the process: a local Unix datagram.** Not Redis (optional), not a database table (it would have to be polled). Sending is non-blocking; when nobody listens it fails at once and the job waits for the check-in.

## 3. Limits and failure cases

| Case | What happens |
|---|---|
| Service, route or web server not working | The agent waits a random time within 20 s, doubling to 10 minutes; without a route (404) 15 to 20 minutes. Check-ins do not notice. After 10 minutes without the service, check-ins stop handing out tickets |
| Service restarted | Tickets stay valid (the key survives), agents return spread over about 20 to 40 s. No database query is needed for it |
| Server rebooted | New key: agents are refused once and return after their next check-in |
| Laptop sleeps | The server side ends by itself within 55 s. After waking the agent notices the jump of the clock and connects again |
| A run on the whole fleet | The service sends 20 signals a second (`--signals-per-second`), so PHP-FPM is not hit by every agent at once. Devices still waiting get the job at their check-in if that is sooner |
| No free place | `503` with a `Retry-After`; that agent closes its connection and uses its check-ins, so agents above the limit do not fill the web server. The status page says so |
| Device revoked, retired or its credential rotated | Its request is answered at once, its next poll gets `401 revoked` and it goes dormant within seconds; its old tickets are refused. The same happens for a rejected enrollment and a device replaced by a reinstall |
| The service misses that message, or restarts and forgets the refused tickets | The old ticket works until it expires: 15 minutes at the default check-in interval (twice the interval plus 5 minutes, at least 15 minutes, at most 5 hours). Until then its holder can keep one waiting request open and learns nothing: no jobs are queued for such a device, and the job path refuses its credential |
| The feature is switched off | See "Switching off" below: every connection ends and every ticket is refused within about a second, also after a restart of the service |
| Clock of the server set back | A stamp in the future is ignored on both sides, so no signal is hidden |
| Client without a ticket | Refused as soon as its request head is complete, without a database query. A head must come within 3 s and stay below 8 KB. Such connections have their own pool of 50 per process, where a new one pushes out the oldest; only agents with a valid ticket count against the limit |
| One enrolled device that misbehaves | At most 2 open requests per process and 20 requests, then one every 2 s. A ticket names one device, so it can neither listen to nor wake another one |
| Tenants | The service knows device ids and nothing about clients. A device hears only about itself, and the message has no content |
| A long job is running | The agent runs one job at a time by default (`max_concurrent_jobs`). The next one is fetched at once and starts when the first ends |

**Switching off.** Tickets carry an HMAC of the key file in the shared directory. When `instant_jobs`, `jobs` or the module is switched off through `RmmSettings`, Core replaces that key. The service reads the file once a second: it answers every waiting request with `401`, refuses all older tickets, and a restarted service does the same because the old key is gone. The number of devices and a service that is behind make no difference, since nothing is queued. The agents then use their check-ins and get a new ticket at the next one after the feature is on again. A check-in that is being answered in that very moment can still hand out a ticket of the new key; it brings no signal, because none is sent while the feature is off, and expires like any other.

An edition that switches the feature off in another way calls `instantDelivery()->dropAll()`. It answers `false` when it could not be done: a service from before 1.0.0-rc.94 still runs (restart it after the update), the key file cannot be written by the web application (it must belong to the user PHP-FPM runs as, as in the templates), or a transaction is open (then it happens after the commit). The first two are also written to the error log, because the call Core makes itself has nobody to answer to; an edition that wants to show them calls `dropAll()` after saving (a second call does no harm). For a number of single devices there is `dropMany($deviceIds)`: it sends up to 500 ids in a message, waits up to two seconds for a busy service, and answers whether every running process has got everything. `drop($deviceId)` stays as it was.

**Logging.** The service logs its start, its stop and a process that ended, never a ticket, a device or an address. Numbers (connected, refused, signalled) are in its state file. The sample web route switches the access log off for this path.

**Load per 1,000 agents.** Two connections each in the web server (its worker memory, mostly TLS), about 20 short requests a second, a few MB in the service, and no database query. Every signal causes one ordinary job poll.

## 4. Large fleets: the web server's connection limit

A waiting agent takes **two** connections of nginx (one to the agent, one to the service). Ubuntu's and Debian's nginx starts with `worker_connections 768` per processor, shared with the web pages. When they run out, the whole site stops answering. The service therefore limits itself to **190 agents per processor** by default, which uses half of those connections. More is a deliberate step:

```nginx
# /etc/nginx/nginx.conf, main and events context
worker_rlimit_nofile 32768;
events { worker_connections 16384; }
```

Then start the service with `--max-connections=5000` (rule: at most a quarter of `worker processes x worker_connections`). PHP-FPM needs no change.

**Apache** is not supported for this path: its proxy keeps one worker thread per waiting request (150 by default), so a small fleet would block the site. Leave the switch off there. The same is true for a setup with **several web servers**: the signal reaches only the service on the server that queued the job.

## 5. What an edition adds

1. **The option** `'instant_dir' => '/run/rivetit-instant'` for `RmmModule`. One directory per installation; two installations on one host need two directories. nginx's worker user must be able to enter it.
2. **The service**: [templates/instant/rivet-instant.service](templates/instant/rivet-instant.service) for systemd, [templates/instant/supervisord.conf](templates/instant/supervisord.conf) for the Docker image (create the directory in the entrypoint). It must be restarted after an update of the application.
3. **The route**: [templates/instant/nginx-location.conf](templates/instant/nginx-location.conf) in the managed web routes.
4. **The switch** `instant_jobs` in the RMM settings, and the line of `RmmModule::instantDelivery()->health()`: `summary` ("Instant delivery: working" or "Instant delivery: not reachable, using check-ins") and `detail` (what to do). `connected($deviceId)` tells whether one device would get a job at once.
5. An edition that queues jobs inside its own database transaction calls `instantDelivery()->signal($deviceId)` again after its commit. Transactions opened through Core are handled.
6. **Switching off** needs no call when the switch is saved through `RmmSettings`; a loop over all devices with `drop()` is not needed any more (section 3).

There is no migration.

## 6. What an administrator does on an existing server

1. Update the application, then the agents (an older agent works as before).
2. Install and start the service, and apply the new web route.
3. Turn on "instant jobs". Agents connect after their next check-in; the status line then says "working".

On a device, `"disable_instant": true` in `config.json` switches it off locally.

## 7. Measured

On one busy shared host (14 processors), all parts on it. Repeat with `endpoint-agent/e2e/run_instant_proof.sh` (real agent) and `endpoint-agent/e2e/instantload` (many connections).

**Real Linux agent** (release build) through nginx with TLS, the real job path on MariaDB, the Unix socket between nginx and the service, check-in interval 300 s. Times run from sending the "run" request to the first line of the script.

| | |
|---|---|
| Queue to start, 20 jobs one after the other | median 115 ms, longest 132 ms |
| Ten jobs queued at once (the agent runs one at a time) | the last one started after 1.2 s |
| 300 forged signals in 3 s | no job ran, none ran twice |
| Service stopped, check-in interval 20 s | the job started at the next check-in, after 18.5 s |
| Service started again | the agent was back after 5 to 36 s in several runs (the wait is random) |
| Device revoked | its connection ended and the agent went dormant within 8 s, without a check-in |

**5,000 simulated agents**, measured before the service moved from a local port to the Unix socket and not repeated since (the agent's own API client, TLS, one nginx with 4 workers, 10 service processes):

| | |
|---|---|
| Connected at the same time | 5,000 of 5,000, no error |
| From the signal to the agent, 200 single signals | median 2.5 ms, longest 8.5 ms |
| One signal for all, at `--signals-per-second=100` | 99 % told after 49.5 s, 100 a second |
| Service killed for 3 s and started again | half back after 10 s, 99 % after 38 s |
| Memory | service about 150 MB in all, nginx 274 MB |

The simulated agents did not fetch jobs, so this says nothing about PHP-FPM and the database; the send rate is there to protect them.

Not tested: a real Windows PC (the code is the same on both systems; only the Windows build and `go vet` ran), Cloudflare and TLS inspection products (their limits are from their documentation), a real laptop's sleep (simulated by moving the clock), Apache, and the services installed by a product.
