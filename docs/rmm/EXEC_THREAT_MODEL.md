# Threat model: RMM script execution contexts

Status: Core 1.0.0, unreleased (RMM execution security hardening, Waves A and B). Companion of [EXECUTION_CONTEXTS.md](EXECUTION_CONTEXTS.md) (the
contract), [PROTOCOL.md](PROTOCOL.md) 3.3 (the wire) and the general [threat model](../security/threat-model.md) (Core as a library). Editions use
[EXEC_EDITION_ADOPTION.md](EXEC_EDITION_ADOPTION.md) for their side. Every mitigation below names the tests that prove it; a test name in *italics* runs
only as root (privileged container) or on a real systemd-logind host. "Windows-unverified" means written, cross-compiled and unit-tested where
possible, never run on a real Windows machine, and shipped OFF (`windows_exec_contexts`).

## 1. Scope

A technician, a schedule or an edition automation asks Core to run a script on an endpoint. Core decides who may ask, who must approve, whether
execution is suspended, signs the job (Ed25519) with its `execution_context` (`system`, `restricted`, `current_user`) and, for `current_user`, its
`user_session` selector, and queues it only for an agent that announced that context. The agent (running as root / Local SYSTEM) verifies the
signature and the closed member set, establishes the context (or refuses), runs the script, and reports what it actually ran. The server checks that
report against the request and writes the execution audit trail.

Out of scope here: inventory, monitoring checks, remote tools, patching and software deployment (in-agent job types; they never run in a
non-system context), the edition's own authentication and session security (see the general threat model).

## 2. Assets

| Asset | Where it lives | Why it matters |
|---|---|---|
| Agent credentials | `device.token` (Linux 0600 root, Windows DPAPI machine scope), one-shot `enroll.token`, in the agent state directory (Linux 0700 root; Windows SYSTEM + Administrators, explicit deny for `RivetRestricted`) | A stolen device token speaks for the device: forged reports, fetched jobs |
| Job-signing key | server: the Ed25519 private key in the edition's settings vault; agent: the pinned public key in `state.json` (`signing_public_key`) | Whoever signs jobs runs code on every device as root / SYSTEM |
| Trust files | `config.json` (`server_url`, `ca_file`, `pin_spki_sha256`, `windows_exec_contexts`), the trust settings, the update trust keys, the program directory and the agent binary (also the restricted launch helper) | Rewriting them redirects the agent, unpins the server, enables the unverified Windows contexts, or replaces the agent |
| The at-most-once job table | `jobs.json` in the state directory | A rewritten table could make the agent re-run or never report a job |
| The restricted account's password (Windows) | `restricted.secret`, DPAPI machine scope, never logged | Logging on as `RivetRestricted` outside a job |
| The endpoint and the logged-on user's data | the device; the user's home, session bus, display | What a job can reach in its context |
| Secret job parameters | sealed in `rmm_job_extra`, signed into the job, scrubbed from output, wiped after the result | Credentials handed to a script |
| Approval state | `rmm_approvals` (frozen request hash, `chain`, `stage`, `steps_json`), `rmm_exec_policy` | Running without the required people |
| Suspension state | `rmm_exec_suspensions` (migration 0057) | Stopping execution in an incident |
| The execution audit trail | `audit_events` rows `rmm.exec.*` (hash-chained when the edition passes `audit_service`) | Evidence of who asked, who approved, what ran where and as whom |

## 3. Actors

| Actor | Trust | Abilities (editions map them, [EXEC_EDITION_ADOPTION.md](EXEC_EDITION_ADOPTION.md)) |
|---|---|---|
| Administrator | trusted | `rmm.admin`; approves System runs (final stage); flips `exec_approval_enforcement`; suspends and resumes |
| Final approver | trusted for approvals | `rmm.script.approve_final` (an administrator can give it to a non-administrator) |
| Technician | semi-trusted | `rmm.script.run_system` / `run_restricted` / `run_current_user`, `rmm.job.approve` (second person), legacy `rmm.job.*` |
| Client-limited technician / administrator | semi-trusted, one tenant | the same abilities, only for his clients |
| Auditor | read-only | `rmm.audit.read` (+ `rmm.device.view`) |
| Edition automation and schedules | acts as the user who created it | the creator's grants are re-checked at run time |
| The agent | trusted (root / SYSTEM) | executes what the server signed |
| The job's code | as trusted as its context: System = the device; Restricted = an unprivileged account; Current User = that user | |
| The logged-on user and other local users | untrusted towards the agent | |
| Network attacker | untrusted | between agent and server (TLS, optional SPKI pin) |
| Old agent (before 1.0.0) | trusted, but runs System only | ignores unknown job members |
| Compromised server or database | out of scope for prevention | can sign anything; the audit trail and the agent's refusals are what is left |

## 4. Abuse cases and mitigations

### 4.1 Privilege escalation from a non-system job to root / SYSTEM

* Restricted (Linux): the job is started as `rivet-restricted` by the kernel at fork time (setgroups(none), setgid, setuid); the launch helper checks no
  uid/gid slot is 0, no supplementary group, all capability sets empty, `setuid(0)` fails, then sets `PR_SET_NO_NEW_PRIVS`, lowers rlimits and umask. The
  account is re-checked before every job (uid/gid 0, shared uid, sudoers rules by name, `%group`, `#uid`, aliases): an unsafe account is refused,
  never used. *TestRootRestrictedJobRunsAsTheAccountLockedDown*, *TestRootRestrictedJobCannotTouchTheAgent* (su, sudo, a setuid-root copy of `id`;
  control: the same copy without no_new_privs prints euid 0), *TestRootAnUnsafeAccountIsNeverUsed*, *TestRootTheAccountIsRepairedBeforeUse*,
  *TestRootTheHelperFailsClosed*, `TestAnUnsafeAccountIsRefused`, `TestSudoersMatchingIsByWord`.
* Current User (Linux): setgroups/setgid/setuid to the session user plus no_new_privs from a locked thread; uid 0 sessions are never eligible, a named
  root is `policy/root_session`, a primary or supplementary gid 0 is `policy/root_group`, a member of a root-equivalent group (docker, lxd, incus-admin, libvirt, disk, the owner group of a root daemon's socket) is `policy/root_equivalent_group`, an account is accepted only when every sudo on the machine could be asked and every rule in the answer needs a password, and doas's configuration was read and has no `permit nopass` rule for it: otherwise `policy/sudo_without_password` (any `NOPASSWD` anywhere, `!authenticate`, an `exempt_group` it is in), `policy/sudo_timestamp_global`, `policy/sudo_unverifiable` (not asked, not understood), `policy/doas_without_password` or `policy/doas_unverifiable`; the rule is in the agent's log only; polkit is not examined, the passwd name must equal the session's user.
  *TestCurrentUserJobCannotEscalate* (control without no_new_privs prints uid 0), *TestCurrentUserRefusesRootAndMismatchedAccounts*,
  *TestCurrentUserJobRunsAsTheSessionUser*.
* Windows (Windows-unverified): `RivetRestricted` is a USER_PRIV_USER local account with denied interactive/RDP/network/service logon, a restricted
  token (`DISABLE_MAX_PRIVILEGE`) and a required Job Object; current_user refuses an elevated token, a SYSTEM/service token and session 0.
  Compiled-only tests `TestTheWindowsContextIsOffUnlessTheFlagIsOn`, `TestCurrentUserWindows*`; plans
  [RESTRICTED_CONTEXT_WINDOWS_TEST.md](RESTRICTED_CONTEXT_WINDOWS_TEST.md), [WINDOWS_VERIFICATION.md](WINDOWS_VERIFICATION.md).

### 4.2 Silent downgrade: a non-system job run as root / SYSTEM

* Server: a non-system job is queued only for a device that announced `exec:<context>` (strict, never assumed for an old agent), is failed (never sent as
  System) when the device lost the capability, and a row edited to an unknown context fails. `testAMissingCapabilityIsRefusedBeforeAnyApprovalAndNeverDowngraded`,
  `testAJobWhoseAgentLostTheCapabilityFailsAndIsNeverSentAsSystem`, `testARowEditedToAnUnknownContextFailsInsteadOfRunning`,
  `testJobCapabilitiesAreNotEnoughTheContextCapabilityIsStrict`.
* Agent: the verifier accepts only the contexts of the one list the last check-in announced; the executor establishes the context through its runner
  BEFORE marking the job running and refuses it (reported, recorded, never re-run) when there is no runner or the context cannot be established; the
  runner must establish exactly the context the job was signed for. `TestAContextWithoutARunnerIsRefusedNeverRunAsSystem`,
  `TestACurrentUserJobNeverRunsInTheAgentsOwnAccount`, `TestExecutorNeverRunsAnUnsupportedContextJob`, `TestExecutionContextFailsClosed`,
  `TestAContextThatCannotBeEstablishedRefusesTheJob`, `TestALaunchFailureIsARefusal`, `TestExecCapabilityAndVerifierFollowAvailability`,
  `TestTheRestrictedContextIsAnnouncedOnlyWhileItCanRun`.
* Result check: the server compares the report's `actual_context` with the request; a mismatch is stored `failed` / `context_mismatch` and audited.
  `testAResultFromAnotherContextIsNeverAcceptedAsReported`; end to end with the real agent: `e2e/run_exec_context_proof.sh`.

### 4.3 Unsigned or tampered job

Ed25519 over the canonical job (the `execution_context` and `user_session` members included, both also in the approval request hash), a closed
case-sensitive member set, device binding and expiry; a refused job is recorded so it is never run later, and a forged object never pre-empts the real
job. `TestInvalidJobsNeverRun`, `TestSignedJobWithUnknownMemberIsRefused`, `TestUnmarshalKnownRefusesUnknownMembers`, `TestServerSigningVectors`,
`TestServerContextVectors`, `TestContextVectorsAcceptedOnlyWhileTheContextIsAvailable`, `TestAForgedJobDoesNotPreemptTheRealOne`,
`TestARefusedJobIsNeverRunLater`.

### 4.4 Approval bypass

Per-context run abilities; the two-person + final chain for System (when `exec_approval_enforcement` is on) and per-client policy for the other
contexts; a frozen request hash (context included); an approved request cannot be re-pointed; clearing `requires_approval` / `destructive` needs
`rmm.admin`; a pending schedule is not approved by a non-material edit; free-form and edition-saved text goes through the same chain with its text frozen;
a flip of the switch never lowers what a pending request needs. `testATechniciansSystemRunNeedsASecondPersonThenAFinalApprovalFromThreeDifferentPeople`,
`testTheSameApproverCannotGiveTwoStagesAndANonAdministratorCanHoldFinalApproval`, `testAnApprovedRequestCannotBeRepointedToAnotherContext`,
`testATechnicianCannotClearRequiresApprovalToRunAlone`, `testAPendingScheduleIsNotApprovedByClearingTheFlagAndEditingIt`,
`testFreeFormAndEditionSavedScriptsGoThroughTheSameChainWithTheirTextFrozen`, `testSelfApprovalIsAnInstanceSwitchItIsAuditedAndNeverSatisfiesARunsOwnTriggers`,
`testEachContextNeedsItsOwnPermission`, `testAFlipNeverLowersWhatAPendingRequestNeeds`, `testOnlyAnUnrestrictedAdministratorCanFlipTheSwitchAndEveryFlipIsAudited`,
`testAnUnreadablePolicyEnforcesAndATableWithoutTheColumnReadsAsOff`.

### 4.5 Cross-tenant action or disclosure

Approvers are held to their clients; a client-limited administrator cannot suspend, see or resume another client's scope; the audit reader shows a
client-limited reader only rows of exactly his clients and answers a foreign id like a missing one. `testApproversAreHeldToTheirClients`,
`testAClientAdministratorCannotSuspendSeeOrResumeAnotherClientsScope`, `testAClientAdministratorSeesAndTouchesOnlyHisOwnClientOverHttp`,
`testAReaderLimitedToSomeClientsSeesOnlyTheirRows`, `TenantIsolationMatrixTest`.

### 4.6 Session hijack or the wrong user (current_user)

The selector is signed; unnamed means the single eligible local CONSOLE session (several, or none, is a refusal); a name or id must match exactly one
eligible session; locked, inactive, closing, remote-unnamed and root sessions are refused; utmp is listed but never selected; logind's state tree must
be root-owned; the job is stopped when its session ends or another login takes its id; the report names the account and session, and the server stores
it in the audit trail. `TestSelectTable` (41 cases), `TestCurrentUserSessionTable` (18 cases), `TestCurrentUserSessionVanishesMidRun`,
`TestSameDetectsALoginThatReplacedTheSession`, `TestUtmpFallbackListsButNeverSelects`, *TestLogindRefusesAStateTreeNotOwnedByRoot*,
*TestRealLogindSession* (real systemd-logind, `e2e/run_current_user_proof.sh`), `testTheActualContextAndAccountAreRecordedWhenTheyMatch`.

### 4.7 Secret leakage

Secret parameters are refused for current_user by the server (the user could read its own environment); a restricted job's secrets take the System
scrub path; output is redacted; refusal reports carry fixed cause words only; the child environment is an allow-list; the audit trail drops content keys
at any depth and stores the script only as its full SHA-256. `testACurrentUserJobCarriesItsSessionAndRefusesSecrets`,
`testARestrictedJobsSecretParameterIsScrubbedLikeASystemJobs`, `TestARestrictedJobIsRedactedLikeASystemJob`, *TestRootRestrictedJobOutputAndLogsAreRedacted*,
*TestCurrentUserOutputAndRefusalsAreRedacted*, `TestRefusalsAreReportedWithAReasonAndNoJobData`, `TestUnixChildGetsOnlyTheAllowList`,
`TestExecRunnerDoesNotLeakTheAgentEnvironment`, `testNoSecretParameterValueOrScriptBodySecretEverReachesTheTrail`.

### 4.8 Agent self-modification

A non-system job cannot read the device token, change `state.json` / `config.json` / `jobs.json`, list the state directory, replace the helper, signal
the agent or read its memory or environment (file permissions, verified with a reachable parent and a loosened-permission control so the checks can
fail); an in-agent job type (reboot, collect, remote tools including `file_put`, MeshCentral, patching, software) is refused in a non-system context by
one shared rule, in the verifier and again in the executor; trust rewritten on disk is not adopted by the running agent and the pinned key cannot be
rewritten by a job. *TestANonRootJobCannotChangeOrReadTheAgentState*, *TestRootRestrictedJobCannotTouchTheAgent*,
*TestCurrentUserJobCannotReadOrChangeTheAgentState*, `TestANonScriptJobIsNeverRunInARestrictedContext`, `TestCurrentUserRefusesAgentChangingJobTypes`,
`TestVerifyAllowsANonSystemContextOnlyForScripts`, `TestTrustRewrittenOnDiskIsNotAdoptedByTheRunningAgent`. A System job can still do all of this (5).

### 4.9 Suspension bypass

Every creation path (library runs, targets, free-form, edition-saved, schedules, bulk, approved runs) refuses; queued script jobs are cancelled with an
audit reason; a job that slipped in is cancelled at delivery; an unreadable state holds script jobs; a resume whose audit cannot be written is refused;
an old agent sees the same wire and no script job. `testEveryCreationPathIsBlocked`, `testEachScopeLevelCancelsQueuedScriptJobsAndRefusesNewOnes`,
`testAQueuedScriptJobThatSlippedInIsCancelledAtDeliveryNotSent`, `testAnUnreadableStateHoldsScriptJobsAndRefusesNewOnes`,
`testAResumeIsRefusedWhenItsAuditCannotBeWritten`, `testAnOldAgentThatAnnouncesNothingSeesTheSameWireAndNoScriptJobWhileSuspended`,
`testSuspensionEventsAndTheRunsTheyRefuseShareTheTrail`.

### 4.10 Old-agent downgrade

An agent before 1.0.0 announces no `exec:` capability, so it is never sent a non-system job; its System jobs are byte-identical to rc.79 and its
reports (without `actual_context`) are accepted exactly as before. A report that omits `actual_context` for a non-system job (a downgraded or broken
agent) is `context_mismatch` / `actual_context_missing`. `testAnAgentThatAnnouncedNothingGetsNoRestrictedJob`, `testALegacySystemJobIsOfferedExactlyAsBefore`,
`testAResultWithoutTheNewMembersFromAnAgentOfBeforeIsAcceptedExactlyAsBefore`, `GoldenReplayTest` (with `expose_php=On`), and the legacy-agent step of
`e2e/run_exec_context_proof.sh` (an rc.79 agent binary against this server).

### 4.11 Persistence or interference between restricted jobs

Restricted jobs are serialised; before and after each one every process of the account is stopped and killed and its files in `/tmp`, `/var/tmp`,
`/dev/shm` are removed; each job gets a fresh 0700 work directory. *TestRootRestrictedJobLeavesNothingBehind*, `TestALaunchEndsBeforeTheResultIsReported`.

### 4.12 Escape from containment

Each job runs in its own cgroup (or the marker fallback) and a non-system job's whole tree is killed when it ends; on Windows a child that cannot be put
into the Job Object is killed before it runs (Windows-unverified). `TestTimeoutKillsProcessesThatLeftTheProcessGroup`, *TestCgroupContainsKillsAndIsRemoved*,
*TestCurrentUserTimeoutKillsTheWholeTree*, `TestJobObjectKillsDetachedChildrenOnTimeout` (Windows, compiled only).

### 4.13 Audit omission or tampering

One writer (`ExecAudit`), always written (unchained without `audit_service`), hash-chained with it; outcomes reconciled by housekeeping without moving
past one it could not write; the trail is never pruned before the job and approval rows it replaces. `testRunPermissionDenialsAreStructuredEvenWithoutAnAuditService`,
`testEveryOtherWayAScriptJobEndsIsAuditedByHousekeepingOnce`, `testTheReconciliationNeverMovesPastAnOutcomeItCouldNotWrite`,
`testAnAuditHorizonShorterThanTheJobRetentionNoLongerPrunesTheTrailFirst`, `testStructuredAuditEventsCarryActorScopeReasonAndCancelledCount`.

## 5. Residual risks (accepted, documented)

1. **A System (root / Local SYSTEM) job can still modify the agent**: read its credentials, rewrite its configuration, state and trust files, replace
   its binary, stop it. The System context is trusted with the device by definition; the controls are who may run it (abilities, approvals,
   suspension) and the audit trail, not the agent.
2. **Windows is unverified.** Both Windows contexts are written, cross-compiled and unit-tested where portable, never run on a real machine, and
   announced only with `windows_exec_contexts: true` (default off). Highest-risk points: `0xC0000142` at process start (window station / desktop),
   `CreateProcessAsUser` privileges, batch logon timing, the deny ACE on the program directory vs MSI repair, the elevated-token rule on UAC-off machines.
   Do not enable the flag before the two test plans pass.
3. **No PAM session.** Restricted and current_user jobs do not open a PAM session: no `pam_limits`, no SELinux user mapping, no `session-N.scope`.
   They run in the agent's cgroup and (on SELinux-enforcing hosts) the agent's domain, under the target uid with no_new_privs. Not tested on RHEL/SELinux.
4. **The restricted account is not a sandbox.** It can read world-readable files, use the network, use CPU and memory until the job timeout (no
   cgroup controller is enabled), and, sharing the agent's session, send SIGCONT to the agent's processes. "Restricted" means "not root and cannot touch
   the agent".
5. **A current_user job is that user.** It can read and change everything the user can (home, session bus, display); the user can change the staged
   script before it runs, so its output is only as trustworthy as the user's session. An unknown `LockedHint` counts as unlocked.
6. **`actual_context` is the agent's own statement.** It catches a buggy or downgraded agent and a mismatched report, not a compromised one: an agent
   (or a stolen device token) that lies consistently is believed. The device token and the signing key remain the trust anchors.
7. **`exec_approval_enforcement` is off by default.** Until an edition maps the abilities and turns it on, System runs follow the rc.79 rules (one other
   person only for flagged scripts and bulk runs).
8. **Suspension does not stop a running script, nor a script job the agent already holds** (there is no kill or recall channel; a job delivered to the agent and not yet reported started stays `queued`, is counted in `delivered_jobs` and not in `cancelled_jobs`; the agent's `running` report is the start gate and gets a definitive 409, so a current agent never launches it, while an agent that ignores the 409 can still run it) and does not stop policy script checks (lane A3 R3).
9. **The agent cannot recognise secret parameters** (the signed job does not mark them); it relies on the server refusing them for current_user.
10. Cgroup mode is verified in Docker cgroup namespaces and a real systemd container, not on every distribution; SSSD/LDAP accounts, X11/Wayland desktop
    sessions and elogind distributions are covered by unit tests only.
11. **A group suspension follows live tag membership.** A holder of `rmm.device.manage` on a device's client can remove the device's tag and so leave a
    group suspension (the suspension still shows as active; instance, client, site and device suspensions are not affected). Freezing the member list at
    suspend time needs a schema change and is not done (red team 2026-12-06, deferred); suspend by client, site or device when a tag is not trusted.
12. **A current_user job can leave user-manager units behind.** It receives the user's session bus, so `systemd-run --user` starts a process outside the job's
    cgroup that the timeout and the end of the session do not kill. It runs as that user with that user's rights only; the "whole tree is killed" statements
    cover the job's own cgroup (red team 2026-12-06, accepted).
13. **The sudo and doas check is a point-in-time answer with known gaps.** It covers: every sudo found on the machine (`sudo -l` for the session account, with the raw text searched first for `NOPASSWD`, `!authenticate` and `exempt_group`), doas's configuration (comments, continuation lines, names, numeric ids, groups, `ALL`; anything with `nopass` that is not read completely is refused), an empty password (the field in passwd or shadow, and `unix_chkpwd <user> nullok` with an empty password for a hash of the empty string; also for root or `runas_default` with `rootpw`, `runaspw`, `targetpw`), and a session group the group database does not list. It is a best-effort check, not a boundary. A false refusal with a clear reason is accepted; a wrong permission is not. It does **not** cover:
    * **polkit** (pkexec and rules that let an active session act as root): not examined;
    * **accounts outside shadow** (LDAP, SSSD): the account's password state is not judged, so such an account is not refused for an empty password (sudo's own answer still applies);
    * **a later change of the rules**: the check runs before each job, but a rule or password changed while a job runs, or by the job itself, is not seen until the next job;
    * **a systemd user service with sudo-rs**: sudo-rs tickets were measured to be tied to the tty (no reuse from another tty, a no-tty process, a background child or a reparented process), but a systemd user service is not tested.
    Tests: `TestFuzzNopasswdIsNeverAllowed`, `TestDoasFuzzNopassIsNeverAllowed`, `TestEmptyPasswordIsRefused`, and the opt-in real-doas and real-sudo container tests; the distribution table is in [EXECUTION_CONTEXTS.md](EXECUTION_CONTEXTS.md).
