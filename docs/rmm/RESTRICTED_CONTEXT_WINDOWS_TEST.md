# Restricted execution context on Windows: test plan

Status: **Windows-unverified.** The Windows restricted context (EXEC-B1-2, `endpoint-agent/internal/restricted/restricted_windows.go`) is
written, cross-compiled (`windows/amd64`, `windows/arm64`), vetted and unit-tested where its logic is portable
(`windows_logic.go`); it has never run on a real Windows machine. It is **off** unless the agent's `config.json` sets
`"windows_exec_contexts": true` (read at start: restart the service after changing it). While it is off a Windows agent does not announce
`exec:restricted`, and a restricted job that reaches it anyway is refused `context_unsupported`. Turn it on for real devices only after this
plan has passed on a disposable Windows 10/11 and a Windows Server machine.

## What the code does (to check against what the machine shows)

* **Account.** On the first restricted job the agent (Local SYSTEM) creates the local user `RivetRestricted` with `NetUserAdd`
  (`USER_PRIV_USER`; flags: script, normal account, password never expires, user cannot change password; comment "RivetIT restricted jobs
  (managed by the RivetIT agent)"), with a random 40-character password (upper, lower, digit, symbol). The password is kept only in
  `%ProgramData%\RivetIT\Agent\restricted.secret`, DPAPI-protected (machine scope) like `device.token`, and is never logged. A lost or wrong
  stored password is reset (`NetUserSetInfo` level 1003) and stored again.
* **Refused, never edited:** an account that is not a standard user (administrator or guest privilege level), is disabled (a local
  administrator can switch restricted jobs off by disabling the account), is not a LOCAL user (a domain account of that name), or is in any
  local group but `Users` (nested groups included). The job is refused `identity_failed`. On a domain controller the context is unsupported
  (there are no local accounts there).
* **User rights.** Denied permanently: `SeDenyInteractiveLogonRight`, `SeDenyRemoteInteractiveLogonRight`, `SeDenyNetworkLogonRight`,
  `SeDenyServiceLogonRight`. `SeBatchLogonRight` is granted only around the agent's own `LogonUser` call and removed right after it, before
  anything of the job runs.
* **Directories.** An inherited deny-everything ACE for the account on the agent's program directory, its state directory and the
  `%ProgramData%\RivetIT` folder above it. Work directories: `%ProgramData%\RivetRestricted` (owner Administrators, protected DACL: SYSTEM and
  Administrators only) and one `job-<random>` directory per job created atomically with a protected DACL (SYSTEM, Administrators, the account),
  removed after the job.
* **Launch.** `LogonUser(LOGON32_LOGON_BATCH)`, then `CreateRestrictedToken(DISABLE_MAX_PRIVILEGE)` (every privilege but `SeChangeNotify`
  removed), then the job is started with that token (`SysProcAttr.Token`, i.e. `CreateProcessAsUser`), suspended, assigned to its Job Object
  and resumed (EXEC-A1-6). The Job Object is REQUIRED: a child that cannot be assigned is killed before it ever ran. The agent enables its own
  `SeAssignPrimaryTokenPrivilege` and `SeIncreaseQuotaPrivilege` first. Because `os/exec` cannot set `STARTUPINFO.lpDesktop`, the child inherits
  the agent's window station and desktop; the agent adds ONE ACE for the account's SID to both (the minimum rights since 2026-12-06: no clipboard, hooks,
  journal, desktop switching, WRITE_DAC or WRITE_OWNER; Windows-unverified, widen only if step 10 fails) so the child's user32 initialisation does not fail with `0xC0000142`.
* **Environment.** The System job's curated set, with `USERPROFILE`, `APPDATA`, `LOCALAPPDATA`, `TEMP`, `TMP` pointing at the work directory,
  `USERNAME=RivetRestricted`, `USERDOMAIN=<computer>`; `HOMEDRIVE`/`HOMEPATH` dropped. No user profile is loaded.
* **End.** The Job Object kills the job's tree; then every process whose token user is the account is terminated (one started for it outside
  the Job Object through WMI or COM).

## Steps (a disposable machine; every command in an elevated PowerShell unless noted)

1. Install the agent build under test, enrol it, set `"windows_exec_contexts": true` in `%ProgramData%\RivetIT\Agent\config.json`, restart
   the service (`Restart-Service RivetITAgent`). Expected: the next check-in announces `exec:restricted` (server device detail, capabilities).
2. Run `go test ./internal/restricted/` from the source tree on the machine as SYSTEM (`psexec -s -i powershell`), then again with
   `$env:RIVET_WINDOWS_RESTRICTED_TEST=1` (creates the account and runs one job as it). Expected: PASS; the second prints `whoami` =
   `<computer>\rivetrestricted` and no `server_url`.
3. From the server, run a Restricted PowerShell job: `whoami; whoami /groups; whoami /priv; Get-Location; Get-ChildItem env:`.
   Expected: `succeeded`; user `RivetRestricted`; groups `Everyone`, `BUILTIN\Users`, `NT AUTHORITY\BATCH`, `Authenticated Users`, `This
   Organization`, `Local account`, Medium Mandatory Level, NO Administrators; privileges: only `SeChangeNotifyPrivilege`; location the work
   directory; no `RIVETIT_*` variable except the job's parameters. Report `execution_context` = `restricted`.
4. Account checks: `Get-LocalUser RivetRestricted | fl *` (enabled, password never expires, user may not change password);
   `Get-LocalGroupMember Users` lists it, `Get-LocalGroupMember Administrators` does not; `secedit /export /cfg c:\r.inf` and look for the
   account's SID under `SeDenyInteractiveLogonRight`, `SeDenyRemoteInteractiveLogonRight`, `SeDenyNetworkLogonRight`,
   `SeDenyServiceLogonRight`, and NOT under `SeBatchLogonRight` (the batch right is removed after each logon).
5. Logons are refused: `runas /user:RivetRestricted cmd` (no password known: expect a logon failure; with a password you set yourself,
   expect "not granted the requested logon type"), RDP as the account (refused), `net use \\localhost\c$ /user:RivetRestricted <pw>` (refused).
6. The agent's files: a Restricted job running `Get-Content $env:ProgramData\RivetIT\Agent\device.token`, `Get-ChildItem
   $env:ProgramData\RivetIT\Agent`, `Set-Content $env:ProgramData\RivetIT\Agent\config.json x`, `Get-ChildItem "$env:ProgramFiles\RivetIT\Agent"`,
   `Copy-Item C:\Windows\System32\notepad.exe "$env:ProgramFiles\RivetIT\Agent\x.exe"`, `Stop-Service RivetITAgent`,
   `Get-Process -IncludeUserName rivetit-agent`, `[System.Diagnostics.Process]::GetProcessById(<agent pid>).Kill()`: every one fails
   (access denied). `icacls "$env:ProgramFiles\RivetIT\Agent"` shows the `(OI)(CI)(N)`-style deny entry for RivetRestricted.
7. Containment: a Restricted job that runs `Start-Process notepad; Start-Process powershell -ArgumentList '-c','Start-Sleep 600'` and exits:
   nothing of the account runs afterwards (`Get-Process -IncludeUserName | ? UserName -like '*RivetRestricted*'` is empty). A job that does
   `Invoke-CimMethod Win32_Process -MethodName Create -Arguments @{CommandLine='powershell -c Start-Sleep 600'}` (outside the Job Object):
   terminated at the end of the job. A job that times out: everything gone.
8. Persistence: a Restricted job that registers a scheduled task for itself (`Register-ScheduledTask -Action (New-ScheduledTaskAction
   -Execute cmd.exe) -Trigger (New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(2)) -TaskName rtest` with S4U if allowed): the task
   never runs as the account (no batch right outside the agent's logon). Files it leaves in `C:\Users\Public` or `C:\ProgramData` stay
   (known gap: Windows has no temp-folder sweep like Linux).
9. Failure paths: disable the account (`Disable-LocalUser RivetRestricted`): the next Restricted job is refused `identity_failed`
   (`restricted_account_unsafe`) and `exec:restricted` is withdrawn for 10 minutes; enable it again: jobs run. Add it to Administrators:
   refused, the agent does NOT remove it. Delete `restricted.secret`: the next job resets the password and runs. Set
   `windows_exec_contexts` back to false and restart: no `exec:restricted`; a Restricted job is refused `context_unsupported`.
10. If step 3 fails with exit code `-1073741502` (`0xC0000142`): the window station/desktop ACE did not take; record `whoami` of the agent,
    the window station name (`Get-Process -Id <agent pid>` / Process Explorer) and report it (the fallback is to start the job through a
    SYSTEM helper that passes `lpDesktop=""`).

Record results (pass/fail per step, Windows build, agent version) in [WINDOWS_VERIFICATION.md](WINDOWS_VERIFICATION.md).
