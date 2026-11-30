<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Authz;

/**
 * The abilities the RMM module asks an edition's {@see \RivetCore\Contracts\AccessPolicyInterface} about. The subject is always
 * `('client', $clientId)`; `$clientId = 0` is the role-level question ("may this user do this anywhere").
 *
 * What RivetIT's role matrix maps them to (src/EndpointAgent/Authz.php): `device.view` is `module_rmm >= 1`; `job.run_saved`
 * (also: collect, cancel a job, read job output) and `job.reboot` are `module_rmm_scripts >= 2`; `job.run_script` is
 * `module_rmm_scripts >= 3`; `remote.launch` is `module_rmm_remote_connect >= 1`; each of those also needs a non-module-only
 * login. `job.approve` (Phase 2) is the second-person grant for runs that need approval: give it to fewer people than `job.run_saved`. `rmm.admin`, `rmm.device.manage`, `rmm.token.manage` and `rmm.binary.publish` are all `role_is_admin` there; an edition
 * may split them. `alert.manage` (Phase 3) is the technician-level grant to acknowledge and resolve alerts and to manage maintenance windows; RivetIT's matrix
 * may map it like `job.run_saved` (module_rmm_scripts >= 2) or like `rmm.device.manage`; escalation policies and the alerting settings need `rmm.admin`,
 * per-device threshold overrides `rmm.device.manage`. `remote.manage` (Phase 6) is the grant for the service and process managers, downloading a file from a
 * device and the Mesh terminal and files views: it is a stronger grant than `remote.launch` (RivetIT's matrix may map it to `module_rmm_remote_connect >= 2` or to
 * `module_rmm_scripts >= 3`); sending a file to a device is `rmm.admin`. The patch abilities (Phase 4): `patch.view` maps like `device.view` (read only), `patch.manage` (approve,
 * decline, scan, dry run, rules, rings and patch policies) like `job.run_saved` and `patch.install` (a real installation) like `job.reboot` or stronger: give it to fewer
 * people. The change abilities (change monitoring): `change.view` maps like `job.run_saved` (read only, a change record can hold configuration text), `change.manage` (presets, custom watches, rules) like `alert.manage`. A policy that enforces anything must deny an ability it does not know.
 *
 * The execution-context abilities (1.0.0, docs/rmm/EXECUTION_CONTEXTS.md): running a script (library, free-form or edition-saved) needs, BESIDES `job.run_saved` /
 * `job.run_script`, the ability of the context it runs in: `script.run_system` (as SYSTEM / root), `script.run_restricted` (as the device's fixed non-administrative
 * account) or `script.run_current_user` (as the logged-on user). `script.approve_final` is the final approval of a run that needs it (a System run, or a context a
 * client's policy raised to the full chain): an administrator (`rmm.admin`) always may; this ability lets an edition give that status to a non-administrator. None of
 * the four is administrative. An edition whose policy denies unknown abilities (RivetIT's `default => false`) denies all four, administrators included, until it maps them.
 *
 * @api
 */
final class RmmAbility
{
    /** See devices, their checks and job history. Every other device ability also needs this one. */
    public const DEVICE_VIEW = 'rmm.device.view';
    /** Approve or reject a pending device, link or create its asset, revoke, retire, transfer, re-enroll, rotate, set ring, map a MeshCentral node. */
    public const DEVICE_MANAGE = 'rmm.device.manage';
    /** Queue a saved-library script or a collect job, cancel a queued job, read job output. */
    public const JOB_RUN_SAVED = 'rmm.job.run_saved';
    /** Queue a reboot (always destructive). */
    public const JOB_REBOOT = 'rmm.job.reboot';
    /** Queue free-form script text. */
    public const JOB_RUN_SCRIPT = 'rmm.job.run_script';
    /** Approve or reject a run that needs a second person (a script flagged `requires_approval`, or a run on more devices than the bulk threshold). Never your own request. */
    public const JOB_APPROVE = 'rmm.job.approve';
    /** Open a remote session (MeshCentral). */
    public const REMOTE_LAUNCH = 'rmm.remote.launch';
    /** Create and revoke enrollment tokens, issue installers and deployment commands. */
    public const TOKEN_MANAGE = 'rmm.token.manage';
    /** Upload agent binaries, make one current, offer it as an update, manage releases and rings. */
    public const BINARY_PUBLISH = 'rmm.binary.publish';
    /** Acknowledge and resolve alerts, create and edit maintenance windows, set a device's parent. Needs `rmm.device.view` too (Phase 3). */
    public const ALERT_MANAGE = 'rmm.alert.manage';
    /**
     * The remote tools (Phase 6): list and control services, list and end processes, download a file from a device, and open the MeshCentral terminal
     * and file views. Needs `rmm.device.view` too. Uploading a file TO a device and changing the remote-tools settings need `rmm.admin`.
     */
    public const REMOTE_MANAGE = 'rmm.remote.manage';
    /** See the patch state of devices (available updates, history, compliance) and the patch policies. Needs `rmm.device.view` too (Phase 4). */
    public const PATCH_VIEW = 'rmm.patch.view';
    /** Approve, decline and schedule updates, manage approval rules, rings and patch policies, start a scan, run an install as a dry run. Needs `rmm.patch.view` too (Phase 4). */
    public const PATCH_MANAGE = 'rmm.patch.manage';
    /** Run a real installation of approved updates on a device. A stronger grant than `rmm.patch.manage`: give it to fewer people. Needs `rmm.patch.view` too (Phase 4). */
    public const PATCH_INSTALL = 'rmm.patch.install';
    /** See the software catalog, the assignments and the deployment state of devices. Needs `rmm.device.view` too (Phase 5). */
    public const SOFTWARE_VIEW = 'rmm.software.view';
    /** Manage the package catalog and its assignments, ask for a detection, run an install as a dry run. Needs `rmm.software.view` too (Phase 5). */
    public const SOFTWARE_MANAGE = 'rmm.software.manage';
    /** Run a real installation or removal on a device. A stronger grant than `rmm.software.manage`: give it to fewer people. Needs `rmm.software.view` too (Phase 5). */
    public const SOFTWARE_DEPLOY = 'rmm.software.deploy';
    /** See the recorded changes of devices (registry, files, groups, tasks), the "who changed what" timeline and the change rules. Needs `rmm.device.view` too (change monitoring). Map it like `rmm.job.run_saved`: a change record can hold configuration text. */
    public const CHANGE_VIEW = 'rmm.change.view';
    /** Turn change-monitoring presets on and off, add custom watches and manage change rules. Needs `rmm.change.view` too. The switch and the storage caps need `rmm.admin`. */
    public const CHANGE_MANAGE = 'rmm.change.manage';
    /** See the hypervisor hosts (Proxmox VE, Hyper-V) of devices, their VMs, storage and state history. Needs `rmm.device.view` too. Map it like `rmm.device.view`: VM names and sizes only, no configuration or guest data. */
    public const HYPERVISOR_VIEW = 'rmm.hypervisor.view';
    /** Ignore a VM (templates, dev guests) and set the hypervisor alert thresholds. Needs `rmm.hypervisor.view` too. The `hypervisor` switch itself needs `rmm.admin`. */
    public const HYPERVISOR_MANAGE = 'rmm.hypervisor.manage';
    /** Run a script (library, free-form or edition-saved) in the System context: as Local SYSTEM / root. Needed besides `rmm.job.run_saved` or `rmm.job.run_script`. */
    public const SCRIPT_RUN_SYSTEM = 'rmm.script.run_system';
    /** Run a script in the Restricted context: as the device's fixed non-administrative account. Needed besides `rmm.job.run_saved` or `rmm.job.run_script`. */
    public const SCRIPT_RUN_RESTRICTED = 'rmm.script.run_restricted';
    /** Run a script in the Current User context: as the user logged on to the device. Needed besides `rmm.job.run_saved` or `rmm.job.run_script`. */
    public const SCRIPT_RUN_CURRENT_USER = 'rmm.script.run_current_user';
    /**
     * Give the FINAL approval of a run whose approval chain ends with it (every System run asked for by someone who is not an administrator, and a context a
     * client's policy raised to the full chain). Administrators (`rmm.admin`) always may; this lets an administrator hand the status to a non-administrator. Never
     * on one's own request, and never by the person who gave the earlier approval of the same request. Needs `rmm.job.approve` too.
     */
    public const SCRIPT_APPROVE_FINAL = 'rmm.script.approve_final';
    /**
     * Suspend and resume remote script execution (the emergency stop, {@see \RivetCore\Rmm\Suspension\SuspensionActions}) on a client, site or device of the caller's
     * clients; a group also needs access to every client and the whole instance also `rmm.admin`. Map it like `rmm.admin` (administrators have it); an edition may
     * give it to an incident responder without full administration. Needs `rmm.device.view` too. Unknown to a policy written before it: such a policy denies it.
     */
    public const EXEC_SUSPEND = 'rmm.exec.suspend';
    /**
     * Read the execution audit trail ({@see \RivetCore\Rmm\Exec\ExecAuditReader}, `GET endpoint_devices/exec_audit`): who ran which script where, in which context
     * and with which result, who approved it, every denial, refusal, context failure and suspension; per client (a caller limited to some clients reads only
     * theirs). Never script text, parameters or output. `rmm.admin` reads it too. Map it like `rmm.admin`, or give it to an auditor without full administration.
     * Needs `rmm.device.view` too. Unknown to a policy written before it: such a policy denies it (administrators still read through `rmm.admin`).
     */
    public const AUDIT_READ = 'rmm.audit.read';
    /** Module settings, switches, signing key, MeshCentral settings. */
    public const ADMIN = 'rmm.admin';

    /** @return list<string> */
    public static function all(): array
    {
        return [self::DEVICE_VIEW, self::DEVICE_MANAGE, self::JOB_RUN_SAVED, self::JOB_REBOOT, self::JOB_RUN_SCRIPT, self::JOB_APPROVE, self::REMOTE_LAUNCH,
            self::TOKEN_MANAGE, self::BINARY_PUBLISH, self::ALERT_MANAGE, self::REMOTE_MANAGE, self::PATCH_VIEW, self::PATCH_MANAGE, self::PATCH_INSTALL, self::SOFTWARE_VIEW, self::SOFTWARE_MANAGE, self::SOFTWARE_DEPLOY, self::CHANGE_VIEW, self::CHANGE_MANAGE, self::HYPERVISOR_VIEW, self::HYPERVISOR_MANAGE,
            self::SCRIPT_RUN_SYSTEM, self::SCRIPT_RUN_RESTRICTED, self::SCRIPT_RUN_CURRENT_USER, self::SCRIPT_APPROVE_FINAL, self::EXEC_SUSPEND, self::AUDIT_READ, self::ADMIN];
    }

    /** Abilities of the administration side: they do not need the technician's `device.view` grant. */
    public static function isAdministrative(string $ability): bool
    {
        return in_array($ability, [self::ADMIN, self::DEVICE_MANAGE, self::TOKEN_MANAGE, self::BINARY_PUBLISH], true);
    }

    /** The safe reason shown when an ability is denied (generic: the edition's own wording is not part of the contract). */
    public static function denial(string $ability): string
    {
        return match ($ability) {
            self::DEVICE_VIEW => 'Your role cannot view RMM devices.',
            self::JOB_RUN_SCRIPT => 'Your role cannot run free-form PowerShell.',
            self::JOB_RUN_SAVED, self::JOB_REBOOT => 'Your role cannot run jobs on devices.',
            self::JOB_APPROVE => 'Your role cannot approve jobs.',
            self::REMOTE_LAUNCH => 'Your role cannot open remote sessions.',
            self::ALERT_MANAGE => 'Your role cannot manage alerts and maintenance windows.',
            self::REMOTE_MANAGE => 'Your role cannot use the remote tools on devices.',
            self::PATCH_VIEW => 'Your role cannot view patch status.',
            self::PATCH_MANAGE => 'Your role cannot approve or manage patches.',
            self::PATCH_INSTALL => 'Your role cannot install patches on devices.',
            self::SOFTWARE_VIEW => 'Your role cannot view software deployment.',
            self::SOFTWARE_MANAGE => 'Your role cannot manage the software catalog.',
            self::SOFTWARE_DEPLOY => 'Your role cannot install or remove software on devices.',
            self::CHANGE_VIEW => 'Your role cannot view recorded changes.',
            self::CHANGE_MANAGE => 'Your role cannot manage change monitoring.',
            self::HYPERVISOR_VIEW => 'Your role cannot view hypervisor hosts.',
            self::HYPERVISOR_MANAGE => 'Your role cannot manage hypervisor monitoring.',
            self::SCRIPT_RUN_SYSTEM => 'Your role cannot run scripts in the System context.',
            self::SCRIPT_RUN_RESTRICTED => 'Your role cannot run scripts in the Restricted context.',
            self::SCRIPT_RUN_CURRENT_USER => 'Your role cannot run scripts in the Current User context.',
            self::SCRIPT_APPROVE_FINAL => 'Your role cannot give the final approval of a run.',
            self::EXEC_SUSPEND => 'Your role cannot suspend or resume script execution.',
            self::AUDIT_READ => 'Your role cannot read the execution audit trail.',
            self::ADMIN, self::DEVICE_MANAGE, self::TOKEN_MANAGE, self::BINARY_PUBLISH => 'Administrator access is required.',
            default => 'Unknown action.',
        };
    }
}
