<?php

declare(strict_types=1);

namespace RivetCore\Navigation;

/**
 * The shared navigation structure of RivetIT and RivetMSP: data only, no HTML and no URLs. Editions map entry ids and page ids to their own
 * files and keep every permission check; the manifest only says what to draw and when. Bump {@see VERSION} when entries are added so an
 * edition can notice.
 *
 * Switch ids not yet in `RmmSettings::FEATURES` (`security_config`, `security_providers`, `config_management`, `wazuh`, `clamav`) belong to the
 * planned security module: until an edition enables them the entries simply do not appear.
 *
 * @api
 */
final class NavigationManifest
{
    public const VERSION = 1;

    /** Hub ids: fixed. Editions may not add hubs. */
    public const HUB_DASHBOARD = 'dashboard';
    public const HUB_ALERTS = 'alerts';
    public const HUB_INFRASTRUCTURE = 'infrastructure';
    public const HUB_ENDPOINTS = 'endpoints';
    public const HUB_SECURITY = 'security';
    public const HUB_ADMINISTRATION = 'administration';
    public const HUB_CRM = 'crm';

    /** @return array<string,array{label:string,order:int}> */
    public static function hubs(): array
    {
        return [
            self::HUB_DASHBOARD => ['label' => 'Dashboard', 'order' => 10],
            self::HUB_ALERTS => ['label' => 'Alerts', 'order' => 20],
            self::HUB_INFRASTRUCTURE => ['label' => 'Infrastructure', 'order' => 30],
            self::HUB_ENDPOINTS => ['label' => 'Endpoint management', 'order' => 40],
            self::HUB_SECURITY => ['label' => 'Security', 'order' => 50],
            self::HUB_ADMINISTRATION => ['label' => 'Administration', 'order' => 60],
            self::HUB_CRM => ['label' => 'CRM', 'order' => 70],
        ];
    }

    /** @return list<NavEntry> */
    public static function entries(): array
    {
        $t = static fn (string $id, string $label, int $order, ?string $switch = null, ?string $ability = null, ?string $gate = null): NavTab => new NavTab($id, $label, $order, $switch, $ability, $gate);

        return [
            new NavEntry('dashboard', self::HUB_DASHBOARD, 'Dashboard', 'dashboard', 10, pages: ['dashboard']),
            new NavEntry('alerts', self::HUB_ALERTS, 'Alerts', 'bell', 10, tabs: [
                $t('open', 'Open alerts', 10),
                $t('agent_alerts', 'Agent alerts', 20, 'alerting'),
                $t('maintenance', 'Maintenance windows', 30, 'alerting'),
                $t('escalations', 'Escalation policies', 40, 'alerting'),
                $t('log_rules', 'Log rules', 50, 'logs', 'alert.manage'),
            ], pages: ['alerts', 'rmm_alerts', 'rmm_agent_alerts', 'rmm_maintenance', 'rmm_escalations', 'rmm_log_rules'], redirects: [
                'rmm_alerts' => ['alerts', 'open'], 'rmm_agent_alerts' => ['alerts', 'agent_alerts'],
                'rmm_maintenance' => ['alerts', 'maintenance'], 'rmm_escalations' => ['alerts', 'escalations'], 'rmm_log_rules' => ['alerts', 'log_rules'],
            ]),
            new NavEntry('assets', self::HUB_INFRASTRUCTURE, 'Assets', 'server', 10, tabs: [
                $t('active', 'Active', 10),
                $t('trash', 'Trash', 20, null, null, 'assets.level3'),
            ], pages: ['assets', 'asset', 'asset_details', 'rmm_asset'], redirects: [
                'rmm_assets' => ['assets', 'active'], 'asset_trash' => ['assets', 'trash'], 'mdm_devices' => ['assets', 'active'],
                'intune_devices' => ['assets', 'active'], 'rmm_hypervisors' => ['assets', 'active'],
            ]),
            new NavEntry('locations', self::HUB_INFRASTRUCTURE, 'Locations', 'map-pin', 20, pages: ['locations']),
            new NavEntry('vendors', self::HUB_INFRASTRUCTURE, 'Vendors', 'building', 30, pages: ['vendors']),
            new NavEntry('licenses', self::HUB_INFRASTRUCTURE, 'Licenses', 'key', 40, pages: ['licenses', 'software']),
            new NavEntry('domains', self::HUB_INFRASTRUCTURE, 'Domains', 'world', 50, pages: ['domains']),
            new NavEntry('certificates', self::HUB_INFRASTRUCTURE, 'Certificates', 'lock', 60, pages: ['certificates']),
            new NavEntry('networks', self::HUB_INFRASTRUCTURE, 'Networks', 'network', 70, pages: ['networks', 'firewalls']),
            new NavEntry('endpoint_overview', self::HUB_ENDPOINTS, 'Overview', 'gauge', 10, tabs: [
                $t('dashboard', 'Dashboard', 10),
                $t('fleet', 'Agent fleet', 20),
                $t('linux_fleet', 'Linux fleet', 30, 'patching'),
            ], pages: ['rmm_dashboard', 'rmm_fleet', 'rmm_linux_fleet']),
            new NavEntry('enrolment', self::HUB_ENDPOINTS, 'Enrolment', 'plus', 20, tabs: [
                $t('add_device', 'Add device', 10, null, null, 'installer.allowed'),
                $t('device_approvals', 'Device approvals', 20),
                $t('groups', 'Device groups', 30),
            ], pages: ['rmm_add_device', 'rmm_device_approvals', 'rmm_groups']),
            new NavEntry('automation', self::HUB_ENDPOINTS, 'Automation', 'bolt', 30, tabs: [
                $t('scripts', 'Scripts', 10, 'scripts'),
                $t('schedules', 'Schedules', 20, 'scripts'),
                $t('script_approvals', 'Script approvals', 30, 'scripts'),
                $t('execution', 'Execution control', 40, 'scripts'),
                $t('execution_audit', 'Execution audit', 45, 'scripts', 'audit.read'),
                $t('policies', 'Policies', 50, 'policies'),
                $t('check_policies', 'Check policies', 60),
                $t('custom_fields', 'Custom fields', 70, 'policies'),
                $t('starter_pack', 'Starter pack', 80, 'scripts', null, 'admin'),
            ], pages: ['rmm_scripts', 'rmm_script_library', 'rmm_script_run', 'rmm_schedules', 'rmm_approvals', 'rmm_exec_control', 'rmm_exec_audit', 'rmm_policies', 'rmm_checks', 'rmm_starter_pack']),
            new NavEntry('patching_software', self::HUB_ENDPOINTS, 'Patching and software', 'package', 40, tabs: [
                $t('patch_compliance', 'Compliance', 10, 'patching', 'patch.view'),
                $t('patch_approvals', 'Patch approvals', 20, 'patching', 'patch.view'),
                $t('patch_policies', 'Patch policies', 30, 'patching', 'patch.view'),
                $t('catalog', 'Software catalog', 40, 'software_deploy', 'software.view'),
                $t('assignments', 'Assignments', 50, 'software_deploy', 'software.view'),
                $t('software_report', 'Software report', 60, 'inventory_software', 'software.view'),
            ], pages: ['rmm_patches', 'rmm_patch_policies', 'rmm_software', 'rmm_software_assignments', 'rmm_software_report']),
            new NavEntry('logs', self::HUB_ENDPOINTS, 'Logs', 'file-text', 50, 'logs', 'job.run_saved', pages: ['rmm_logs']),
            new NavEntry('security', self::HUB_SECURITY, 'Security', 'shield', 10, 'security_config', tabs: [
                $t('overview', 'Overview', 10, 'security_providers'),
                $t('endpoints', 'Endpoint security', 20, 'security_providers'),
                $t('agents', 'Managed agents', 30, 'security_providers'),
                $t('wazuh', 'Wazuh', 40, 'wazuh'),
                $t('clamav', 'ClamAV', 50, 'clamav'),
                $t('threats', 'Threat detections', 60, 'security_providers'),
                $t('quarantine', 'Quarantine', 70, 'clamav'),
                $t('scans', 'Scan history', 80, 'clamav'),
                $t('findings', 'Findings', 90, 'security_providers'),
                $t('reports', 'Reports', 100, 'security_providers'),
            ], pages: ['security']),
            new NavEntry('modules', self::HUB_ADMINISTRATION, 'Modules', 'toggle-right', 10, pages: ['admin_modules']),
            new NavEntry('configuration', self::HUB_ADMINISTRATION, 'Configuration management', 'sliders', 20, 'config_management', 'config.edit', tabs: [
                $t('profiles', 'Profiles and templates', 10),
                $t('editor', 'Editor', 20),
                $t('revisions', 'Revisions', 30),
                $t('approvals', 'Pending approvals', 40, null, 'config.approve'),
                $t('deployments', 'Deployments', 50, null, 'config.deploy'),
                $t('drift', 'Drift', 60),
            ], pages: ['config']),
            new NavEntry('price_quotes', self::HUB_CRM, 'Price Quotes', 'file-dollar', 10, gate: 'module.client', pages: ['quotes']),
        ];
    }

    /**
     * The device-page tabs. Hypervisor appears only for a device that reports as a host (device fact), Security only for agent devices.
     *
     * @return list<DeviceTab>
     */
    public static function deviceTabs(): array
    {
        return [
            new DeviceTab('overview', 'Overview', 10),
            new DeviceTab('inventory', 'Inventory', 20, 'Inventory', null, 'any', 'inventory_software'),
            new DeviceTab('software', 'Software', 21, 'Inventory', 'Software', 'agent', 'inventory_software'),
            new DeviceTab('apps', 'Apps with agent', 22, 'Inventory', 'Apps', 'agent'),
            new DeviceTab('activity', 'Activity', 30, 'Activity', 'Jobs', 'agent', 'jobs'),
            new DeviceTab('logs', 'Logs', 31, 'Activity', 'Logs', 'agent', 'logs'),
            new DeviceTab('changes', 'Changes', 32, 'Activity', 'Changes', 'agent', 'change_monitor'),
            new DeviceTab('policy', 'Policy and fields', 40, 'Automation', 'Policy', 'agent', 'policies'),
            new DeviceTab('alerting', 'Alerting', 41, 'Automation', 'Alerting', 'agent', 'alerting'),
            new DeviceTab('patches', 'Patches', 50, '', null, 'agent', 'patching'),
            new DeviceTab('remote', 'Remote', 60, '', null, 'any', 'remote_tools'),
            new DeviceTab('hypervisor', 'Hypervisor', 70, '', null, 'hypervisor_host', 'hypervisor'),
            new DeviceTab('security', 'Security', 80, '', null, 'agent', 'security_config'),
        ];
    }
}
