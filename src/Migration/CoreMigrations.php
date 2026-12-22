<?php

declare(strict_types=1);

namespace RivetCore\Migration;

use RivetCore\Audit\Migration\Migration0001AuditEvents;
use RivetCore\Audit\Migration\Migration0048AuditHashChain;
use RivetCore\Audit\Migration\Migration0059AuditChainStart;
use RivetCore\Jobs\Migration\Migration0002IntegrationJobs;
use RivetCore\Jobs\Migration\Migration0012JobHeartbeat;
use RivetCore\Automation\Migration\Migration0006AutomationRules;
use RivetCore\Compliance\Migration\Migration0008Compliance;
use RivetCore\Compliance\Migration\Migration0009SharedReport;
use RivetCore\Compliance\Migration\Migration0010Subjects;
use RivetCore\Compliance\Migration\Migration0011Responsibilities;
use RivetCore\Compliance\Migration\Migration0046FrameworkProfiles;
use RivetCore\ITSM\Migration\Migration0004ProblemsAndChanges;
use RivetCore\Mcp\Migration\Migration0003McpUnlinkedIdentities;
use RivetCore\Mcp\Migration\Migration0017McpIdentityBinaryCollation;
use RivetCore\Documents\Migration\Migration0062DocumentTemplates;
use RivetCore\Retention\Migration\Migration0013RetentionIndexes;
use RivetCore\Rmm\Migration\Migration0014EndpointAgent;
use RivetCore\Rmm\Migration\Migration0015EndpointAgentConverge;
use RivetCore\Rmm\Migration\Migration0016ModuleSwitches;
use RivetCore\Rmm\Migration\Migration0018InventoryFoundation;
use RivetCore\Rmm\Migration\Migration0019PoliciesAndScripts;
use RivetCore\Rmm\Migration\Migration0020AlertingMaturity;
use RivetCore\Rmm\Migration\Migration0021ScaleStorage;
use RivetCore\Rmm\Migration\Migration0022RemoteAndLogs;
use RivetCore\Rmm\Migration\Migration0023MeshAgent;
use RivetCore\Rmm\Migration\Migration0024MeshGroupUrl;
use RivetCore\Rmm\Migration\Migration0025MsiTemplates;
use RivetCore\Rmm\Migration\Migration0026MeshHide;
use RivetCore\Rmm\Migration\Migration0027MeshNodeIds;
use RivetCore\Rmm\Migration\Migration0028Patching;
use RivetCore\Rmm\Migration\Migration0029SoftwareDeploy;
use RivetCore\Rmm\Migration\Migration0030ChangeMonitor;
use RivetCore\Rmm\Migration\Migration0031ClockSkew;
use RivetCore\Rmm\Migration\Migration0032CheckSet;
use RivetCore\Rmm\Migration\Migration0033AutoInstall;
use RivetCore\Rmm\Migration\Migration0034MeshAfterApproval;
use RivetCore\Rmm\Migration\Migration0035DeviceType;
use RivetCore\Rmm\Migration\Migration0036Hypervisors;
use RivetCore\Rmm\Migration\Migration0037AgentOs;
use RivetCore\Rmm\Migration\Migration0038ConfigSeq;
use RivetCore\Panel\Migration\Migration0040PanelApi;
use RivetCore\Rmm\Migration\Migration0039AutomationDisabled;
use RivetCore\Rmm\Migration\Migration0041DailyBudget;
use RivetCore\Rmm\Migration\Migration0042RmmDataStore;
use RivetCore\Rmm\Migration\Migration0043RmmStoreDenormalisation;
use RivetCore\Rmm\Migration\Migration0044RmmStoreSwitch;
use RivetCore\Rmm\Migration\Migration0049InstallerManagedExternally;
use RivetCore\Rmm\Migration\Migration0050ClientRemotePolicy;
use RivetCore\Rmm\Migration\Migration0051ConsoleSessions;
use RivetCore\Rmm\Migration\Migration0052MeshVerify;
use RivetCore\Rmm\Migration\Migration0053MeshTokenExact;
use RivetCore\Rmm\Migration\Migration0054SignedContracts;
use RivetCore\Rmm\Migration\Migration0055HardeningRepair;
use RivetCore\Rmm\Migration\Migration0056ExecutionContext;
use RivetCore\Rmm\Migration\Migration0057ExecSuspensions;
use RivetCore\Rmm\Migration\Migration0058RemoteProvider;
use RivetCore\Rmm\Migration\Migration0060StorageScan;
use RivetCore\Rmm\Migration\Migration0064VulnerabilityScanning;
use RivetCore\Rmm\Migration\Migration0082VulnSoftwareIndex;
use RivetCore\Reporting\Migration\Migration0047ReportingViews;
use RivetCore\Reporting\Migration\Migration0061ReportingFeedTokens;
use RivetCore\Todo\Migration\Migration0063TodoItems;
use RivetCore\Security\ClamAv\Migration\Migration0068ClamAv;
use RivetCore\Security\ClamAv\Migration\Migration0076ClamAvFindingDetail;
use RivetCore\Security\ClamAv\Migration\Migration0077ClamAvApplyAttempts;
use RivetCore\Security\ClamAv\Migration\Migration0078ClamAvApplyClaims;
use RivetCore\Security\Config\Migration0069ConfigManagement;
use RivetCore\Security\Config\Migration0074ConfigEditors;
use RivetCore\Security\Migration\Migration0066SecurityFoundation;
use RivetCore\Security\Migration\Migration0070SecurityDashboard;
use RivetCore\Security\Migration\Migration0071SecurityWiring;
use RivetCore\Security\Migration\Migration0072SecurityConfigJobs;
use RivetCore\Security\Migration\Migration0073WazuhSyncState;
use RivetCore\Security\Migration\Migration0075WazuhConnectionHardening;
use RivetCore\Security\Migration\Migration0080WazuhAgentSnapshot;
use RivetCore\Security\Migration\Migration0081WazuhVulnerablePackages;
use RivetCore\Todo\Migration\Migration0065TodoBoard;
use RivetCore\Webhooks\Migration\Migration0005WebhookDeliveries;
use RivetCore\Workflow\Migration\Migration0007WorkflowTables;

/** The ordered list of every Core-owned migration. Append only.
 *
 * @api
 */
final class CoreMigrations
{
    /** @return list<MigrationInterface> */
    public static function all(): array
    {
        return [
            new Migration0001AuditEvents(),
            new Migration0002IntegrationJobs(),
            new Migration0003McpUnlinkedIdentities(),
            new Migration0004ProblemsAndChanges(),
            new Migration0005WebhookDeliveries(),
            new Migration0006AutomationRules(),
            new Migration0007WorkflowTables(),
            new Migration0008Compliance(),
            new Migration0009SharedReport(),
            new Migration0010Subjects(),
            new Migration0011Responsibilities(),
            new Migration0012JobHeartbeat(),
            new Migration0013RetentionIndexes(),
            new Migration0014EndpointAgent(),
            new Migration0015EndpointAgentConverge(),
            new Migration0016ModuleSwitches(),
            new Migration0017McpIdentityBinaryCollation(),
            new Migration0018InventoryFoundation(),
            new Migration0019PoliciesAndScripts(),
            new Migration0020AlertingMaturity(),
            new Migration0021ScaleStorage(),
            new Migration0022RemoteAndLogs(),
            new Migration0023MeshAgent(),
            new Migration0024MeshGroupUrl(),
            new Migration0025MsiTemplates(),
            new Migration0026MeshHide(),
            new Migration0027MeshNodeIds(),
            new Migration0028Patching(),
            new Migration0029SoftwareDeploy(),
            new Migration0030ChangeMonitor(),
            new Migration0031ClockSkew(),
            new Migration0032CheckSet(),
            new Migration0033AutoInstall(),
            new Migration0034MeshAfterApproval(),
            new Migration0035DeviceType(),
            new Migration0036Hypervisors(),
            new Migration0037AgentOs(),
            new Migration0038ConfigSeq(),
            new Migration0039AutomationDisabled(),
            new Migration0040PanelApi(),
            new Migration0041DailyBudget(),
            new Migration0042RmmDataStore(),
            new Migration0043RmmStoreDenormalisation(),
            new Migration0044RmmStoreSwitch(),
            new Migration0046FrameworkProfiles(),
            new Migration0047ReportingViews(),
            new Migration0048AuditHashChain(),
            new Migration0049InstallerManagedExternally(),
            new Migration0050ClientRemotePolicy(),
            new Migration0051ConsoleSessions(),
            new Migration0052MeshVerify(),
            new Migration0053MeshTokenExact(),
            new Migration0054SignedContracts(),
            new Migration0055HardeningRepair(),
            new Migration0056ExecutionContext(),
            new Migration0057ExecSuspensions(),
            new Migration0058RemoteProvider(),
            new Migration0059AuditChainStart(),
            new Migration0060StorageScan(),
            new Migration0061ReportingFeedTokens(),
            new Migration0062DocumentTemplates(),
            new Migration0063TodoItems(),
            new Migration0064VulnerabilityScanning(),
            new Migration0065TodoBoard(),
            new Migration0066SecurityFoundation(),
            new Migration0068ClamAv(),
            new Migration0069ConfigManagement(),
            new Migration0070SecurityDashboard(),
            new Migration0071SecurityWiring(),
            new Migration0072SecurityConfigJobs(),
            new Migration0073WazuhSyncState(),
            new Migration0074ConfigEditors(),
            new Migration0075WazuhConnectionHardening(),
            new Migration0076ClamAvFindingDetail(),
            new Migration0077ClamAvApplyAttempts(),
            new Migration0078ClamAvApplyClaims(),
            new Migration0080WazuhAgentSnapshot(),
            new Migration0081WazuhVulnerablePackages(),
            new Migration0082VulnSoftwareIndex(),
        ];
    }
}
