<?php

declare(strict_types=1);

/**
 * One of the two processes of CompanyConfigTest::testTwoProcessesCreatingTheSameRolloutAtOnceMakeOneRollout: it opens its own connection to the scratch database,
 * waits for the agreed moment and creates the same company-wide rollout. It prints `made <rollout id>` or `conflict <text>` and nothing else.
 *
 * Arguments: the revision id, the device ids (comma separated), the time to start (seconds since the epoch, with decimals). With a fourth argument `remove` (and the
 * rollout id and the device id as the fifth and sixth) it takes that test device out of the group instead and prints `removed` or `conflict <text>`.
 */

use RivetCore\Crypto\Envelope;
use RivetCore\Crypto\KeyRing;
use RivetCore\Rmm\RmmModule;
use RivetCore\Security\Config\ConfigActor;
use RivetCore\Security\Config\ConfigCompanyScope;
use RivetCore\Security\Config\ConfigConflict;
use RivetCore\Security\SecurityRoleResolver;
use RivetCore\Testing\FakeWazuhServer;
use RivetCore\Testing\InMemoryRmmAssets;
use RivetCore\Testing\InMemoryRmmAudit;
use RivetCore\Testing\InMemoryRmmMetricSink;
use RivetCore\Testing\InMemoryRmmModuleState;
use RivetCore\Testing\InMemoryRmmTenancy;
use RivetCore\Testing\InMemorySecretBox;
use RivetCore\Tests\Support\AllowUsersPolicy;
use RivetCore\Tests\Support\MysqliDatabase;
use RivetCore\Tests\Support\MutableClock;
use RivetCore\Tests\Support\RecordingRmmBridge;
use RivetCore\Tests\Support\ScratchDb;

require dirname(__DIR__, 2) . '/vendor/autoload.php';

$name = (string) getenv('RIVETCORE_TEST_DB_NAME');
if (!str_contains($name, 'scratch')) {
    fwrite(STDERR, "refusing: not a scratch database\n");
    exit(2);
}
$m = ScratchDb::connect();
if ($m === null) {
    exit(2);
}
$db = new MysqliDatabase($m);
$clock = new MutableClock();
$tenancy = new InMemoryRmmTenancy();
$tenancy->addClient('Dept A');
$tenancy->addClient('Dept B');
$roles = new class implements SecurityRoleResolver {
    public function roleOf(int $userId, int $clientId): string
    {
        return 'super_admin';
    }
};
$scope = new class($db) implements ConfigCompanyScope {
    public function __construct(private readonly MysqliDatabase $db)
    {
    }

    public function enabled(): bool
    {
        return true;
    }

    public function holdsAllDepartments(int $userId): bool
    {
        return true;
    }

    public function departmentsOf(array $deviceIds): array
    {
        $out = [];
        foreach ($this->db->fetchAll('SELECT device_id, client_id FROM endpoint_agent_devices WHERE client_id > 0 AND device_id IN (' . implode(',', array_fill(0, count($deviceIds), '?')) . ')', array_map('intval', $deviceIds)) as $r) {
            $out[(int) $r['device_id']] = (int) $r['client_id'];
        }

        return $out;
    }

    public function devices(int $limit): array
    {
        return [];
    }
};
$binaryDir = sys_get_temp_dir() . '/rmm_child_' . bin2hex(random_bytes(4));
mkdir($binaryDir, 0700);
$module = new RmmModule(
    $db, $clock, $tenancy, new InMemoryRmmAssets(), new RecordingRmmBridge($clock), new InMemorySecretBox(str_repeat('k', SODIUM_CRYPTO_SECRETBOX_KEYBYTES)), new InMemoryRmmAudit(), new InMemoryRmmMetricSink(),
    new InMemoryRmmModuleState(true),
    ['binary_dir' => $binaryDir, 'allow_insecure_http' => true, 'security_envelope' => new Envelope(KeyRing::single(random_bytes(32), 'k1')), 'security_roles' => $roles, 'wazuh_transport' => new FakeWazuhServer(), 'config_company_scope' => $scope],
    null,
    new AllowUsersPolicy([1 => true]),
    new \RivetCore\Webhooks\UrlPolicy(true),
);
$revision = (int) ($argv[1] ?? 0);
$devices = array_map('intval', explode(',', (string) ($argv[2] ?? '')));
$at = (float) ($argv[3] ?? 0);
while (microtime(true) < $at) {
    usleep(500);   // both processes leave the line at the same moment
}
if (($argv[4] ?? '') === 'remove') {
    try {
        $module->configDeployments()->removeTestDevice(new ConfigActor(1, 'super_admin'), (int) $argv[5], (int) $argv[6], 'Taken out by the second connection');
        echo 'removed';
    } catch (ConfigConflict $e) {
        echo 'conflict ' . $e->getMessage();
    } catch (\InvalidArgumentException | \LogicException $e) {
        echo 'refused ' . $e->getMessage();
    } catch (\Throwable $e) {
        echo 'error ' . $e::class . ' ' . $e->getCode() . ' ' . $e->getMessage();
    }
    @rmdir($binaryDir);
    exit(0);
}
if (in_array($argv[4] ?? '', ['dispatch', 'advance', 'cancel'], true)) {
    // the race of CompanyConfigTest::testDispatchingRemovingATestDeviceAdvancingAndCancellingAtOnceNeverEndInADeadlock: one of the four things the host does to a rollout
    $svc = $module->configDeployments();
    $ro = (int) $argv[5];
    $dev = (int) ($argv[6] ?? 0);
    try {
        if ($argv[4] === 'dispatch') {
            $module->configAgent()->dispatchQueued();
        } elseif ($argv[4] === 'cancel') {
            $svc->cancelRollout(new ConfigActor(1, 'super_admin'), $ro);
        } else {
            $row = $db->fetchOne('SELECT dd.client_id, dd.deployment_id FROM security_config_deployment_device dd JOIN security_config_deployment d ON d.id = dd.deployment_id WHERE d.rollout_id = ? AND dd.device_id = ?', [$ro, $dev]);
            $svc->advance((int) $row['client_id'], (int) $row['deployment_id'], $dev, \RivetCore\Security\Config\DeploymentState::Downloading);
        }
        echo 'done';
    } catch (ConfigConflict | \LogicException | \InvalidArgumentException $e) {
        echo 'refused ' . $e->getMessage();   // a legal answer: the other connection got there first
    } catch (\Throwable $e) {
        echo 'error ' . $e::class . ' ' . $e->getCode() . ' ' . $e->getMessage();
    }
    @rmdir($binaryDir);
    exit(0);
}
try {
    $made = $module->configDeployments()->createRollout(new ConfigActor(1, 'super_admin'), $revision, $devices);
    echo 'made ' . $made['rollout_id'];
} catch (ConfigConflict $e) {
    echo 'conflict ' . $e->getMessage();
}
@rmdir($binaryDir);
