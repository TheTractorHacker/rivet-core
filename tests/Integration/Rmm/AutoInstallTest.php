<?php

declare(strict_types=1);

namespace RivetCore\Tests\Integration\Rmm;

use RivetCore\Rmm\AutoInstall\AutoInstallService;
use RivetCore\Rmm\Authz\RmmAbility;
use RivetCore\Rmm\Deploy\ArgsTemplate;
use RivetCore\Rmm\Http\RmmRequest;
use RivetCore\Tests\Support\AllowUsersPolicy;
use RivetCore\Tests\Support\DeployTestCase;
use RivetCore\Tests\Support\RmmHarness;

/** A request body that counts the bytes read from it (it serves endless NUL bytes). */
final class CountingStream
{
    public static int $read = 0;
    /** @var resource|null */
    public $context;

    public function stream_open(string $path, string $mode, int $options, ?string &$opened): bool
    {
        return true;
    }

    public function stream_read(int $count): string
    {
        self::$read += $count;

        return str_repeat("\0", min($count, 4096));
    }

    public function stream_eof(): bool
    {
        return self::$read > 4096;
    }

    /** @return array<string,int> */
    public function stream_stat(): array
    {
        return [];
    }
}

/** 1.0.0-rc.26: install apps when the agent installs. Policies, vendor parameters, ordering, idempotency, the rules around live installs, two-person, hosted files. */
final class AutoInstallTest extends DeployTestCase
{
    private const ACCT = 'ACCTsecret7712';
    private const ORG = 'ORGsecret9931';
    private const TPL = '/ACCT_ID={{account_key}} /ORG_KEY={{org_key}} /S';

    protected function makeHarness(): RmmHarness
    {
        $view = [RmmAbility::DEVICE_VIEW, RmmAbility::SOFTWARE_VIEW];
        $tech = [...$view, RmmAbility::SOFTWARE_MANAGE, RmmAbility::JOB_RUN_SAVED];

        return new RmmHarness(null, null, ['allow_linux' => true], false, null, new AllowUsersPolicy([
            1 => true,
            10 => [...$tech, RmmAbility::TOKEN_MANAGE],                                      // may issue installers and manage the catalog, but not deploy
            11 => [...$tech, RmmAbility::SOFTWARE_DEPLOY, RmmAbility::TOKEN_MANAGE],         // may also tick apps
            12 => [...$view, RmmAbility::SOFTWARE_DEPLOY, RmmAbility::JOB_APPROVE],
            13 => $view,
            16 => true,
        ]));
    }

    protected function setUp(): void
    {
        parent::setUp();
        if (!in_array('countingstream', stream_get_wrappers(), true)) {
            stream_wrapper_register('countingstream', CountingStream::class);
        }
        $this->assertSame([], $this->h->module->settings()->update(['service_url' => 'https://rmm.example.com']));
        $this->allowHost();
    }

    // ------------------------------------------------------------------ helpers

    /** @param array<string,mixed> $over */
    private function exe(int $pkg, string $tpl = self::TPL, array $over = []): int
    {
        [$c, $j] = $this->api('POST', ['software_packages', (string) $pkg, 'versions'], $this->admin, $over + ['version' => '1.0', 'os' => 'windows', 'fmt' => 'exe', 'url' => 'https://' . self::HOST . '/edr/setup.exe',
            'sha256' => self::SHA, 'size_bytes' => 4096, 'silent_args' => $tpl, 'detect_kind' => 'uninstall_name', 'detect_value' => 'Acme EDR']);
        $this->assertSame(201, $c, json_encode($j));

        return (int) $j['version_id'];
    }

    private function param(int $pkg, string $name, string $value, string $scope = 'global', int $id = 0, ?object $by = null): int
    {
        return $this->api('PUT', ['software_params', (string) $pkg], $by ?? $this->admin, ['name' => $name, 'value' => $value, 'scope' => $scope, 'scope_id' => $id])[0];
    }

    private function auto(int $pkg, array $in, ?object $by = null): array
    {
        return $this->api('PUT', ['software_autoinstall', (string) $pkg], $by ?? $this->admin, $in);
    }

    /** An exe package with the Huntress-shaped template and both parameters set. */
    private function edr(string $name = 'Acme EDR'): int
    {
        $p = $this->package($name);
        $this->exe($p);
        $this->assertSame(200, $this->param($p, 'account_key', self::ACCT));
        $this->assertSame(200, $this->param($p, 'org_key', self::ORG));

        return $p;
    }

    /** @return array{0:int,1:string} */
    private function enrollNew(string $name, ?string $plainToken = null, string $os = 'windows'): array
    {
        $this->h->asset(['name' => $name, 'serial' => "SER-$name", 'client_id' => $this->h->clientA]);
        $dev = $this->h::device(['serial' => "SER-$name", 'hostname' => $name, 'os' => $os]);
        [$c, , $j] = $this->h->enroll($plainToken ?? $this->h->token($this->h->clientA), $dev);
        $this->assertSame(201, $c);
        [$c] = $this->h->checkin((string) $j['device_token'], ['capabilities' => self::caps($os), 'platform' => $os]);
        $this->assertSame(200, $c);

        return [(int) $j['device_id'], (string) $j['device_token']];
    }

    /** @param list<int> $apps */
    private function installerToken(array $apps, ?object $by = null): string
    {
        if ((int) $this->h->one("SELECT COUNT(*) FROM endpoint_agent_binaries WHERE version = '1.0.0'") === 0) {
            $this->h->publishBinary('1.0.0', 'amd64', 8192, true);
        }
        $r = $this->h->module->admin()->deploymentCommands($by ?? $this->deployer, $this->h->clientA, 0, 'stable', 24, 5, 'tick', 'amd64', false, 'exe', $apps);

        return $r->ok ? (string) $r->data['token_plain'] : 'ERR:' . $r->message;
    }

    /** @return array<string,mixed>|null */
    private function jobOf(string $token, int $dev, string $type = 'software_install'): ?array
    {
        $jobs = array_values(array_filter($this->offered($token), static fn (array $j): bool => $j['type'] === $type));

        return $jobs[0] ?? null;
    }

    private function finish(string $token, array $job, string $result = 'installed'): void
    {
        $this->report($token, $job, in_array($result, ['installed', 'already_installed', 'would_install', 'needs_reboot'], true) ? 'succeeded' : 'failed',
            self::installOut($result, ['fmt' => 'exe', 'mode' => $job['params']['mode'] ?? 'run']), in_array($result, ['installed', 'would_install', 'needs_reboot'], true) ? 0 : 1);
    }

    /** @return list<array<string,mixed>> */
    private function apps(int $dev, ?object $who = null): array
    {
        [$c, $j] = $this->api('GET', [(string) $dev, 'autoinstall'], $who ?? $this->viewer);
        $this->assertSame(200, $c, json_encode($j));

        return $j['apps'];
    }

    private function dump(): string
    {
        $out = '';
        foreach (['endpoint_agent_jobs', 'rmm_job_extra', 'rmm_package_params', 'rmm_package_history', 'rmm_package_jobs', 'rmm_device_apps', 'rmm_package_versions', 'rmm_installer_apps', 'rmm_hosted_grants'] as $t) {
            $out .= json_encode($this->h->rows("SELECT * FROM `$t`")) . "\n";
        }

        return $out . json_encode($this->h->audit->records());
    }

    // ------------------------------------------------------------------ templates

    public function testTheArgumentTemplateIsTheAllowList(): void
    {
        $p = $this->package();
        $bad = ['a whole token' => '{{org_key}}', 'not after = or :' => '/ORG_KEY {{org_key}}', 'upper case name' => '/K={{Org}}', 'bad name chars' => '/K={{a-b}}', 'unclosed' => '/K={{org_key',
            'stray brace' => '/K={{a}} }', 'quote' => '/K="{{a}}"', 'shell' => '/K={{a}};whoami', 'too many words' => str_repeat('/x=1 ', 13), 'empty name' => '/K={{}}', 'nested' => '/K={{{{a}}}}',
            'nine placeholders' => '/A={{a}} /B={{b}} /C={{c}} /D={{d}} /E={{e}} /F={{f}} /G={{g}} /H={{h}} /I={{i}}'];
        foreach ($bad as $why => $tpl) {
            [$c] = $this->api('POST', ['software_packages', (string) $p, 'versions'], $this->admin, ['version' => '1.0', 'os' => 'windows', 'fmt' => 'exe', 'url' => 'https://' . self::HOST . '/s.exe',
                'sha256' => self::SHA, 'size_bytes' => 100, 'silent_args' => $tpl, 'detect_kind' => 'uninstall_name', 'detect_value' => 'X']);
            $this->assertSame(422, $c, $why);
        }
        $this->exe($p, '/S /v=1.2 --server={{server_url}}');
        $this->assertSame(['server_url'], $this->api('GET', ['software_params', (string) $p], $this->viewer)[1]['declared']);
        $this->assertSame(['a'], ArgsTemplate::names('/K={{a}} /L={{a}}'));
        $this->assertNull(ArgsTemplate::render('/K={{a}}', ['a' => 'a b']), 'a space in a value is refused');
        $this->assertNull(ArgsTemplate::render('/K={{a}}', ['a' => 'x"y']));
        $this->assertNull(ArgsTemplate::render('/K={{a}}', ['a' => 'x;y']));
        $this->assertNull(ArgsTemplate::render('/K={{a}}', ['a' => str_repeat('x', 129)]));
        $this->assertNull(ArgsTemplate::render('/K={{a}}', []));
        $this->assertNull(ArgsTemplate::render('/K={{a}}', ['a' => '{{b}}']), 'a value cannot carry a placeholder');
        $this->assertSame('/K=ab-1:2/3 /S', ArgsTemplate::render('/K={{a}} /S', ['a' => 'ab-1:2/3']));
    }

    public function testAParameterNeedsADeclaredNameAndAGoodValue(): void
    {
        $p = $this->edr();
        $this->assertSame(422, $this->param($p, 'not_declared', 'abcd'));
        foreach (['', 'has space', 'q"uote', 'semi;colon', 'new' . "\n" . 'line', '$(x)', '`x`', str_repeat('a', 129), 'back\\slash'] as $v) {
            $this->assertSame(422, $this->param($p, 'org_key', $v), json_encode($v));
        }
        $this->assertSame(404, $this->param($p, 'org_key', 'ok123', 'client', 0), 'a client scope needs a client');
        $this->assertSame(422, $this->param($p, 'org_key', 'ok123', 'global', 5), 'global has no id');
        $this->assertSame(422, $this->param($p, 'org_key', 'ok123', 'planet', 1));
        $this->assertSame(200, $this->param($p, 'org_key', 'ClientOrg55', 'client', $this->h->clientA));
    }

    // ------------------------------------------------------------------ sealing

    public function testVendorValuesAreSealedAndOnlyTheDeviceEverSeesThem(): void
    {
        $p = $this->edr();
        $this->assertSame(200, $this->param($p, 'org_key', 'CLIENTorg4488', 'client', $this->h->clientA), 'a client override wins over the global value');
        $this->assertSame(200, $this->auto($p, ['scope' => 'all'])[0]);
        [$dev, $tok] = $this->enrollNew('W-SEAL');
        $this->limits(['software_live_install' => 1]);
        $this->pass();
        // the job row, the sidecar, the ledger, the audit trail, the API: none holds a value in clear
        $row = $this->h->rows("SELECT params_json FROM endpoint_agent_jobs WHERE device_id = $dev AND type = 'software_install'");
        $this->assertCount(1, $row);
        $this->assertStringContainsString('[redacted:secret]', $row[0]['params_json']);
        $everything = $this->dump();
        foreach ([self::ACCT, 'CLIENTorg4488', self::ORG] as $secret) {
            $this->assertStringNotContainsString($secret, $everything);
            $this->assertStringNotContainsString(base64_encode($secret), $everything);
        }
        foreach ([['GET', ['software_params', (string) $p]], ['GET', ['software_autoinstall']], ['GET', ['software_packages', (string) $p]], ['GET', [(string) $dev, 'autoinstall']]] as [$m, $seg]) {
            $body = json_encode($this->api($m, $seg, $this->deployer)[1]);
            $this->assertStringNotContainsString(self::ACCT, $body);
            $this->assertStringNotContainsString('CLIENTorg4488', $body);
            $this->assertStringNotContainsString(self::ORG, $body);
        }
        // the device gets the real, rendered arguments
        $job = $this->jobOf($tok, $dev);
        $this->assertNotNull($job);
        $this->assertSame('/ACCT_ID=' . self::ACCT . ' /ORG_KEY=CLIENTorg4488 /S', $job['params']['args']);
        $this->assertSame('run', $job['params']['mode']);
        // an agent that echoes its arguments back does not put them into the stored output; the sealed copy is wiped
        $this->report($tok, $job, 'succeeded', self::installOut('installed', ['fmt' => 'exe', 'detail' => 'ran with ' . $job['params']['args']]));
        $this->assertStringNotContainsString(self::ACCT, $this->dump());
        $this->assertStringNotContainsString('CLIENTorg4488', $this->dump());
        $this->assertSame(0, (int) $this->h->one("SELECT COUNT(*) FROM rmm_job_extra WHERE device_id = $dev AND secret_params_enc IS NOT NULL"), 'the sealed values are wiped with the final result');
        $this->assertSame('installed', $this->apps($dev)[0]['status']);
        // a sealed value that was stored is not the plaintext
        $this->assertStringNotContainsString(self::ACCT, (string) $this->h->one('SELECT GROUP_CONCAT(value_enc) FROM rmm_package_params'));
    }

    public function testMissingParametersAreNamedNotShown(): void
    {
        $p = $this->package('Half set');
        $this->exe($p);
        $this->assertSame(200, $this->param($p, 'account_key', self::ACCT));
        $this->assertSame(200, $this->auto($p, ['scope' => 'all'])[0]);
        [$dev] = $this->enrollNew('W-MISS');
        $this->limits(['software_live_install' => 1]);
        $this->pass();
        $a = $this->apps($dev)[0];
        $this->assertSame('failed', $a['status']);
        $this->assertStringContainsString('org_key', $a['reason']);
        $this->assertStringNotContainsString(self::ACCT, json_encode($a));
        $this->assertSame(0, (int) $this->h->one("SELECT COUNT(*) FROM endpoint_agent_jobs WHERE device_id = $dev AND type = 'software_install'"));
        // and an installer cannot be issued with it ticked until the value exists
        $tok = $this->installerToken([$p]);
        $this->assertStringStartsWith('ERR:', $tok);
        $this->assertStringContainsString('org_key', $tok);
    }

    // ------------------------------------------------------------------ policy, order, idempotency

    public function testScopesDecideWhichNewDevicesGetWhat(): void
    {
        $all = $this->edr('All');
        $b = $this->edr('OnlyB');
        $lin = $this->package('Lin');
        $this->apt($lin, 'rivetit-dummy');
        $this->assertSame(200, $this->auto($all, ['scope' => 'all'])[0]);
        $this->assertSame(200, $this->auto($b, ['scope' => 'clients', 'clients' => [$this->h->clientB]])[0]);
        $this->assertSame(200, $this->auto($lin, ['scope' => 'os', 'os' => 'linux'])[0]);
        $this->assertSame(422, $this->auto($b, ['scope' => 'clients', 'clients' => [999999]])[0], 'a client must exist');
        $this->assertSame(422, $this->auto($b, ['scope' => 'os'])[0] === 200 ? 200 : 422, 'sanity: os scope needs os (already set on another package)');
        [$w] = $this->enrollNew('W-SCOPE');
        $this->assertSame(['All'], array_column($this->apps($w), 'name'), 'a Windows device of client A: the "all" app only');
        [$l] = $this->enrollNew('L-SCOPE', null, 'linux');
        $this->assertEqualsCanonicalizing(['All', 'Lin'], array_column($this->apps($l), 'name'));
        $sel = $this->api('GET', ['software_autoinstall', 'selectable'], $this->viewer, null, ['client_id' => (string) $this->h->clientA, 'os' => 'windows']);
        $this->assertSame(200, $sel[0]);
        $byName = array_column($sel[1]['apps'], null, 'name');
        $this->assertTrue($byName['All']['auto']);
        $this->assertFalse($byName['OnlyB']['auto']);
        $this->assertArrayNotHasKey('Lin', $byName, 'no Windows version');
        $selB = $this->api('GET', ['software_autoinstall', 'selectable'], $this->viewer, null, ['client_id' => (string) $this->h->clientB]);
        $this->assertTrue(array_column($selB[1]['apps'], null, 'name')['OnlyB']['auto']);
    }

    public function testAppsInstallOneAtATimeInTheOrderGivenAndARequiredFailureStopsTheRest(): void
    {
        $sec = $this->edr('Security');
        $bak = $this->edr('Backup');
        $mon = $this->edr('Monitor');
        $this->assertSame(200, $this->auto($bak, ['scope' => 'all', 'install_order' => 30])[0]);
        $this->assertSame(200, $this->auto($sec, ['scope' => 'all', 'install_order' => 10, 'required' => true])[0]);
        $this->assertSame(200, $this->auto($mon, ['scope' => 'all', 'install_order' => 20])[0]);
        $this->limits(['software_live_install' => 1]);
        [$dev, $tok] = $this->enrollNew('W-ORDER');
        $this->assertSame(['Security', 'Monitor', 'Backup'], array_column($this->apps($dev), 'name'));
        $seen = [];
        foreach (['Security', 'Monitor', 'Backup'] as $expected) {
            $this->pass();
            $jobs = array_values(array_filter($this->offered($tok), static fn (array $j): bool => $j['type'] === 'software_install'));
            $this->assertCount(1, $jobs, 'one install at a time');
            $seen[] = (string) $this->h->one("SELECT p.name FROM rmm_package_jobs j JOIN rmm_packages p ON p.package_id = j.package_id WHERE j.job_id = '{$jobs[0]['job_id']}'");
            $this->finish($tok, $jobs[0]);
        }
        $this->assertSame(['Security', 'Monitor', 'Backup'], $seen);
        $this->assertSame(['installed', 'installed', 'installed'], array_column($this->apps($dev), 'status'));

        // a required app that fails stops the later ones; a best-effort failure does not
        [$d2, $t2] = $this->enrollNew('W-REQ');
        $this->pass();
        $this->finish($t2, $this->jobOf($t2, $d2), 'failed');
        $this->pass();
        $st = array_column($this->apps($d2), null, 'name');
        $this->assertSame('failed', $st['Security']['status']);
        $this->assertSame('skipped', $st['Monitor']['status']);
        $this->assertStringContainsString('Security', $st['Monitor']['reason']);
        $this->assertSame('skipped', $st['Backup']['status']);
        $this->assertNull($this->jobOf($t2, $d2), 'nothing more is sent after a required failure');

        $this->assertSame(200, $this->auto($sec, ['required' => false])[0]);
        [$d3, $t3] = $this->enrollNew('W-BEST');
        $this->pass();
        $this->finish($t3, $this->jobOf($t3, $d3), 'failed');
        $this->pass();
        $this->assertNotNull($this->jobOf($t3, $d3), 'a best-effort app that failed does not stop the next one');
    }

    public function testReEnrollingOrPlanningAgainNeverInstallsTwice(): void
    {
        $p = $this->edr();
        $this->assertSame(200, $this->auto($p, ['scope' => 'all'])[0]);
        $this->limits(['software_live_install' => 1]);
        $this->h->asset(['name' => 'W-IDEM', 'serial' => 'SER-IDEM', 'client_id' => $this->h->clientA]);
        $dev = $this->h::device(['serial' => 'SER-IDEM', 'hostname' => 'W-IDEM']);
        $tokenStr = $this->h->token($this->h->clientA);
        [$c, , $j] = $this->h->enroll($tokenStr, $dev);
        $this->assertSame(201, $c);
        $id = (int) $j['device_id'];
        $this->h->checkin((string) $j['device_token'], ['capabilities' => self::caps(), 'platform' => 'windows']);
        $this->pass();
        $this->pass();
        $this->assertSame(1, (int) $this->h->one("SELECT COUNT(*) FROM endpoint_agent_jobs WHERE device_id = $id AND type = 'software_install'"));
        [$c, , $j2] = $this->h->enroll($tokenStr, $dev);   // the same install id again: a re-enrollment
        $this->assertSame(201, $c);
        $this->assertSame($id, (int) $j2['device_id']);
        $this->assertSame(0, $this->h->module->autoInstall()->planDevice($this->h->module->devices()->find($id) ?? [], null, 'enrolled'), 'planning again plans nothing');
        $this->pass();
        $this->assertSame(1, (int) $this->h->one("SELECT COUNT(*) FROM endpoint_agent_jobs WHERE device_id = $id AND type = 'software_install'"));
        $this->assertSame(1, (int) $this->h->one("SELECT COUNT(*) FROM rmm_device_apps WHERE device_id = $id"));
        // a policy added later does not reach a device that is already enrolled
        $q = $this->edr('Later');
        $this->assertSame(200, $this->auto($q, ['scope' => 'all'])[0]);
        $this->h->enroll($tokenStr, $dev);
        $this->assertSame(1, (int) $this->h->one("SELECT COUNT(*) FROM rmm_device_apps WHERE device_id = $id"), 'only a NEW device gets the policies');
    }

    public function testNothingHappensWhileTheSwitchIsOff(): void
    {
        $p = $this->edr();
        $this->assertSame(200, $this->auto($p, ['scope' => 'all'])[0]);
        $this->assertSame([], $this->h->module->settings()->update(['features_json' => ['monitoring' => true, 'metrics' => true, 'jobs' => true, 'updates' => true, 'software_deploy' => false]]));
        [$dev] = $this->enrollNew('W-OFF');
        $this->pass();
        $this->assertSame(0, (int) $this->h->one("SELECT COUNT(*) FROM rmm_device_apps WHERE device_id = $dev"));
        $this->assertSame(0, (int) $this->h->one("SELECT COUNT(*) FROM endpoint_agent_jobs WHERE device_id = $dev AND type = 'software_install'"));
        $this->assertStringStartsWith('ERR:', $this->installerToken([$p]), 'ticking apps is refused while deployment is off');
        $this->assertSame(409, $this->auto($p, ['scope' => 'off'])[0]);
        $this->assertSame(409, $this->param($p, 'org_key', 'zzzzzz'));
    }

    // ------------------------------------------------------------------ live-install rules, ticked apps, two-person

    public function testPolicyAppsAreDryRunsUntilLiveInstallsAreOnButATickedAppIsExplicitApproval(): void
    {
        $pol = $this->edr('Policy');
        $this->assertSame(200, $this->auto($pol, ['scope' => 'all'])[0]);
        $tick = $this->edr('Ticked');
        $this->assertSame(0, (int) $this->h->one('SELECT COUNT(*) FROM rmm_package_auto WHERE package_id = ' . $tick));
        $this->assertSame(200, $this->auto($tick, ['scope' => 'off', 'install_order' => 5])[0], 'an order can be set before the policy is on');
        $plain = $this->installerToken([$tick]);
        $this->assertStringNotContainsString('ERR:', $plain);
        $this->assertStringContainsString('Installer Apps Chosen', json_encode($this->h->audit->records()));
        $this->assertStringContainsString('Deployer', json_encode($this->h->audit->records()), 'who ticked what is on record');
        [$dev, $tok] = $this->enrollNew('W-TICK', $plain);
        $names = array_column($this->apps($dev), null, 'name');
        $this->assertSame('chosen', $names['Ticked']['source']);
        $this->assertSame(11, $names['Ticked']['selected_by']);
        $this->assertSame('auto', $names['Policy']['source']);
        $this->pass();   // live installs are off (the default)
        $job = $this->jobOf($tok, $dev);
        $this->assertNotNull($job);
        $this->assertSame('run', $job['params']['mode'], 'the ticked app runs for real');
        $this->assertSame('Ticked', (string) $this->h->one("SELECT p.name FROM rmm_package_jobs j JOIN rmm_packages p ON p.package_id = j.package_id WHERE j.job_id = '{$job['job_id']}'"));
        $this->finish($tok, $job);
        $this->pass();
        $job2 = $this->jobOf($tok, $dev);
        $this->assertSame('dry_run', $job2['params']['mode'], 'the policy app is a dry run while software_live_install is 0');
        $this->finish($tok, $job2, 'would_install');
        $st = array_column($this->apps($dev), null, 'name');
        $this->assertSame('installed', $st['Ticked']['status']);
        $this->assertSame('skipped', $st['Policy']['status']);
        $this->assertStringContainsString('dry run', $st['Policy']['reason']);
    }

    public function testATickNeedsTheDeployAbilityAndAnExistingEnabledPackage(): void
    {
        $p = $this->edr();
        $this->assertStringStartsWith('ERR:', $this->installerToken([$p], $this->tech), 'manage without deploy cannot tick');
        $this->assertStringStartsWith('ERR:', $this->installerToken([999999]));
        $this->assertSame(200, $this->api('PATCH', ['software_packages', (string) $p], $this->admin, ['enabled' => false])[0]);
        $this->assertStringStartsWith('ERR:', $this->installerToken([$p]));
        $this->assertSame(0, (int) $this->h->one('SELECT COUNT(*) FROM rmm_installer_apps'));
    }

    public function testATwoPersonPackageStillWaitsForASecondPerson(): void
    {
        $p = $this->package('Two', true);
        $this->exe($p);
        $this->param($p, 'account_key', self::ACCT);
        $this->param($p, 'org_key', self::ORG);
        $plain = $this->installerToken([$p]);
        [$dev, $tok] = $this->enrollNew('W-2P', $plain);
        $this->pass();
        $this->assertNull($this->jobOf($tok, $dev), 'no job before the approval');
        $a = $this->apps($dev)[0];
        $this->assertSame('queued', $a['status']);
        $this->assertStringContainsString('second person', $a['reason']);
        $ap = (int) $this->h->one("SELECT approval_id FROM rmm_approvals WHERE kind = 'software' ORDER BY approval_id DESC LIMIT 1");
        $this->assertSame(11, (int) $this->h->one("SELECT requested_by FROM rmm_approvals WHERE approval_id = $ap"), 'asked in the name of the technician who ticked it');
        $this->pass();
        $this->assertSame(1, (int) $this->h->one("SELECT COUNT(*) FROM rmm_approvals WHERE kind = 'software'"), 'asked once');
        [$c] = $this->api('POST', ['approvals', (string) $ap, 'approve'], $this->deployer);
        $this->assertSame(403, $c, 'nobody approves their own');
        [$c, $j] = $this->api('POST', ['approvals', (string) $ap, 'approve'], $this->second);
        $this->assertSame(200, $c, json_encode($j));
        $job = $this->jobOf($tok, $dev);
        $this->assertNotNull($job);
        $this->finish($tok, $job);
        $this->assertSame('installed', $this->apps($dev)[0]['status']);
        // a rejection ends the wait
        [$d2, $t2] = $this->enrollNew('W-2P-B', $this->installerToken([$p]));
        $this->pass();
        $ap2 = (int) $this->h->one("SELECT approval_id FROM rmm_approvals WHERE kind = 'software' ORDER BY approval_id DESC LIMIT 1");
        $this->assertSame(200, $this->api('POST', ['approvals', (string) $ap2, 'reject'], $this->second)[0]);
        $this->assertSame('skipped', $this->apps($d2)[0]['status']);
    }

    /** rc.38 (security review RC36 M3): a device switched out of automation gets no auto-install, and an approval for one planned by automation does not queue it either. */
    public function testDeviceAutomationDisabledHoldsBackTheAutoInstallAndAnApprovalForIt(): void
    {
        $p = $this->edr();
        $this->assertSame(200, $this->auto($p, ['scope' => 'all'])[0]);
        $this->limits(['software_live_install' => 1]);
        [$dev, $tok] = $this->enrollNew('W-HELD');
        $ds = $this->h->module->deviceService();
        $this->assertTrue($ds->setAutomationDisabled($dev, true, 1));
        $r = $this->pass();
        $this->assertSame(0, $r['autoinstall_queued'] + $r['autoinstall_dry_runs'] + $r['autoinstall_approvals'], json_encode($r));
        $this->assertNull($this->jobOf($tok, $dev));
        $this->assertSame('queued', $this->apps($dev)[0]['status'], 'the plan waits');
        $this->assertTrue($ds->setAutomationDisabled($dev, false, 1));
        $this->pass();
        $job = $this->jobOf($tok, $dev);
        $this->assertNotNull($job, 're-enabled: the plan goes on');
        $this->finish($tok, $job);

        // a two-person app waiting for its second person when the switch is flipped is not queued by the approval
        $this->assertSame(200, $this->auto($p, ['scope' => 'off'])[0]);
        $two = $this->package('Two', true);
        $this->exe($two);
        $this->param($two, 'account_key', self::ACCT);
        $this->param($two, 'org_key', self::ORG);
        [$d2, $t2] = $this->enrollNew('W-HELD-2P', $this->installerToken([$two]));
        $this->pass();
        $ap = (int) $this->h->one("SELECT approval_id FROM rmm_approvals WHERE kind = 'software' ORDER BY approval_id DESC LIMIT 1");
        $this->assertTrue($ds->setAutomationDisabled($d2, true, 1));
        [$c, $j] = $this->api('POST', ['approvals', (string) $ap, 'approve'], $this->second);
        $this->assertSame(200, $c, json_encode($j));
        $this->assertNull($this->jobOf($t2, $d2), 'the approval did not queue it on a device that automation leaves alone');
        $this->assertSame('queued', $this->apps($d2)[0]['status']);
        $this->assertStringContainsString('paused', $this->apps($d2)[0]['reason']);
    }

    // ------------------------------------------------------------------ archived clients

    public function testAnArchivedClientGetsNoAppWithTheAgentAndNothingIsMadeUpFor(): void
    {
        $p = $this->edr();
        $this->assertSame(200, $this->auto($p, ['scope' => 'all'])[0]);
        $this->limits(['software_live_install' => 1]);
        [$waiting, $t1] = $this->enrollNew('W-JOB');
        $this->pass();
        $this->assertSame('installing', $this->apps($waiting)[0]['status']);
        [$planned] = $this->enrollNew('W-PLAN');
        $chosen = $this->installerToken([$p]);
        $this->h->tenancy->archiveClient($this->h->clientA);
        $this->h->module->activeSelection()->forget();   // the next request
        [$late] = $this->enrollNew('W-LATE');
        [$ticked] = $this->enrollNew('W-TICK', $chosen);
        $this->assertSame([[], []], [$this->apps($late), $this->apps($ticked)], 'no plan for a computer that enrolls now');
        $r = $this->pass();
        $this->assertSame(0, $r['autoinstall_queued'] + $r['autoinstall_dry_runs'] + $r['autoinstall_approvals'], json_encode($r));
        $this->assertSame('client_archived', $this->h->one("SELECT reason FROM endpoint_agent_jobs WHERE device_id = $waiting AND type = 'software_install'"));
        $this->assertNull($this->jobOf($t1, $waiting));
        $this->h->tenancy->unarchiveClient($this->h->clientA);
        for ($i = 0; $i < 3; ++$i) {
            $this->assertSame(0, $this->pass()['autoinstall_queued']);
        }
        foreach ([$waiting, $planned] as $d) {
            $this->assertSame(['skipped', \RivetCore\Rmm\AutoInstall\AutoInstallService::ARCHIVED], [$this->apps($d)[0]['status'], $this->apps($d)[0]['reason']]);
        }
        [$new] = $this->enrollNew('W-NEW');
        $this->assertSame(1, $this->pass()['autoinstall_queued'], 'a computer that enrolls now gets the app');
        $this->assertSame('installing', $this->apps($new)[0]['status']);
    }

    public function testAnApprovalOfAPlannedAppInstallsNothingWhileTheClientIsArchived(): void
    {
        $two = $this->package('Two', true);
        $this->exe($two);
        $this->param($two, 'account_key', self::ACCT);
        $this->param($two, 'org_key', self::ORG);
        [$d, $t] = $this->enrollNew('W-2P', $this->installerToken([$two]));
        $this->pass();
        $ap = (int) $this->h->one("SELECT approval_id FROM rmm_approvals WHERE kind = 'software' ORDER BY approval_id DESC LIMIT 1");
        $this->h->tenancy->archiveClient($this->h->clientA);
        $this->pass();
        [$c, $j] = $this->api('POST', ['approvals', (string) $ap, 'approve'], $this->second);
        $this->assertSame(200, $c, json_encode($j));
        $this->assertNull($this->jobOf($t, $d));
        $this->assertSame('skipped', $this->apps($d)[0]['status']);
        $this->h->tenancy->unarchiveClient($this->h->clientA);
        $this->pass();
        $this->assertNull($this->jobOf($t, $d));
    }

    /** A technician asked for the same app on their own: that is a decision of two people, whatever the plan of the installer waits for. */
    public function testATechniciansOwnTwoPersonInstallRunsOnAnArchivedClientThoughAPlanWaits(): void
    {
        $two = $this->package('Two', true);
        $this->exe($two);
        $this->param($two, 'account_key', self::ACCT);
        $this->param($two, 'org_key', self::ORG);
        [$d, $t] = $this->enrollNew('W-OWN', $this->installerToken([$two]));
        $this->pass();
        $plan = (int) $this->h->one('SELECT MAX(approval_id) FROM rmm_approvals');
        $this->h->tenancy->archiveClient($this->h->clientA);
        $this->pass();
        [$c, $j] = $this->api('POST', [(string) $d, 'deployments', 'run'], $this->deployer, ['package_id' => $two, 'mode' => 'run', 'confirm' => true]);
        $this->assertSame(202, $c, json_encode($j));
        $own = (int) $j['approval_id'];
        $this->assertNotSame($plan, $own);
        $this->assertSame(200, $this->api('POST', ['approvals', (string) $own, 'approve'], $this->second)[0]);
        $this->assertNotNull($this->jobOf($t, $d), 'their own install is queued');
        $this->assertStringContainsString("#$plan)", $this->apps($d)[0]['reason'], 'the plan still waits for its own approval');
        $this->assertSame(200, $this->api('POST', ['approvals', (string) $plan, 'approve'], $this->second)[0]);
        $this->assertSame(\RivetCore\Rmm\AutoInstall\AutoInstallService::ARCHIVED, $this->apps($d)[0]['reason']);
        $this->assertSame(1, (int) $this->h->one("SELECT COUNT(*) FROM endpoint_agent_jobs WHERE device_id = $d AND type = 'software_install'"));
    }

    // ------------------------------------------------------------------ authorization

    /** rc.31 review F6: a client-restricted reader does not learn other clients' ids from the policy targets or the parameter scopes. */
    public function testAClientRestrictedReaderSeesOnlyTheirOwnClientsInPoliciesAndParameterScopes(): void
    {
        $p = $this->edr();
        $a = $this->h->clientA;
        $b = $this->h->clientB;
        $this->assertSame(200, $this->auto($p, ['scope' => 'clients', 'clients' => [['client_id' => $a, 'location_id' => 0], ['client_id' => $b, 'location_id' => 0]]], $this->deployer)[0]);
        $this->assertSame(200, $this->param($p, 'org_key', 'for-a', 'client', $a, $this->admin));
        $this->assertSame(200, $this->param($p, 'org_key', 'for-b', 'client', $b, $this->admin));
        $this->assertSame(200, $this->param($p, 'org_key', 'for-loc', 'location', 777, $this->admin));
        $find = fn (array $j): array => array_values(array_filter($j['packages'], static fn (array $x): bool => $x['package_id'] === $p))[0];
        // an unrestricted reader sees everything
        $all = $find($this->api('GET', ['software_autoinstall'], $this->viewer)[1]);
        $this->assertSame([$a, $b], array_column($all['auto']['clients'], 'client_id'));
        $this->assertEqualsCanonicalizing(['client:' . $a, 'client:' . $b, 'location:777'], array_values(array_map(static fn (array $r): string => $r['scope'] . ':' . $r['scope_id'], array_filter($all['params']['set'], static fn (array $r): bool => $r['name'] === 'org_key' && $r['scope'] !== 'global'))));
        // the restricted reader sees client B only
        [$c, $j] = $this->api('GET', ['software_autoinstall'], $this->scoped);
        $this->assertSame(200, $c);
        $mine = $find($j);
        $this->assertSame([$b], array_column($mine['auto']['clients'], 'client_id'));
        $scopes = array_map(static fn (array $r): string => $r['scope'] . ':' . $r['scope_id'], $mine['params']['set']);
        $this->assertContains('client:' . $b, $scopes);
        $this->assertNotContains('client:' . $a, $scopes);
        $this->assertNotContains('location:777', $scopes, 'a location does not say which client it belongs to');
        $one = $this->api('GET', ['software_params', (string) $p], $this->scoped)[1];
        $this->assertNotContains('client:' . $a, array_map(static fn (array $r): string => $r['scope'] . ':' . $r['scope_id'], $one['set']));
    }

    public function testWhoMayDoWhat(): void
    {
        $p = $this->edr();
        $this->assertSame(403, $this->auto($p, ['scope' => 'all'], $this->tech)[0], 'manage cannot set an auto-install policy');
        $this->assertSame(403, $this->auto($p, ['scope' => 'all'], $this->viewer)[0]);
        $this->assertSame(403, $this->auto($p, ['scope' => 'all'], $this->scoped)[0], 'a client-restricted user cannot change what happens fleet-wide');
        $this->assertSame(200, $this->auto($p, ['scope' => 'all'], $this->deployer)[0]);
        $this->assertSame(403, $this->param($p, 'org_key', 'abcdef', 'global', 0, $this->viewer));
        $this->assertSame(403, $this->param($p, 'org_key', 'abcdef', 'global', 0, $this->scoped));
        $this->assertSame(403, $this->param($p, 'org_key', 'abcdef', 'global', 0, $this->tech), 'CORE-15: the package installs by itself now (policy: all), so a manage-only user cannot change what feeds its command');
        $this->assertSame(200, $this->param($p, 'org_key', 'abcdef', 'global', 0, $this->deployer));
        $this->assertSame(200, $this->param($p, 'org_key', 'bclient', 'client', $this->h->clientB, $this->scoped), 'a restricted user may set the value for their own client');
        $this->assertSame(404, $this->param($p, 'org_key', 'aclient', 'client', $this->h->clientA, $this->scoped), 'and not for another');
        $this->assertSame(200, $this->api('GET', ['software_autoinstall'], $this->viewer)[0]);
        [$dev] = $this->enrollNew('W-AUTHZ');
        $this->assertSame(404, $this->api('GET', [(string) $dev, 'autoinstall'], $this->scoped)[0], 'a device of another client is a plain 404');
        $this->assertSame(403, $this->api('GET', [(string) $dev, 'autoinstall'], new \RivetCore\Rmm\Authz\RmmPrincipal(99, 'Nobody'))[0]);
        $this->assertSame(422, $this->auto($p, ['scope' => 'everything'], $this->deployer)[0]);
        $this->assertSame(422, $this->auto($p, ['scope' => 'all', 'install_order' => 0], $this->deployer)[0]);
        $this->assertSame(422, $this->auto($p, ['scope' => 'all', 'surprise' => 1], $this->deployer)[0]);
    }

    // ------------------------------------------------------------------ hosted files

    private function upload(string $bytes, string $name = 'setup.exe'): array
    {
        $tmp = tempnam(sys_get_temp_dir(), 'ai_');
        file_put_contents($tmp, $bytes);
        try {
            $r = $this->h->module->autoInstallActions()->uploadFile($this->tech === null ? $this->admin : $this->admin, $tmp, $name);
        } finally {
            @unlink($tmp);
        }

        return [$r->http, $r->data];
    }

    /** rc.31 review F5: the upload route checks who may upload before it reads, let alone stores, one byte of the body. */
    public function testAnUploadByACallerWhoMayNotUploadIsRefusedWithoutReadingTheBody(): void
    {
        CountingStream::$read = 0;
        foreach ([[$this->viewer, 403], [$this->scoped, 403]] as [$who, $status]) {
            $stream = fopen('countingstream://body', 'rb');
            $req = new RmmRequest('POST', 'endpoint_devices', ['software_files'], [], ['x-filename' => 'setup.exe'], '127.0.0.1', 'test-agent', true, 50_000_000, $stream);
            $r = $this->h->module->autoInstallApi()->fleet($req, $who, ['software_files']);
            $this->assertSame($status, $r->status, (string) $r->body);
            $this->assertSame(0, CountingStream::$read, 'nothing was read from the request body');
        }
        $this->assertSame([], $this->h->module->hostedFiles()->files(), 'and nothing was stored');
        // a caller who may upload still gets the body read (whatever then becomes of it: here the stream is not an installer)
        $stream = fopen('countingstream://body', 'rb');
        $req = new RmmRequest('POST', 'endpoint_devices', ['software_files'], [], ['x-filename' => 'setup.exe'], '127.0.0.1', 'test-agent', true, 4096, $stream);
        $r = $this->h->module->autoInstallApi()->fleet($req, $this->admin, ['software_files']);
        $this->assertNotSame(403, $r->status, (string) $r->body);
        $this->assertGreaterThan(0, CountingStream::$read);
    }

    public function testAHostedInstallerIsServedOnlyToTheJobThatWasBuiltForIt(): void
    {
        $exe = "MZ" . random_bytes(5000);
        [$c, $f] = $this->upload($exe, '../../etc/passwd.exe');
        $this->assertSame(201, $c, json_encode($f));
        $this->assertSame(hash('sha256', $exe), $f['sha256']);
        $this->assertSame('passwd.exe', $f['filename'], 'the name is display only and cannot traverse');
        $this->assertSame(422, $this->upload('just text, not an installer ' . str_repeat('x', 2000))[0]);
        $this->assertSame(422, $this->upload('MZ')[0], 'too small');
        $p = $this->package('Hosted');
        [$c, $v] = $this->api('POST', ['software_packages', (string) $p, 'versions'], $this->admin, ['version' => '3.0', 'os' => 'windows', 'fmt' => 'exe', 'hosted_file_id' => $f['file_id'],
            'silent_args' => '/S', 'detect_kind' => 'uninstall_name', 'detect_value' => 'Hosted App']);
        $this->assertSame(201, $c, json_encode($v));
        $this->assertSame(hash('sha256', $exe), $v['sha256']);
        $this->assertSame('', $v['url']);
        $this->assertSame(422, $this->api('POST', ['software_packages', (string) $p, 'versions'], $this->admin, ['version' => '3.1', 'os' => 'windows', 'fmt' => 'exe', 'hosted_file_id' => $f['file_id'],
            'url' => 'https://' . self::HOST . '/x.exe', 'silent_args' => '/S', 'detect_kind' => 'uninstall_name', 'detect_value' => 'Hosted App'])[0], 'a hosted version has no address of its own');
        $this->assertSame(422, $this->api('POST', ['software_packages', (string) $p, 'versions'], $this->admin, ['version' => '3.2', 'os' => 'windows', 'fmt' => 'exe', 'hosted_file_id' => 99999, 'silent_args' => '/S',
            'detect_kind' => 'uninstall_name', 'detect_value' => 'X'])[0]);
        $this->assertSame(409, $this->api('DELETE', ['software_files', (string) $f['file_id']], $this->admin)[0], 'in use');
        $this->limits(['software_live_install' => 1]);
        $this->assertSame(200, $this->auto($p, ['scope' => 'all'])[0]);
        [$dev, $tok] = $this->enrollNew('W-HOST');
        $this->pass();
        $job = $this->jobOf($tok, $dev);
        $this->assertNotNull($job);
        $url = (string) $job['params']['url'];
        $this->assertMatchesRegularExpression('#^https://rmm\.example\.com/api/v1/agent_software/' . $job['job_id'] . '/[0-9a-f]{48}$#', $url);
        $secret = substr($url, -48);
        $this->assertStringNotContainsString($secret, $this->dump(), 'the secret in the address is sealed, only its hash is stored');
        $api = $this->h->module->hostedFileApi(static fn (): bool => true);
        $get = fn (array $seg, string $method = 'GET'): \RivetCore\Rmm\Http\RmmResponse => $api->handle(new RmmRequest($method, 'agent_software', $seg, [], [], '127.0.0.1', 'agent', true, null, null));
        $ok = $get([$job['job_id'], $secret]);
        $this->assertSame(200, $ok->status);
        $this->assertSame(hash('sha256', $exe), $ok->file->sha256 ?? hash_file('sha256', $ok->file->path ?? ''));
        foreach ([[$job['job_id'], str_repeat('0', 48)], [$job['job_id'], strtoupper($secret)], [$job['job_id'], '../' . substr($secret, 3)], ['../' . $job['job_id'], $secret],
            [JobUuid::other(), $secret], [$job['job_id']], [$job['job_id'], $secret, 'x']] as $seg) {
            $this->assertSame(404, $get($seg)->status, json_encode($seg));
        }
        $this->assertSame(405, $get([$job['job_id'], $secret], 'POST')->status);
        $insecure = new RmmRequest('GET', 'agent_software', [$job['job_id'], $secret], [], [], '127.0.0.1', 'agent', false, null, null);
        $strict = new \RivetCore\Rmm\Http\HostedFileApi($this->h->module->hostedFiles(), $this->h->module->settings(), static fn (): bool => true, false);
        $this->assertSame(426, $strict->handle($insecure)->status);
        $this->finish($tok, $job);
        $this->assertSame(404, $get([$job['job_id'], $secret])->status, 'the address stops working when the job is over');
        $this->assertGreaterThanOrEqual(1, $this->h->module->hostedFiles()->pruneGrants());
        $this->assertSame(0, (int) $this->h->one("SELECT COUNT(*) FROM rmm_hosted_grants WHERE job_id = '{$job['job_id']}'"));
    }

    public function testAHostedFileThatChangedOnDiskIsNeverServed(): void
    {
        [, $f] = $this->upload('MZ' . random_bytes(3000));
        $p = $this->package('Hosted2');
        $this->api('POST', ['software_packages', (string) $p, 'versions'], $this->admin, ['version' => '1', 'os' => 'windows', 'fmt' => 'exe', 'hosted_file_id' => $f['file_id'], 'silent_args' => '/S', 'detect_kind' => 'uninstall_name', 'detect_value' => 'H2']);
        $this->limits(['software_live_install' => 1]);
        $this->auto($p, ['scope' => 'all']);
        [$dev, $tok] = $this->enrollNew('W-TAMPER');
        $this->pass();
        $job = $this->jobOf($tok, $dev);
        $secret = substr((string) $job['params']['url'], -48);
        $name = (string) $this->h->one('SELECT storage_name FROM rmm_hosted_files LIMIT 1');
        $path = $this->h->binaryDir . '/hosted/hosted_' . $name . '.bin';
        $this->assertFileExists($path);
        $api = $this->h->module->hostedFileApi(static fn (): bool => true);
        $get = fn (): int => $api->handle(new RmmRequest('GET', 'agent_software', [$job['job_id'], $secret], [], [], '127.0.0.1', 'a', true, null, null))->status;
        // rc.31 review F7: an intact file is hashed once; the stat fingerprint of that verified state is kept and later requests do not re-hash it
        $this->assertSame('', (string) $this->h->one('SELECT verified_fp FROM rmm_hosted_files LIMIT 1'));
        $this->assertSame(200, $get());
        $body = $this->h->module->hostedFiles()->open($job['job_id'], $secret);
        $this->assertNotNull($body);
        $this->assertNull($body->sha256, 'CORE-DS-36: open() already verified the file, so the emitter must not hash up to 512 MiB a second time');
        $this->assertSame('', (string) $this->h->one('SELECT verified_fp FROM rmm_hosted_files LIMIT 1'), 'a file younger than two seconds is not remembered (stat times are whole seconds)');
        sleep(2);
        $this->assertSame(200, $get());
        $fp = (string) $this->h->one('SELECT verified_fp FROM rmm_hosted_files LIMIT 1');
        $this->assertSame(64, strlen($fp));
        $this->assertSame(200, $get());
        $this->assertSame($fp, (string) $this->h->one('SELECT verified_fp FROM rmm_hosted_files LIMIT 1'));
        // the same size, different bytes (ctime moves): the fingerprint no longer matches, the file is hashed again and refused
        clearstatcache();
        $size = (int) filesize($path);
        file_put_contents($path, 'MZ' . str_repeat('X', $size - 2));
        $this->assertSame(404, $get());
        $this->assertSame(404, $get(), 'and it stays refused');
    }

    public function testHostedFilesStillWorkBeforeMigration0038(): void
    {
        [, $f] = $this->upload('MZ' . random_bytes(3000));
        $this->h->q('ALTER TABLE rmm_hosted_files DROP COLUMN verified_fp');
        $p = $this->package('Hosted3');
        $this->api('POST', ['software_packages', (string) $p, 'versions'], $this->admin, ['version' => '1', 'os' => 'windows', 'fmt' => 'exe', 'hosted_file_id' => $f['file_id'], 'silent_args' => '/S', 'detect_kind' => 'uninstall_name', 'detect_value' => 'H3']);
        $this->limits(['software_live_install' => 1]);
        $this->auto($p, ['scope' => 'all']);
        [$dev, $tok] = $this->enrollNew('W-OLDSCHEMA');
        $this->pass();
        $job = $this->jobOf($tok, $dev);
        $secret = substr((string) $job['params']['url'], -48);
        $api = $this->h->module->hostedFileApi(static fn (): bool => true);
        $this->assertSame(200, $api->handle(new RmmRequest('GET', 'agent_software', [$job['job_id'], $secret], [], [], '127.0.0.1', 'a', true, null, null))->status);
    }

    // ------------------------------------------------------------------ templates

    public function testStarterTemplatesAreDataOnlyAndGoThroughTheSameChecks(): void
    {
        [$c, $j] = $this->api('GET', ['software_templates'], $this->viewer);
        $this->assertSame(200, $c);
        $keys = array_column($j['templates'], 'key');
        $this->assertContains('huntress_agent', $keys);
        $this->assertContains('comet_backup_windows', $keys);
        $this->assertContains('custom_exe', $keys);
        foreach ($j['templates'] as $t) {
            $this->assertFalse($t['verified'], $t['key'] . ' is unverified');
            $this->assertStringContainsString('UNVERIFIED', implode(' ', $t['notes']));
            $this->assertSame(0, preg_match('#https?://[a-z0-9-]+\\.[a-z]{2,}#i', json_encode($t)), 'no vendor address is hard-coded');
            if ($t['fmt'] === 'exe') {
                $this->assertNull(ArgsTemplate::validate($t['silent_args']), $t['key'] . ' passes the argument rules');
            }
        }
        $in = ['name' => 'Huntress', 'version' => '2026.1', 'url' => 'https://' . self::HOST . '/huntress/setup.exe', 'sha256' => self::SHA, 'size_bytes' => 5000, 'detect_kind' => 'uninstall_name', 'detect_value' => 'Huntress Agent'];
        $this->assertSame(404, $this->api('POST', ['software_templates', 'nope'], $this->admin, $in)[0]);
        $this->assertSame(403, $this->api('POST', ['software_templates', 'huntress_agent'], $this->viewer, $in)[0]);
        $this->assertSame(422, $this->api('POST', ['software_templates', 'huntress_agent'], $this->admin, ['sha256' => 'bad'] + $in)[0]);
        $this->assertSame(0, (int) $this->h->one("SELECT COUNT(*) FROM rmm_packages WHERE name = 'Huntress'"), 'a refused version leaves no package behind');
        [$c, $r] = $this->api('POST', ['software_templates', 'huntress_agent'], $this->admin, $in);
        $this->assertSame(201, $c, json_encode($r));
        $this->assertSame(['account_key', 'org_key'], $r['parameters_to_set']);
        $this->assertSame('/ACCT_ID={{account_key}} /ORG_KEY={{org_key}} /S', $r['version']['silent_args']);
        $this->assertSame(['account_key', 'org_key'], $this->api('GET', ['software_params', (string) $r['package_id']], $this->viewer)[1]['declared']);
        // a package that is deleted takes its policy, parameters and plans with it
        $this->assertSame(200, $this->param((int) $r['package_id'], 'org_key', 'abcdef'));
        $this->assertSame(200, $this->auto((int) $r['package_id'], ['scope' => 'all'])[0]);
        $this->assertSame(200, $this->api('DELETE', ['software_packages', (string) $r['package_id']], $this->admin)[0]);
        $this->assertSame(0, (int) $this->h->one('SELECT COUNT(*) FROM rmm_package_params') + (int) $this->h->one('SELECT COUNT(*) FROM rmm_package_auto'));
    }

    // ------------------------------------------------------------------ CORE-15: what an assigned package executes

    /** Vendor parameters fill the install command of every install of the package: changing them is a deployment for a package that installs by itself. */
    public function testVendorParametersOfAPackageThatInstallsByItselfNeedTheDeployAbility(): void
    {
        $p = $this->edr();
        $this->assertSame(200, $this->param($p, 'org_key', 'Before1234', 'global', 0, $this->tech), 'nothing installs it yet: manage is enough');
        $this->assertSame(200, $this->auto($p, ['scope' => 'all'])[0]);
        $set = fn (object $by, string $scope = 'global', int $id = 0): int => $this->api('PUT', ['software_params', (string) $p], $by, ['name' => 'org_key', 'value' => 'Attacker99', 'scope' => $scope, 'scope_id' => $id])[0];
        $clear = fn (object $by): int => $this->api('DELETE', ['software_params', (string) $p], $by, ['name' => 'org_key', 'scope' => 'global', 'scope_id' => 0])[0];
        $this->assertSame(403, $set($this->tech));
        $this->assertSame(403, $set($this->tech, 'client', $this->h->clientA));
        $this->assertSame(403, $clear($this->tech));
        $this->assertSame(200, $set($this->deployer), 'the deploy ability may');
        $this->assertSame(200, $clear($this->deployer));
        // an assignment (pinned or not) counts the same way
        $q = $this->package('Assigned EDR');
        $v = $this->exe($q);
        $this->assertSame(200, $this->param($q, 'account_key', self::ACCT, 'global', 0, $this->tech));
        $this->assertSame(201, $this->assign($q, 'global', 0, 'install', $v)[0]);
        $this->assertSame(403, $this->param($q, 'account_key', 'Attacker99', 'global', 0, $this->tech));
        // a two-person package that installs by itself cannot be re-parameterised by one person at all
        $tp = $this->package('Careful EDR', true);
        $this->exe($tp);
        $this->assertSame(202, $this->assign($tp, 'client', $this->h->clientA)[0]);
        $this->assertSame(409, $this->param($tp, 'account_key', 'Attacker99', 'global', 0, $this->deployer));
    }

    /**
     * CORE-DS-1: an app ticked on a still-usable installer (or a queued per-device plan) installs the NEWEST version, resolved at install time, so adding a version
     * or changing a vendor parameter of such a package is a deployment too.
     */
    public function testAppsTickedOnAnInstallerCountAsInstallingByThemselves(): void
    {
        $p = $this->edr('Ticked EDR');
        $body = fn (string $v): array => ['version' => $v, 'os' => 'windows', 'fmt' => 'exe', 'url' => 'https://' . self::HOST . "/edr/$v.exe", 'sha256' => self::SHA, 'size_bytes' => 4096,
            'silent_args' => self::TPL, 'detect_kind' => 'uninstall_name', 'detect_value' => 'Acme EDR'];
        $route = ['software_packages', (string) $p, 'versions'];
        $setParam = fn (object $by): int => $this->api('PUT', ['software_params', (string) $p], $by, ['name' => 'org_key', 'value' => 'Attacker99', 'scope' => 'global', 'scope_id' => 0])[0];
        $this->assertSame(201, $this->api('POST', $route, $this->tech, $body('1.1'))[0], 'nothing ticked yet: manage is enough');
        $token = $this->installerToken([$p]);
        $this->assertStringStartsNotWith('ERR:', $token);
        $tokenId = (int) $this->h->one('SELECT token_id FROM rmm_installer_apps WHERE package_id = ' . $p);
        $this->assertSame(403, $this->api('POST', $route, $this->tech, $body('99.0'))[0], 'a usable installer carries the app: manage alone cannot move what it installs');
        $this->assertSame(0, (int) $this->h->one("SELECT COUNT(*) FROM rmm_package_versions WHERE package_id = $p AND version = '99.0'"));
        $this->assertSame(403, $setParam($this->tech));
        $this->assertSame(200, $setParam($this->deployer), 'the deploy ability may');
        // a revoked, expired or used-up installer no longer installs anything
        foreach (["revoked_at = '2020-01-01 00:00:00'", "expires_at = '2020-01-01 00:00:00'", 'use_count = max_uses'] as $i => $kill) {
            $this->h->q("UPDATE endpoint_agent_enrollment_tokens SET $kill WHERE token_id = $tokenId");
            $this->assertSame(201, $this->api('POST', $route, $this->tech, $body("2.$i"))[0], $kill);
            $this->h->q("UPDATE endpoint_agent_enrollment_tokens SET revoked_at = NULL, expires_at = '2099-01-01 00:00:00', use_count = 0 WHERE token_id = $tokenId");
        }
        // a queued per-device plan (an enrolled device that is not ready yet) counts the same way
        $this->h->q("UPDATE endpoint_agent_enrollment_tokens SET revoked_at = '2020-01-01 00:00:00' WHERE token_id = $tokenId");
        $this->assertSame(201, $this->api('POST', $route, $this->tech, $body('3.0'))[0]);
        $this->h->q("INSERT INTO rmm_device_apps (device_id, package_id, client_id, source, status, planned_at, updated_at) VALUES (9001, $p, {$this->h->clientA}, 'chosen', 'queued', UTC_TIMESTAMP(), UTC_TIMESTAMP())");
        $this->assertSame(403, $this->api('POST', $route, $this->tech, $body('4.0'))[0]);
        $this->h->q('DELETE FROM rmm_device_apps WHERE device_id = 9001');
        $this->assertSame(201, $this->api('POST', $route, $this->tech, $body('4.0'))[0]);
    }

    /** CORE-DS-64: the vendor-parameter values are frozen (as a digest) in a two-person run request: changing one afterwards stops the approved run. */
    public function testAParameterChangedAfterATwoPersonRunWasAskedForIsNotApplied(): void
    {
        $p = $this->package('Careful EDR', true);
        $this->exe($p);
        $this->assertSame(200, $this->param($p, 'account_key', self::ACCT, 'global', 0, $this->tech));
        $this->assertSame(200, $this->param($p, 'org_key', self::ORG, 'global', 0, $this->tech), 'no assignment: manage may still prepare the values');
        [$dev, $tok] = $this->enrollNew('W-DS64');
        [$c, $j] = $this->api('POST', [(string) $dev, 'deployments', 'run'], $this->deployer, ['package_id' => $p, 'mode' => 'run', 'confirm' => true]);
        $this->assertSame([202, 'pending_approval'], [$c, $j['state']], json_encode($j));
        $aid = (int) $j['approval_id'];
        $this->assertSame(1, (int) $this->h->one("SELECT COUNT(*) FROM rmm_approvals WHERE approval_id = $aid AND request_json LIKE '%args_sha256%'"), 'the digest is frozen with the request');
        $this->assertStringNotContainsString(self::ORG, (string) $this->h->one("SELECT request_json FROM rmm_approvals WHERE approval_id = $aid"));
        // somebody changes where the installer will enrol, after the request and before the approval
        $this->assertSame(200, $this->param($p, 'org_key', 'Attacker99', 'global', 0, $this->tech));
        $r = $this->h->module->scriptActions()->decide($this->second, $aid, true);
        $this->assertSame([], array_values(array_filter($this->offered($tok), static fn (array $x): bool => $x['type'] === 'software_install')), 'nothing was queued: ' . $r->message);
        // an unchanged value goes through
        [$c, $j] = $this->api('POST', [(string) $dev, 'deployments', 'run'], $this->deployer, ['package_id' => $p, 'mode' => 'run', 'confirm' => true]);
        $this->assertSame(202, $c, json_encode($j));
        $this->assertTrue($this->h->module->scriptActions()->decide($this->second, (int) $j['approval_id'], true)->ok);
        $this->assertNotNull($this->jobOf($tok, $dev));
    }

    /** CORE-DS-64, fail closed: a request made while the parameters did not resolve freezes that fact; approving after they resolve is a change. */
    public function testARunRequestMadeBeforeTheParametersResolvedIsNotApprovedAfterTheyDo(): void
    {
        $p = $this->package('Unset EDR', true);
        $vid = $this->exe($p);
        $this->assertSame(200, $this->param($p, 'account_key', self::ACCT, 'global', 0, $this->tech));
        [$dev, $tok] = $this->enrollNew('W-DS64B');
        $devRow = $this->h->module->devices()->find($dev);
        $ver = $this->h->module->packageCatalog()->version($vid) ?? [];
        $this->assertSame('unresolved', $this->h->module->deployService()->argsDigest($devRow, $ver), 'org_key is not set yet');
        $ap = $this->h->module->deployApprovals()->requestRun($devRow, $ver, 'install', 11, 30);
        $aid = (int) $ap['approval_id'];
        $this->assertStringContainsString('"args_sha256":"unresolved"', (string) $this->h->one("SELECT request_json FROM rmm_approvals WHERE approval_id = $aid"));
        $this->assertSame(200, $this->param($p, 'org_key', 'Attacker99', 'global', 0, $this->tech));
        $this->h->module->scriptActions()->decide($this->second, $aid, true);
        $this->assertNull($this->jobOf($tok, $dev), 'nothing was queued');
        // a request that carries no digest at all (made before the check existed) is refused for a version with placeholders
        $ap = $this->h->module->deployApprovals()->requestRun($devRow, $ver, 'install', 11, 30);
        $aid = (int) $ap['approval_id'];
        $this->h->q("UPDATE rmm_approvals SET request_json = JSON_REMOVE(request_json, '$.args_sha256') WHERE approval_id = $aid");
        $this->h->module->scriptActions()->decide($this->second, $aid, true);
        $this->assertNull($this->jobOf($tok, $dev));
    }

    /**
     * CR4 (CORE-DS-1): a ticked app whose installer token is spent and whose row is 'installing' still follows the newest version when the job is lost or locked and the row
     * goes back to 'queued', so the gate counts it, and the retry installs the version it was approved at.
     */
    public function testAnAppThatIsInstallingKeepsTheGateAndRetriesTheVersionItWasApprovedAt(): void
    {
        $p = $this->edr('Retry EDR');
        $v1 = (int) $this->h->one("SELECT version_id FROM rmm_package_versions WHERE package_id = $p");
        $body = fn (string $v): array => ['version' => $v, 'os' => 'windows', 'fmt' => 'exe', 'url' => 'https://' . self::HOST . "/edr/$v.exe", 'sha256' => self::SHA, 'size_bytes' => 4096,
            'silent_args' => self::TPL, 'detect_kind' => 'uninstall_name', 'detect_value' => 'Acme EDR'];
        $route = ['software_packages', (string) $p, 'versions'];
        $plain = $this->installerToken([$p]);
        [$dev, $tok] = $this->enrollNew('W-RETRY', $plain);
        $this->h->q('UPDATE endpoint_agent_enrollment_tokens SET use_count = max_uses');   // a single-use installer is spent
        $this->pass();
        $job = $this->jobOf($tok, $dev);
        $this->assertNotNull($job);
        $this->assertSame('installing', $this->h->one("SELECT status FROM rmm_device_apps WHERE device_id = $dev AND package_id = $p"));
        $this->assertSame(403, $this->api('POST', $route, $this->tech, $body('99.0'))[0], 'an installing row still follows the newest version');
        $this->assertSame(0, (int) $this->h->one("SELECT COUNT(*) FROM rmm_package_versions WHERE package_id = $p AND version = '99.0'"));
        // a deploy-level user may add one; the retry must still install the version this row was approved at
        $v2 = (int) $this->api('POST', $route, $this->deployer, $body('2.0'))[1]['version_id'];
        $this->assertGreaterThan($v1, $v2);
        $this->finish($tok, $job, 'locked');   // msiexec 1618: the row goes back to queued
        $this->assertSame('queued', $this->h->one("SELECT status FROM rmm_device_apps WHERE device_id = $dev AND package_id = $p"));
        $this->h->q("UPDATE rmm_device_apps SET updated_at = DATE_SUB(UTC_TIMESTAMP(), INTERVAL 1 DAY) WHERE device_id = $dev");
        $this->h->q('UPDATE rmm_package_jobs SET idem_key = NULL');   // the hourly de-duplication of the first attempt
        $r = $this->pass();
        $retry = $this->jobOf($tok, $dev);
        $this->assertNotNull($retry, json_encode([$r, $this->h->rows("SELECT status, reason, attempts, version_id FROM rmm_device_apps WHERE device_id = $dev")]));
        $this->assertSame($v1, (int) $this->h->one("SELECT version_id FROM rmm_package_jobs WHERE job_id = '{$retry['job_id']}'"), 'the version the tick was approved at, not the newest');
    }

    /** CR14: a two-person package that is only ticked on an installer gets an error that names the way out (there is no assignment to pin). */
    public function testATwoPersonPackageThatIsOnlyTickedExplainsTheWayOut(): void
    {
        $p = $this->package('Careful ticked', true);
        $this->exe($p);
        $this->assertSame(200, $this->param($p, 'account_key', self::ACCT));
        $this->assertSame(200, $this->param($p, 'org_key', self::ORG));
        $this->assertStringNotContainsString('ERR:', $this->installerToken([$p]));
        $body = ['version' => '2.0', 'os' => 'windows', 'fmt' => 'exe', 'url' => 'https://' . self::HOST . '/edr/2.exe', 'sha256' => self::SHA, 'size_bytes' => 4096, 'silent_args' => self::TPL, 'detect_kind' => 'uninstall_name', 'detect_value' => 'x'];
        [$c, $j] = $this->api('POST', ['software_packages', (string) $p, 'versions'], $this->deployer, $body);
        $this->assertSame(409, $c);
        $this->assertStringContainsString('revoke those installers', $j['error']);
        $this->assertStringNotContainsString('Pin the assignment', $j['error']);
        [$c, $j] = $this->api('PUT', ['software_params', (string) $p], $this->deployer, ['name' => 'org_key', 'value' => 'Other12345', 'scope' => 'global', 'scope_id' => 0]);
        $this->assertSame(409, $c);
        $this->assertStringContainsString('revoke those installers', $j['error']);
    }

    /** CR15: an approval refused because a parameter changed puts the planned app back in the queue (a new request is made), instead of leaving it in 'approval' and blocking the device. */
    public function testAnApprovalRefusedForChangedParametersDoesNotStallTheDevice(): void
    {
        $a = $this->package('Two person first', true);
        $this->exe($a);
        $this->assertSame(200, $this->param($a, 'account_key', self::ACCT));
        $this->assertSame(200, $this->param($a, 'org_key', self::ORG));
        $b = $this->edr('Second app');
        $this->assertSame(200, $this->auto($a, ['scope' => 'off', 'install_order' => 10])[0]);
        $this->assertSame(200, $this->auto($b, ['scope' => 'off', 'install_order' => 20])[0]);
        $plain = $this->installerToken([$a, $b]);
        $this->assertStringNotContainsString('ERR:', $plain);
        [$dev, $tok] = $this->enrollNew('W-STALL', $plain);
        $this->pass();
        $row = $this->h->rows("SELECT status, reason FROM rmm_device_apps WHERE device_id = $dev AND package_id = $a")[0];
        $this->assertSame('approval', $row['status'], json_encode($row));
        $aid = (int) $this->h->one("SELECT approval_id FROM rmm_approvals WHERE kind = 'software' ORDER BY approval_id DESC LIMIT 1");
        $this->h->module->packageParams()->set($a, 'global', 0, 'org_key', 'Rotated12345', 11);   // a rotation after the request (through the service: the API gate refuses it for a ticked two-person package)
        $this->h->module->scriptActions()->decide($this->second, $aid, true);
        $this->assertSame('queued', $this->h->one("SELECT status FROM rmm_device_apps WHERE device_id = $dev AND package_id = $a"), 'back in the queue, not stuck in approval');
        $this->pass();   // a fresh request is made with the new digest
        $this->assertSame('approval', $this->h->one("SELECT status FROM rmm_device_apps WHERE device_id = $dev AND package_id = $a"));
        $this->assertSame(2, (int) $this->h->one("SELECT COUNT(*) FROM rmm_approvals WHERE kind = 'software'"));
    }

    /** The starter-template route adds a version to an existing package: the same gate as DeployActions::addVersion. */
    public function testAddingAVersionThroughATemplateIsGatedLikeAddingOne(): void
    {
        $p = $this->package('Tpl');
        $this->exe($p);
        $in = fn (string $v): array => ['package_id' => $p, 'version' => $v, 'url' => 'https://' . self::HOST . "/t/$v/setup.exe", 'sha256' => self::SHA, 'size_bytes' => 5000, 'detect_kind' => 'uninstall_name', 'detect_value' => 'Acme'];
        $this->assertSame(201, $this->api('POST', ['software_templates', 'custom_exe'], $this->tech, $in('1.1'))[0], 'not followed yet');
        $this->assertSame(201, $this->assign($p, 'global')[0]);
        $this->assertSame(403, $this->api('POST', ['software_templates', 'custom_exe'], $this->tech, $in('99.0'))[0]);
        $this->assertSame(0, (int) $this->h->one("SELECT COUNT(*) FROM rmm_package_versions WHERE package_id = $p AND version = '99.0'"));
        $this->assertSame(201, $this->api('POST', ['software_templates', 'custom_exe'], $this->deployer, $in('2.0'))[0]);
    }

    /** An upload is a new file with its own id: it cannot replace the installer behind a version, and only a (gated) new version can point at it. */
    public function testAnUploadCannotChangeTheInstallerBehindAnExistingVersion(): void
    {
        $exe = 'MZ' . random_bytes(5000);
        $tmp = tempnam(sys_get_temp_dir(), 'ai_');
        file_put_contents($tmp, $exe);
        $a = $this->h->module->autoInstallActions();
        $f1 = $a->uploadFile($this->admin, $tmp, 'setup.exe')->data;
        $p = $this->package('Hosted live');
        $body = static fn (string $v, int $file): array => ['version' => $v, 'os' => 'windows', 'fmt' => 'exe', 'hosted_file_id' => $file, 'silent_args' => '/S', 'detect_kind' => 'uninstall_name', 'detect_value' => 'Hosted'];
        $v1 = (int) $this->api('POST', ['software_packages', (string) $p, 'versions'], $this->admin, $body('1.0', (int) $f1['file_id']))[1]['version_id'];
        $this->assertSame(201, $this->assign($p, 'global')[0]);
        $before = $this->h->rows("SELECT * FROM rmm_package_versions WHERE version_id = $v1");
        $beforeFile = $this->h->rows("SELECT * FROM rmm_hosted_files WHERE file_id = {$f1['file_id']}");
        // a manage-only user uploads the same name with different bytes
        file_put_contents($tmp, 'MZ' . random_bytes(6000));
        $r = $a->uploadFile($this->tech, $tmp, 'setup.exe');
        @unlink($tmp);
        $this->assertSame(201, $r->http, 'an upload alone is harmless');
        $this->assertNotSame($f1['file_id'], $r->data['file_id']);
        $this->assertSame($before, $this->h->rows("SELECT * FROM rmm_package_versions WHERE version_id = $v1"), 'the version still names the old file and hash');
        $this->assertSame($beforeFile, $this->h->rows("SELECT * FROM rmm_hosted_files WHERE file_id = {$f1['file_id']}"), 'the old file row is untouched');
        $this->assertSame($f1['sha256'], $this->h->module->deployService()->paramsFor($this->h->module->devices()->find($this->linked('HOSTED-1')[0]) ?? [], $this->h->module->packageCatalog()->version($v1) ?? [], 'install', 'run', 30, JobUuid::other())['params']['sha256'], 'the job pins the original hash');
        // pointing a version at the new file is the gated step
        $this->assertSame(403, $this->api('POST', ['software_packages', (string) $p, 'versions'], $this->tech, $body('2.0', (int) $r->data['file_id']))[0]);
        $this->assertSame(409, $this->api('DELETE', ['software_files', (string) $f1['file_id']], $this->tech)[0], 'a file a version uses cannot be deleted');
    }

    // ------------------------------------------------------------------ migration

    public function testTheMigrationOnlyAddsEmptyTablesAndRunsTwice(): void
    {
        $names = array_keys(\RivetCore\Rmm\Migration\AutoInstallSchema::tables());
        $this->assertCount(8, $names);
        (new \RivetCore\Rmm\Migration\Migration0033AutoInstall())->up($this->h->db);
        foreach ($names as $n) {
            $this->assertSame(1, (int) $this->h->one("SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = '$n' AND ENGINE = 'InnoDB' AND TABLE_COLLATION = 'utf8mb4_general_ci'"), $n);
        }
        $this->assertSame(AutoInstallService::STATUSES, ['queued', 'installing', 'installed', 'failed', 'skipped']);
    }
}

/** A well-formed job id that is not any job. */
final class JobUuid
{
    public static function other(): string
    {
        return \RivetCore\Rmm\Job\JobService::uuid();
    }
}
