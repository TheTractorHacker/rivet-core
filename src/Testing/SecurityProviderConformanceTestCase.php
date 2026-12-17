<?php

declare(strict_types=1);

namespace RivetCore\Testing;

use PHPUnit\Framework\TestCase;
use RivetCore\Security\DeployStep;
use RivetCore\Security\ProviderHealth;
use RivetCore\Security\ProviderRegistry;
use RivetCore\Security\SecurityDeviceState;
use RivetCore\Security\SecurityFinding;
use RivetCore\Security\SecurityProvider;
use RivetCore\Security\UpgradeInfo;

/**
 * Conformance kit for {@see SecurityProvider}. Extend it, return the provider (built with fakes, never against a live service) and a configuration that
 * the provider accepts.
 *
 * Checks: the id is a token and stable; label and schema are well formed; validate() returns a list of strings and never throws, whatever the input;
 * render() is a string for every OS and never contains a value of a field the schema marks secret; deployPlan() is a non-empty list of steps; actions() is a
 * map of token to label; events() returns findings of this provider and this client only; discover()/version()/health() answer for an unknown device without
 * throwing; upgradeInfo() classifies versions consistently.
 *
 * @api
 */
abstract class SecurityProviderConformanceTestCase extends TestCase
{
    use UntypedValues;

    abstract protected function provider(): SecurityProvider;

    /**
     * A configuration validate() accepts. Secret fields should carry a recognisable marker (the kit checks render() does not echo it).
     *
     * @return array<string,mixed>
     */
    abstract protected function validConfig(): array;

    public function testIdentity(): void
    {
        $p = $this->provider();
        $this->assertSame(1, preg_match(ProviderRegistry::TOKEN_RE, $p->id()), 'id() must be a lower-case token');
        $this->assertSame($p->id(), $this->provider()->id(), 'id() is stable');
        $this->assertNotSame('', trim($p->label()));
    }

    public function testConfigSchemaIsWellFormed(): void
    {
        foreach ($this->provider()->configSchema() as $name => $field) {
            $this->assertIsString(self::untyped($name));
            $this->assertIsArray(self::untyped($field));
            $this->assertArrayHasKey('type', $field, "field $name needs a type");
            $this->assertIsString(self::untyped($field['type']));
            foreach (['required', 'secret'] as $flag) {
                if (isset($field[$flag])) {
                    $this->assertIsBool($field[$flag], "$name.$flag must be a bool");
                }
            }
        }
    }

    public function testValidateAcceptsTheValidConfigAndNeverThrows(): void
    {
        $p = $this->provider();
        $this->assertSame([], $p->validate($this->validConfig()));
        foreach ([[], ['x' => null], ['endpoint' => ['nested' => [1, 2]]], ['a' => str_repeat('A', 100000)], ["k\0" => "'; DROP TABLE x; --"]] as $bad) {
            $errors = $p->validate($bad);
            $this->assertIsList(self::untyped($errors));
            foreach ($errors as $e) {
                $this->assertIsString(self::untyped($e));
            }
        }
    }

    public function testRenderIsAStringAndNeverEchoesASecret(): void
    {
        $p = $this->provider();
        $config = $this->validConfig();
        $secrets = [];
        foreach ($p->configSchema() as $name => $field) {
            if (($field['secret'] ?? false) === true && isset($config[$name]) && is_string($config[$name]) && $config[$name] !== '') {
                $secrets[] = $config[$name];
            }
        }
        foreach (['windows', 'linux', 'macos'] as $os) {
            $out = $p->render($config, $os);
            $this->assertIsString(self::untyped($out));
            foreach ($secrets as $secret) {
                $this->assertStringNotContainsString($secret, $out, 'render() is a preview shown to people: it must not contain a secret field value');
            }
        }
    }

    public function testDeployPlanIsAListOfSteps(): void
    {
        $plan = $this->provider()->deployPlan(str_repeat('a', 64), $this->validConfig(), 7);
        $this->assertIsList(self::untyped($plan));
        $this->assertNotEmpty($plan);
        foreach ($plan as $step) {
            $this->assertInstanceOf(DeployStep::class, $step);
            $this->assertNotSame('', $step->action);
        }
    }

    public function testActionsAreATokenToLabelMap(): void
    {
        foreach ($this->provider()->actions() as $id => $label) {
            $this->assertSame(1, preg_match(ProviderRegistry::TOKEN_RE, (string) $id));
            $this->assertIsString(self::untyped($label));
        }
    }

    public function testEventsBelongToTheProviderAndTheClient(): void
    {
        $p = $this->provider();
        $events = $p->events(1, new \DateTimeImmutable('2000-01-01T00:00:00Z'));
        $this->assertIsList(self::untyped($events));
        foreach ($events as $f) {
            $this->assertInstanceOf(SecurityFinding::class, $f);
            $this->assertSame($p->id(), $f->provider);
            $this->assertSame(1, $f->clientId, 'events() must not return another client\'s findings');
            $this->assertNotSame('', $f->externalId);
        }
        $this->assertSame([], $p->events(1, new \DateTimeImmutable('2999-01-01T00:00:00Z')));
    }

    public function testQuestionsAboutAnUnknownDeviceDoNotThrow(): void
    {
        $p = $this->provider();
        $unknown = 2_000_000_000;
        $s = $p->discover(1, $unknown);
        if ($s !== null) {
            $this->assertInstanceOf(SecurityDeviceState::class, $s);
            $this->assertSame($p->id(), $s->provider);
        }
        $v = $p->version(1, $unknown);
        $v = self::untyped($v);
        $this->assertTrue($v === null || is_string($v));
        $this->assertInstanceOf(ProviderHealth::class, $p->health(1, $unknown));
        $this->assertInstanceOf(ProviderHealth::class, $p->health(1));
    }

    public function testUpgradeInfoClassifiesConsistently(): void
    {
        $u = $this->provider()->upgradeInfo();
        $this->assertInstanceOf(UpgradeInfo::class, $u);
        $this->assertLessThanOrEqual(0, version_compare($u->min, $u->tested), 'min must not be above tested');
        $this->assertSame('supported', $u->classify($u->tested));
        $this->assertSame('supported', $u->classify($u->min));
        $this->assertSame('untested_new', $u->classify('999.0.0'));
        $this->assertSame('unsupported_old', $u->classify('0.0.1'));
        foreach ($u->eol as $v) {
            $this->assertSame('eol', $u->classify($v));
        }
    }
}
