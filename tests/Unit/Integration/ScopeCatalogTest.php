<?php

declare(strict_types=1);

namespace RivetCore\Tests\Unit\Integration;

use PHPUnit\Framework\TestCase;
use RivetCore\Integration\ScopeCatalog;

final class ScopeCatalogTest extends TestCase
{
    private function catalog(): ScopeCatalog
    {
        return new ScopeCatalog(
            ['tickets' => 'Tickets', 'assets' => 'Assets', 'worksheets' => 'Worksheets', 'clients' => 'Clients'],
            ['credentials', 'me'],
            ['module_support' => ['tickets', 'worksheets'], 'module_assets' => ['assets'], 'module_credential' => []],
            ['tickets' => 'tickets', 'assets' => 'assets', 'clients' => 'clients', 'worksheets' => 'worksheets', 'credentials' => 'clients'],
            ['tickets/charges' => 'worksheets'],
        );
    }

    public function testAllScopesAreResourceTimesAction(): void
    {
        $this->assertCount(12, $this->catalog()->all());
        $this->assertTrue($this->catalog()->isApiScope('api:assets:delete'));
        $this->assertFalse($this->catalog()->isApiScope('api:billing:read'));
        $this->assertFalse($this->catalog()->isApiScope('api:*:read'));
    }

    public function testActionForMethod(): void
    {
        $this->assertSame('read', ScopeCatalog::actionForMethod('head'));
        $this->assertSame('write', ScopeCatalog::actionForMethod('PATCH'));
        $this->assertSame('delete', ScopeCatalog::actionForMethod('DELETE'));
        $this->assertNull(ScopeCatalog::actionForMethod('TRACE'));
    }

    public function testDeniedRouteBeatsRouteMap(): void
    {
        $this->assertNull($this->catalog()->routeResource('credentials', null));
        $this->assertNull($this->catalog()->routeResource('unknown', null));
        $this->assertSame('tickets', $this->catalog()->routeResource('tickets', 'comments'));
        $this->assertSame('worksheets', $this->catalog()->routeResource('tickets', 'charges'));
    }

    public function testModuleAllows(): void
    {
        $c = $this->catalog();
        $this->assertTrue($c->moduleAllows(['api:tickets:read'], 'module_support', 1, null));
        $this->assertFalse($c->moduleAllows(['api:tickets:read'], 'module_support', 2, null));
        $this->assertTrue($c->moduleAllows(['api:worksheets:write'], 'module_support', 2, 'worksheets'));
        $this->assertFalse($c->moduleAllows(['api:tickets:read'], 'module_credential', 1, null));
        $this->assertFalse($c->moduleAllows(['api:tickets:read'], 'module_nope', 1, null));
    }

    public function testFromLegacy(): void
    {
        $c = $this->catalog();
        $this->assertCount(4, $c->fromLegacy('read', true));
        $this->assertCount(8, $c->fromLegacy('write', false));
        $this->assertCount(12, $c->fromLegacy('write', true));
        $this->assertSame([], $c->fromLegacy('admin', true));
    }

    public function testRegistrationIsValidated(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        new ScopeCatalog(['tickets' => 'T'], routes: ['x' => 'nope']);
    }

    public function testResourceNamesAreValidated(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        new ScopeCatalog(['bad:name' => 'x']);
    }

    /** Parity with RivetIT's hardcoded ApiScopes when the sibling checkout is present (skipped in CI). */
    public function testParityWithRivetItApiScopes(): void
    {
        $file = '/var/www/mw-itflow.foleyit.com/src/Integration/ApiScopes.php';
        if (!is_file($file)) {
            $this->markTestSkipped('RivetIT checkout not present');
        }
        require_once $file;
        $it = \ITFlow\Integration\ApiScopes::class;
        $c = new ScopeCatalog($it::RESOURCES, $it::DENIED_ROUTES, $it::MODULES);
        $this->assertSame($it::all(), $c->all());
        foreach (['read', 'write'] as $p) {
            foreach ([true, false] as $d) {
                $this->assertSame($it::fromLegacy($p, $d), $c->fromLegacy($p, $d));
            }
        }
        foreach ($it::MODULES as $m => $_) {
            foreach ([1, 2, 3] as $lvl) {
                $this->assertSame($it::moduleAllows(['api:tickets:write'], $m, $lvl, 'tickets'), $c->moduleAllows(['api:tickets:write'], $m, $lvl, 'tickets'));
            }
        }
    }
}
