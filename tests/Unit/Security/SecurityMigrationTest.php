<?php

declare(strict_types=1);

namespace RivetCore\Tests\Unit\Security;

use PHPUnit\Framework\TestCase;
use RivetCore\Migration\CoreMigrations;
use RivetCore\Security\Migration\Migration0066SecurityFoundation;
use RivetCore\Tests\Support\FakeDatabase;

final class SecurityMigrationTest extends TestCase
{
    public function testItIsRegisteredAndIdsAreUnique(): void
    {
        $all = CoreMigrations::all();
        $ids = array_map(static fn ($m): string => $m->id(), $all);
        $this->assertContains('0066_security_foundation', $ids);
        $this->assertLessThan(array_search('0068_clamav', $ids, true), array_search('0066_security_foundation', $ids, true), 'later lanes come after the foundation');
        $this->assertSame($ids, array_values(array_unique($ids)));
    }

    public function testItOnlyCreatesMissingTables(): void
    {
        $db = new FakeDatabase();
        (new Migration0066SecurityFoundation())->up($db);
        (new Migration0066SecurityFoundation())->up($db);
        $this->assertCount(6, $db->calls);
        foreach ($db->calls as $c) {
            $this->assertMatchesRegularExpression('/^CREATE TABLE IF NOT EXISTS `security_(integration|finding|device_state)`/', $c['sql']);
            $this->assertStringContainsString('`client_id`', $c['sql'], 'every table is tenant-scoped');
        }
    }
}
