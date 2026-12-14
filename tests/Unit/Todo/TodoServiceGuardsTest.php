<?php

declare(strict_types=1);

namespace RivetCore\Tests\Unit\Todo;

use PHPUnit\Framework\TestCase;
use RivetCore\Contracts\AccessDenied;
use RivetCore\Contracts\SettingsInterface;
use RivetCore\Tests\Support\AllowUsersPolicy;
use RivetCore\Tests\Support\FakeDatabase;
use RivetCore\Tests\Support\FixedClock;
use RivetCore\Todo\TodoDisabled;
use RivetCore\Todo\TodoNotFound;
use RivetCore\Todo\TodoService;

/** Guards that fire before any SQL runs, and the owner predicate on the SQL that does. */
final class TodoServiceGuardsTest extends TestCase
{
    private static function settings(mixed $v): SettingsInterface
    {
        return new class ($v) implements SettingsInterface {
            public function __construct(private mixed $v)
            {
            }

            public function get(string $key, mixed $default = null): mixed
            {
                return $key === 'core.todo.enabled' ? $this->v : $default;
            }
        };
    }

    public function testTheSwitchDefaultsOff(): void
    {
        $this->assertFalse(TodoService::isEnabled(self::settings(null)));
        $this->assertFalse(TodoService::isEnabled(self::settings('0')));
        $this->assertFalse(TodoService::isEnabled(self::settings('')));
        $this->assertTrue(TodoService::isEnabled(self::settings('1')));
        $this->assertTrue(TodoService::isEnabled(self::settings(true)));
    }

    public function testDisabledStopsEveryCallBeforeSql(): void
    {
        $db = new FakeDatabase();
        $svc = new TodoService($db, new FixedClock(), null, self::settings('0'));
        foreach ([
            fn () => $svc->add(1, 'x'),
            fn () => $svc->open(1),
            fn () => $svc->done(1),
            fn () => $svc->get(1, 1),
            fn () => $svc->complete(1, 1),
            fn () => $svc->delete(1, 1),
            fn () => $svc->clearDone(1),
            fn () => $svc->openCount(1),
            fn () => $svc->changedSince(1, new \DateTimeImmutable('2026-01-01')),
        ] as $call) {
            try {
                $call();
                $this->fail('expected TodoDisabled');
            } catch (TodoDisabled) {
                $this->addToAssertionCount(1);
            }
        }
        $this->assertSame([], $db->calls);
    }

    public function testThePolicyIsAskedForTodoUseForTheOwner(): void
    {
        $policy = new AllowUsersPolicy([7 => ['todo.use']]);
        $db = new FakeDatabase();
        $svc = new TodoService($db, new FixedClock(), null, null, $policy);
        $svc->open(7);
        $this->assertSame([[7, 'todo.use', 'todo', null]], $policy->asked);
        $this->expectException(AccessDenied::class);
        try {
            $svc->open(8);
        } finally {
            $this->assertCount(1, $db->calls, 'the denied call ran no SQL');
        }
    }

    public function testNoOwnerNoList(): void
    {
        $svc = new TodoService(new FakeDatabase(), new FixedClock());
        $this->expectException(\InvalidArgumentException::class);
        $svc->open(0);
    }

    public function testAMissingItemIsNotFound(): void
    {
        $svc = new TodoService(new FakeDatabase(), new FixedClock());
        $this->expectException(TodoNotFound::class);
        $svc->get(1, 99);
    }

    public function testEveryStatementSentCarriesTheOwnerAsABoundParameter(): void
    {
        $db = new FakeDatabase();
        $db->rows = [['id' => 5, 'owner_user_id' => 4, 'title' => 't', 'notes' => null, 'due_date' => null, 'starred' => 0, 'completed_at' => null, 'created_at' => '2026-01-02 03:04:05', 'updated_at' => '2026-01-02 03:04:05', 'deleted_at' => null]];
        $svc = new TodoService($db, new FixedClock());
        $svc->add(4, 'a');
        $svc->update(4, 5, ['title' => 'b', 'starred' => true]);
        $svc->complete(4, 5);
        $svc->reopen(4, 5);
        $svc->delete(4, 5);
        $svc->clearDone(4);
        $svc->open(4);
        $svc->done(4);
        $svc->openCount(4);
        $svc->overdueCount(4);
        $svc->changedSince(4, new \DateTimeImmutable('2026-01-01'));
        $this->assertNotEmpty($db->calls);
        foreach ($db->calls as $c) {
            $this->assertStringContainsString('owner_user_id', $c['sql']);
            $this->assertContains(4, $c['params'], 'owner bound: ' . $c['sql']);
        }
    }
}
