<?php

declare(strict_types=1);

namespace RivetCore\Tests\Unit\Security;

use PHPUnit\Framework\TestCase;
use RivetCore\Contracts\AccessDenied;
use RivetCore\Rmm\Support\Sql;
use RivetCore\Security\FindingStatus;
use RivetCore\Security\SecurityAbility;
use RivetCore\Security\SecurityAccess;
use RivetCore\Security\SecurityAudit;
use RivetCore\Security\SecurityFindingStore;
use RivetCore\Security\SecuritySystemActor;
use RivetCore\Tests\Support\AllowUsersPolicy;
use RivetCore\Tests\Support\FakeDatabase;
use RivetCore\Tests\Support\FixedClock;

/** The scheduler's housekeeping actor: accepted for security.manage only, never reachable from a request. */
final class SecuritySystemActorTest extends TestCase
{
    public function testItIsAcceptedForManageOnlyWhateverThePolicySays(): void
    {
        $policy = new AllowUsersPolicy([]);   // nobody may do anything, null included
        $access = new SecurityAccess($policy);
        $access->require(SecuritySystemActor::instance(), SecurityAbility::MANAGE, 3);
        $this->assertSame([], $policy->asked, 'the policy is not asked about the system actor');
        foreach ([SecurityAbility::VIEW, SecurityAbility::CONFIG_EDIT, SecurityAbility::CONFIG_APPROVE, SecurityAbility::CONFIG_DEPLOY, SecurityAbility::WAZUH_MANAGER_EDIT, 'something.else'] as $ability) {
            try {
                $access->require(SecuritySystemActor::instance(), $ability, 3);
                $this->fail("$ability was allowed to the system actor");
            } catch (AccessDenied) {
                $this->addToAssertionCount(1);
            }
        }
        // a null user is still the policy's decision, and still refused
        $this->expectException(AccessDenied::class);
        $access->require(null, SecurityAbility::MANAGE, 3);
    }

    public function testItIsASingletonThatCannotBeBuiltCopiedOrRevivedFromData(): void
    {
        $this->assertSame(SecuritySystemActor::instance(), SecuritySystemActor::instance());
        $c = new \ReflectionClass(SecuritySystemActor::class);
        $this->assertTrue($c->getConstructor()?->isPrivate());
        $this->assertTrue($c->getMethod('__clone')->isPrivate());
        $this->assertFalse($c->isCloneable());
        foreach ([static fn () => serialize(SecuritySystemActor::instance()), static fn () => unserialize(sprintf('O:%d:"%s":0:{}', strlen(SecuritySystemActor::class), SecuritySystemActor::class)), static fn () => unserialize('i:0;')] as $i => $f) {
            try {
                $r = $f();
                $this->assertFalse($r instanceof SecuritySystemActor && $i === 1, 'unserialize built an actor');
                $this->assertNotSame(SecuritySystemActor::instance(), $r);
            } catch (\LogicException) {
                $this->addToAssertionCount(1);
            }
        }
    }

    public function testTheFindingStoreResolvesAsTheSystemWithoutAUserAndAnyOtherStoreMethodRefusesIt(): void
    {
        $db = new FakeDatabase();
        $f = new SecurityFindingStore(new Sql($db, new FixedClock()), new SecurityAudit(), new AllowUsersPolicy([7 => true]));
        $db->rows = [['status' => 'open']];
        $this->assertTrue($f->setStatus(SecuritySystemActor::instance(), 3, 11, FindingStatus::Resolved));
        $update = array_values(array_filter($db->calls, static fn ($c): bool => str_contains((string) json_encode($c), 'UPDATE security_finding')));
        $this->assertCount(1, $update);
        $this->assertStringContainsString('null', (string) json_encode($update[0]), 'status_by is NULL: no user did it');
        // a null actor is still the policy's decision
        $this->expectException(AccessDenied::class);
        $f->setStatus(null, 3, 11, FindingStatus::Resolved);
    }

    public function testNoHttpRouteCanPresentIt(): void
    {
        $root = dirname(__DIR__, 3) . '/src';
        $mentions = [];
        $it = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($root, \FilesystemIterator::SKIP_DOTS));
        foreach ($it as $file) {
            if ($file->isFile() && $file->getExtension() === 'php' && str_contains((string) file_get_contents($file->getPathname()), 'SecuritySystemActor')) {
                $mentions[] = substr($file->getPathname(), strlen($root) + 1);
            }
        }
        sort($mentions);
        $this->assertSame([
            'Security/Config/ConfigAccess.php',
            'Security/SecurityAccess.php',
            'Security/SecurityFindingStore.php',
            'Security/SecurityIntegrationStore.php',
            'Security/SecuritySystemActor.php',
            'Security/Wazuh/WazuhManagement.php',
            'Security/Wazuh/WazuhScheduledSync.php',
        ], $mentions, 'a new use of the system actor must be reviewed: it is housekeeping only, never a request path');
        foreach ($mentions as $m) {
            $this->assertStringNotContainsString('Rmm/Http', $m);
        }
        // and what a route hands the stores is the caller's user id (an int taken from the authenticated principal), which cannot be that object
        foreach (glob($root . '/Rmm/Http/Security*.php') ?: [] as $f) {
            $src = (string) file_get_contents($f);
            $this->assertStringNotContainsString('SecuritySystemActor', $src, basename($f));
            $this->assertStringNotContainsString('setStatus(null', $src, basename($f));
        }
        $this->assertStringContainsString('$who->userId', (string) file_get_contents($root . '/Rmm/Http/SecurityIntegrationApi.php'));
    }
}
