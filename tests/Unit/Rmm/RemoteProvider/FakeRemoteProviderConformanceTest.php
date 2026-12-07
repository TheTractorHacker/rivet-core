<?php

declare(strict_types=1);

namespace RivetCore\Tests\Unit\Rmm\RemoteProvider;

use RivetCore\Rmm\Remote\Provider\RemoteAccessProvider;
use RivetCore\Tests\Support\FakeRemoteProvider;
use RivetCore\Tests\Support\RemoteAccessProviderConformanceCase;

/** The conformance case run against the fake: proves the case itself accepts a well-behaved provider without a database. */
final class FakeRemoteProviderConformanceTest extends RemoteAccessProviderConformanceCase
{
    protected function provider(): RemoteAccessProvider
    {
        return new FakeRemoteProvider();
    }

    protected function readyDevice(): array
    {
        return ['device_id' => 1];
    }

    protected function notReadyDevice(): array
    {
        return ['device_id' => 2];
    }
}
