<?php

declare(strict_types=1);

/*
 * Runs the job sweep of one device on its own connection, as a poll does (JobsTest). argv: device id. Prints the number of jobs changed, or the error code of the
 * database. Needs the RIVETCORE_TEST_DB_* environment (a scratch database).
 */

require __DIR__ . '/../../vendor/autoload.php';

use RivetCore\Rmm\Job\JobService;
use RivetCore\Rmm\Job\JobTypeRegistry;
use RivetCore\Rmm\Settings\RmmSettings;
use RivetCore\Rmm\Support\Sql;
use RivetCore\Support\SystemClock;
use RivetCore\Testing\InMemoryRmmBridge;
use RivetCore\Testing\InMemorySecretBox;
use RivetCore\Tests\Support\MysqliDatabase;
use RivetCore\Tests\Support\ScratchDb;

$m = ScratchDb::connect();
if ($m === null || !str_contains((string) getenv('RIVETCORE_TEST_DB_NAME'), 'scratch')) {
    exit(2);
}
$sql = new Sql(new MysqliDatabase($m), new SystemClock());
try {
    echo (new JobService($sql, new RmmSettings($sql, new InMemorySecretBox(str_repeat('k', SODIUM_CRYPTO_SECRETBOX_KEYBYTES)), new InMemoryRmmBridge()), JobTypeRegistry::withDefaults()))->sweep((int) ($argv[1] ?? 0));
} catch (\Throwable $e) {
    echo 'error ' . $e->getCode();
}
