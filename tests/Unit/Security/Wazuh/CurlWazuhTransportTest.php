<?php

declare(strict_types=1);

namespace RivetCore\Tests\Unit\Security\Wazuh;

use PHPUnit\Framework\TestCase;
use RivetCore\Security\Wazuh\CurlWazuhTransport;
use RivetCore\Security\Wazuh\WazuhException;
use RivetCore\Security\Wazuh\WazuhRequest;
use RivetCore\Webhooks\UrlPolicy;

/**
 * The real transport against a throwaway local TLS server with a self-signed certificate (127.0.0.1 only; no Wazuh, no network).
 */
final class CurlWazuhTransportTest extends TestCase
{
    /** @var resource|null */
    private $proc = null;
    private string $dir = '';

    protected function tearDown(): void
    {
        if (is_resource($this->proc)) {
            proc_terminate($this->proc);
            proc_close($this->proc);
        }
        if ($this->dir !== '' && is_dir($this->dir)) {
            foreach (glob($this->dir . '/*') ?: [] as $f) {
                @unlink($f);
            }
            @rmdir($this->dir);
        }
    }

    /** @return array{0:int,1:string} port and certificate PEM */
    private function startServer(): array
    {
        if (!function_exists('curl_init') || trim((string) @shell_exec('command -v openssl')) === '') {
            $this->markTestSkipped('curl extension and the openssl binary are needed.');
        }
        $this->dir = sys_get_temp_dir() . '/wzt' . bin2hex(random_bytes(4));
        mkdir($this->dir, 0700);
        $cmd = 'openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost -addext subjectAltName=IP:127.0.0.1,DNS:rebind.example -keyout ' . escapeshellarg($this->dir . '/k.pem') . ' -out ' . escapeshellarg($this->dir . '/c.pem') . ' 2>&1';
        exec($cmd, $out, $rc);
        if ($rc !== 0) {
            $this->markTestSkipped('could not create a test certificate');
        }
        file_put_contents($this->dir . '/both.pem', file_get_contents($this->dir . '/c.pem') . file_get_contents($this->dir . '/k.pem'));
        $script = <<<'PHP'
$ctx = stream_context_create(['ssl' => ['local_cert' => $argv[1], 'verify_peer' => false]]);
$s = stream_socket_server('tls://127.0.0.1:0', $e, $m, STREAM_SERVER_BIND | STREAM_SERVER_LISTEN, $ctx);
echo explode(':', stream_socket_get_name($s, false))[1], "\n"; fflush(STDOUT);
$end = time() + 20;
while (time() < $end) {
    $c = @stream_socket_accept($s, 1);
    if ($c === false) { continue; }
    @fread($c, 4096);
    @fwrite($c, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
    fclose($c);
}
PHP;
        $this->proc = proc_open([PHP_BINARY, '-r', $script, $this->dir . '/both.pem'], [1 => ['pipe', 'w'], 2 => ['file', '/dev/null', 'w']], $pipes);
        $this->assertIsResource($this->proc);
        $port = (int) trim((string) fgets($pipes[1]));
        $this->assertGreaterThan(0, $port);

        return [$port, (string) file_get_contents($this->dir . '/c.pem')];
    }

    public function testAnUntrustedCertificateIsRefusedAndAPinnedCaIsAccepted(): void
    {
        [$port, $pem] = $this->startServer();
        $t = new CurlWazuhTransport(new UrlPolicy(true), 5); // allowPrivate only for this loopback test server
        try {
            $t->send(new WazuhRequest('GET', "https://127.0.0.1:$port/"));
            $this->fail('a self-signed certificate must not be trusted');
        } catch (WazuhException $e) {
            $this->assertSame(WazuhException::TLS, $e->getCode());
        }
        $r = $t->send(new WazuhRequest('GET', "https://127.0.0.1:$port/", [], null, $pem));
        $this->assertSame(200, $r->status);
        $this->assertSame('ok', $r->body);
    }

    public function testAHostNameWithATrailingDotIsConnectedToTheVettedAddressAndNoProxyIsUsed(): void
    {
        [$port, $pem] = $this->startServer();
        // the policy vets "rebind.example." as "rebind.example" and gets 127.0.0.1 for it; the name does not exist in DNS, so any lookup by curl would fail
        $policy = new UrlPolicy(true, static fn (string $host): array => $host === 'rebind.example' ? ['127.0.0.1'] : []);
        $t = new CurlWazuhTransport($policy, 5);
        $proxy = getenv('https_proxy');
        putenv('https_proxy=http://127.0.0.1:1');
        putenv('HTTPS_PROXY=http://127.0.0.1:1');
        try {
            $r = $t->send(new WazuhRequest('GET', "https://rebind.example.:$port/", [], null, $pem));
        } finally {
            putenv($proxy === false ? 'https_proxy' : 'https_proxy=' . $proxy);
            putenv('HTTPS_PROXY');
        }
        $this->assertSame(200, $r->status);
        $this->assertSame('ok', $r->body);
    }

    public function testPlainHttpAndInternalAddressesAreRefusedByDefault(): void
    {
        if (!function_exists('curl_init')) {
            $this->markTestSkipped('curl extension needed');
        }
        $t = new CurlWazuhTransport();
        foreach (['http://wazuh.example.test:55000/', 'https://127.0.0.1:55000/', 'https://169.254.169.254/', 'https://10.0.0.5:55000/', 'https://u:p@10.0.0.5/'] as $url) {
            try {
                $t->send(new WazuhRequest('GET', $url));
                $this->fail("$url must be refused");
            } catch (WazuhException $e) {
                $this->assertSame(WazuhException::REFUSED, $e->getCode(), $url);
            }
        }
    }
}
