<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Update;

use RivetCore\Rmm\Contracts\RmmAuditInterface;
use RivetCore\Rmm\Crypto\Signer;
use RivetCore\Rmm\Enrollment\DeviceValidator;
use RivetCore\Rmm\Policy\EffectivePolicy;
use RivetCore\Rmm\Http\RmmFileBody;
use RivetCore\Rmm\RmmProtocol;
use RivetCore\Rmm\Settings\RmmSettings;
use RivetCore\Rmm\Support\AgentOs;
use RivetCore\Rmm\Support\RmmCache;
use RivetCore\Rmm\Support\Sql;

/**
 * The agent update manifest: staged rollout by ring and percentage, min_version compatibility, never a downgrade, and a per-device
 * "skip the version that just failed" rule fed by the agent's reported update result. This is the READ side of binaries and
 * releases (what a device is offered and how a hosted package is located and verified for streaming); uploading and publishing
 * binaries is the admin side (BinaryStore).
 *
 * The manifest is signed with the instance Ed25519 key over the lowercase hex SHA-256 of the package (ASCII), so an agent that only
 * trusts the key pinned at enrollment can verify a package it downloaded from any URL.
 *
 * @api
 */
final class UpdateService
{
    /**
     * @param string|null $binaryDir where hosted binaries live (endpoint_agent_binaries.storage_name); null disables hosted downloads
     * @param bool $allowInsecureHttp tolerate an http:// service URL on loopback (test servers only, never production)
     * @param string|null $hostFallback host a legacy manual release may be served from when no service URL is configured
     */
    public function __construct(
        private readonly Sql $sql,
        private readonly RmmSettings $settings,
        private readonly RmmAuditInterface $audit,
        private readonly ?string $binaryDir = null,
        private readonly bool $allowInsecureHttp = false,
        private readonly ?string $hostFallback = null,
        private readonly ?RmmCache $cache = null,
        private readonly ?EffectivePolicy $policies = null,
    ) {
    }

    /**
     * Tell the read cache that the release list changed (Core's own writers call this; an edition that writes `endpoint_agent_releases` itself should too).
     */
    public function releasesChanged(): void
    {
        $this->cache?->invalidate(RmmCache::GROUP_RELEASES, true);
    }

    /**
     * The active releases. On a SHARED read cache (cheap to read) they are cached for `cache_fresh_s` seconds: every check-in looks them up, and they change a few times a year.
     * With no shared cache the table is read, as it always was (a database-backed cache would only swap one SELECT for another).
     * `$fresh` reads the table whatever the cache holds (the download path uses it: see {@see hostedBinaryFor()}).
     *
     * @return list<array<string,mixed>>
     */
    private function activeReleases(bool $fresh = false): array
    {
        $read = fn (): array => $this->sql->all('SELECT * FROM endpoint_agent_releases WHERE active = 1 ORDER BY release_id');
        if ($fresh || $this->cache === null || !$this->cache->shared()) {
            return $read();
        }
        $limits = $this->settings->limits();

        return $this->cache->remember(RmmCache::GROUP_RELEASES, 'active', $limits['cache_fresh_s'], $limits['cache_stale_s'], $read);
    }

    /**
     * The device row as the update rules must see it: its ring is the EFFECTIVE one, the ring a policy (`agent.ring`) gives it when one is set, else its own. The check-in
     * offer, the download, "why is it (not) offered" and the push all go through here, so they can never disagree about which releases a device may have.
     * `$policyRing` is the ring the caller already resolved (the check-in has the whole effective policy); when null the ring is resolved here, but only while the
     * `policies` sub-switch is on and policies are wired, exactly the condition the check-in applies. A device row is never changed in the database.
     *
     * @param array<string,mixed> $dev
     * @return array<string,mixed> the same row with `ring` replaced
     */
    public function withEffectiveRing(array $dev, ?string $policyRing = null): array
    {
        if ($policyRing === null && $this->policies !== null && $this->settings->featureOn('policies')) {
            $policyRing = $this->policies->ringFor($dev);
        }

        return $policyRing === null ? $dev : ['ring' => $policyRing] + $dev;
    }

    /**
     * @param array<string,mixed> $dev
     * @return array<string,mixed>|null
     */
    public function manifestFor(array $dev): ?array
    {
        $best = $this->offeredRelease($dev);
        if ($best === null) {
            return null;
        }
        $url = (string) $best['url'];
        if ($best['binary_id'] !== null) {
            // A hosted release: the URL follows the configured service URL (it is served by agent_update). No https service
            // URL means nothing safe to offer, so the device is simply not offered it.
            $hosted = $this->updateUrl((string) $best['arch'], (string) $best['version'], AgentOs::ofRow($best));
            if ($hosted === null) {
                return null;
            }
            $url = $hosted;
        }
        [$sec] = $this->settings->signingKey();

        $m = ['version' => $best['version'], 'url' => $url, 'sha256' => $best['sha256'], 'signature' => Signer::signManifest((string) $best['sha256'], $sec), 'min_version' => $best['min_version']];
        // CORE-DS-26: the offline release signature stored with the package this release serves, with the platform it is for. Never invented: a release without one is offered exactly
        // as before (an agent that has a trusted release key will then refuse it, which is the point).
        if (($sig = $this->releaseSignature($best)) !== null) {
            $m['os'] = $sig['os'];
            $m['arch'] = $sig['arch'];
            $m['release_signature'] = $sig['release_signature'];
        }

        return $m;
    }

    /**
     * CORE-DS-26: the stored release signature of the package a release row serves (hosted releases only: the signature belongs to a binary).
     *
     * @param array<string,mixed> $release a release row
     * @return array{os:string,arch:string,release_signature:string}|null
     */
    public function releaseSignature(array $release): ?array
    {
        if (($release['binary_id'] ?? null) === null) {
            return null;
        }
        try {
            $r = $this->sql->one('SELECT os, arch, release_signature FROM rmm_agent_release_sigs WHERE binary_id = ?', [(int) $release['binary_id']]);
        } catch (\Throwable) {
            return null;   // migration 0054 not applied yet
        }

        return $r === null ? null : ['os' => (string) $r['os'], 'arch' => (string) $r['arch'], 'release_signature' => (string) $r['release_signature']];
    }

    /**
     * Store the offline release signature of a stored binary (the release owner signs {@see Signer::updateManifestMessage()} with a key the server never holds). Only the format is
     * checked here (64 raw bytes, standard base64); the agent verifies it against the release keys compiled into it.
     *
     * @return string|null why not, or null when stored
     */
    public function setReleaseSignature(int $binaryId, string $signatureB64): ?string
    {
        if (($why = self::releaseSignatureProblem($signatureB64)) !== null) {
            return $why;
        }
        $b = $this->sql->one('SELECT binary_id, arch, os FROM endpoint_agent_binaries WHERE binary_id = ?', [$binaryId]);
        if ($b === null) {
            return 'That binary does not exist.';
        }
        $this->sql->run('INSERT INTO rmm_agent_release_sigs (binary_id, os, arch, release_signature, created_at) VALUES (?, ?, ?, ?, ?)
            ON DUPLICATE KEY UPDATE os = VALUES(os), arch = VALUES(arch), release_signature = VALUES(release_signature)', [$binaryId, AgentOs::ofRow($b), (string) $b['arch'], $signatureB64, $this->sql->utcNow()]);

        return null;
    }

    /**
     * CRR-11: is this the standard base64 of a 64-byte Ed25519 signature? Checked before a binary is published, so a malformed one never leaves the binary live.
     *
     * @return string|null why not, or null when it is well formed
     */
    public static function releaseSignatureProblem(string $signatureB64): ?string
    {
        $raw = base64_decode($signatureB64, true);

        return $raw === false || strlen($raw) !== 64 || base64_encode($raw) !== $signatureB64
            ? 'The release signature must be the standard base64 of a 64-byte Ed25519 signature.' : null;
    }

    /**
     * The signed release-key rollover message to relay in the check-in response (top-level `release_rollover`), or null. The server cannot create one: it only stores what the
     * release owner signed.
     *
     * @return array{kind:string,new_key:string,revoke:list<string>,seq:int,signature:string}|null
     */
    public function releaseRollover(): ?array
    {
        $chain = $this->releaseRollovers();

        return $chain === [] ? null : $chain[array_key_last($chain)];
    }

    /**
     * R3-2: the chain of rollover messages the release owner published, oldest first (at most the last 16, in the order of `seq`). An agent that missed an earlier rollover cannot apply
     * the newest one alone (it must be exactly the next sequence), so the check-in carries the whole chain as `release_rollovers` next to `release_rollover`; the agent applies the
     * ones above its own sequence, each signed by a key it trusts at that point. Stored as given; the server cannot create one. A single message stored by the first version is a chain of one.
     *
     * @return list<array{kind:string,new_key:string,revoke:list<string>,seq:int,signature:string}>
     */
    public function releaseRollovers(): array
    {
        $j = $this->settings->get()['release_rollover_json'] ?? null;
        $m = is_string($j) && $j !== '' ? json_decode($j, true) : null;
        if (!is_array($m)) {
            return [];
        }
        $list = array_is_list($m) ? $m : [$m];
        $out = [];
        foreach ($list as $one) {
            if (is_array($one) && ($one['kind'] ?? '') === 'release_key_rollover' && is_string($one['new_key'] ?? null) && is_int($one['seq'] ?? null) && is_string($one['signature'] ?? null)) {
                $out[$one['seq']] = ['kind' => 'release_key_rollover', 'new_key' => $one['new_key'], 'revoke' => self::cleanRevoke($one['revoke'] ?? []) ?? [], 'seq' => $one['seq'], 'signature' => $one['signature']];
            }
        }
        ksort($out);

        return array_values($out);
    }

    /**
     * The revoke list of a rollover message (the release owner signed it; the server only relays it): at most 16 distinct base64 Ed25519 public keys. null when it is not that.
     *
     * @return list<string>|null
     */
    private static function cleanRevoke(mixed $revoke): ?array
    {
        if (!is_array($revoke) || !array_is_list($revoke) || count($revoke) > 16) {
            return null;
        }
        foreach ($revoke as $k) {
            $raw = is_string($k) ? base64_decode($k, true) : false;
            if ($raw === false || strlen($raw) !== 32 || base64_encode($raw) !== $k) {
                return null;
            }
        }

        return $revoke;
    }

    /**
     * Add a signed release-key rollover message to the chain, or clear the whole chain with ''.
     *
     * @return string|null why not, or null when stored
     */
    public function setReleaseRollover(string $json): ?string
    {
        if ($json === '') {
            $this->settings->set(['release_rollover_json' => null]);

            return null;
        }
        $m = json_decode($json, true);
        $key = is_array($m) && is_string($m['new_key'] ?? null) ? base64_decode($m['new_key'], true) : false;
        $sig = is_array($m) && is_string($m['signature'] ?? null) ? base64_decode($m['signature'], true) : false;
        // the keys are compared by value by the agent, so they must be the canonical base64 of their bytes (R3: decode, encode, compare)
        if (!is_array($m) || ($m['kind'] ?? '') !== 'release_key_rollover' || !is_int($m['seq'] ?? null) || $m['seq'] < 1 || $key === false || strlen($key) !== 32 || base64_encode($key) !== $m['new_key'] || $sig === false || strlen($sig) !== 64 || base64_encode($sig) !== $m['signature']) {
            return 'A rollover message is {"kind":"release_key_rollover","new_key":<base64 of 32 bytes>,"revoke":[<base64 of 32 bytes>, ...],"seq":<positive integer>,"signature":<base64 of 64 bytes>}.';
        }
        $revoke = self::cleanRevoke($m['revoke'] ?? []);
        if ($revoke === null) {
            return 'revoke is a list of up to 16 base64 public keys of 32 bytes each (an empty list when nothing is revoked), and cannot name new_key.';
        }
        if (in_array($m['new_key'], $revoke, true)) {
            return 'revoke is a list of up to 16 base64 public keys of 32 bytes each (an empty list when nothing is revoked), and cannot name new_key.';
        }
        // the message joins the chain (a message with the same seq replaces the earlier one); the last 16 are kept
        $bySeq = [];
        foreach ($this->releaseRollovers() as $one) {
            $bySeq[$one['seq']] = $one;
        }
        $bySeq[$m['seq']] = ['kind' => 'release_key_rollover', 'new_key' => $m['new_key'], 'revoke' => $revoke, 'seq' => $m['seq'], 'signature' => $m['signature']];
        ksort($bySeq);
        $this->settings->set(['release_rollover_json' => (string) json_encode(array_slice(array_values($bySeq), -16), JSON_UNESCAPED_SLASHES)]);

        return null;
    }

    /**
     * The release row this device is currently offered (same rules as the manifest), or null. The rules live in one evaluator ({@see evaluate()}) that
     * {@see explainOffer()} reports on.
     *
     * @param array<string,mixed> $dev
     * @return array<string,mixed>|null
     */
    public function offeredRelease(array $dev): ?array
    {
        return self::best($this->evaluate($dev, false, false))['release'] ?? null;
    }

    /**
     * {@see offeredRelease()} with the release table read directly instead of through the shared read cache: what the download endpoint uses, so a device that was
     * just offered a release can fetch it whatever the cache of this worker holds.
     *
     * @param array<string,mixed> $dev
     * @return array<string,mixed>|null
     */
    public function offeredReleaseUncached(array $dev): ?array
    {
        return self::best($this->evaluate($dev, true, false))['release'] ?? null;
    }

    /** The checks of one release against one device, in the order they are explained (an earlier failure is the reason given). */
    private const CHECK_ORDER = ['no_build_for_os_arch', 'wrong_ring', 'not_newer', 'below_min_version', 'version_marked_failed', 'outside_rollout', 'no_https_service_url', 'no_binary_stored', 'ok'];

    /**
     * The one evaluator: every active release against this device. A release is offered when it is for the device's ring, operating system and architecture, newer than
     * the running version, reachable from it (`min_version`), not in the device's failed list and inside its rollout bucket. A release the device was FORCED to
     * (see {@see pushUpdate()}) ignores ring, rollout and the failed list, but must be hosted, have its stored binary and an https service URL.
     * `$strict` adds the two storage checks (hosted binary stored and matching, https service URL) to every release: the manifest and the download enforce them
     * later, so the plain offer leaves them out to stay exactly what it always was.
     *
     * @param array<string,mixed> $dev
     * @return list<array{release:array<string,mixed>,reason:string,bucket:int,forced:bool}>
     */
    private function evaluate(array $dev, bool $fresh, bool $strict, ?string $onlyVersion = null): array
    {
        $current = (string) $dev['agent_version'];
        $failed = $this->failedVersions($dev);
        $forcedVersion = $this->forcedVersion($dev);
        $rings = $dev['ring'] === 'pilot' ? ['pilot', 'stable'] : ['stable'];
        $os = AgentOs::forDevice($dev);
        $out = [];
        foreach ($this->activeReleases($fresh) as $r) {
            if ($onlyVersion !== null && (string) $r['version'] !== $onlyVersion) {
                continue;
            }
            $forced = $forcedVersion !== null && (string) $r['version'] === $forcedVersion && $r['binary_id'] !== null;
            $reason = 'ok';
            if (AgentOs::ofRow($r) !== $os || ($r['arch'] !== '' && $r['arch'] !== (string) $dev['arch'])) {
                $reason = 'no_build_for_os_arch';   // a release is for one operating system only (a row without the column, from before migration 0037, is a Windows release); a per-architecture (hosted) one only for that architecture
            } elseif (!$forced && !in_array($r['ring'], $rings, true)) {
                $reason = 'wrong_ring';
            } elseif (version_compare((string) $r['version'], $current, '<=')) {
                $reason = 'not_newer';   // never offer the same or an older version
            } elseif (version_compare($current, (string) $r['min_version'], '<')) {
                $reason = 'below_min_version';   // too old to jump straight to this one; an intermediate release must come first
            } elseif (!$forced && in_array($r['version'], $failed, true)) {
                $reason = 'version_marked_failed';
            } elseif (!$forced && !self::inRollout((int) $dev['device_id'], $r)) {
                $reason = 'outside_rollout';
            } elseif (($strict || $forced) && $r['binary_id'] !== null && $this->serviceBase() === null) {
                $reason = 'no_https_service_url';
            } elseif (($strict || $forced) && !$this->binaryStored($r, $os)) {
                $reason = 'no_binary_stored';
            }
            $out[] = ['release' => $r, 'reason' => $reason, 'bucket' => self::bucket((int) $dev['device_id'], (string) $r['version']), 'forced' => $forced];
        }

        return $out;
    }

    /**
     * The release to offer out of the verdicts: a forced one first, else the highest version.
     *
     * @param list<array{release:array<string,mixed>,reason:string,bucket:int,forced:bool}> $verdicts
     * @return array{release:array<string,mixed>,reason:string,bucket:int,forced:bool}|null
     */
    private static function best(array $verdicts): ?array
    {
        $best = null;
        foreach ($verdicts as $v) {
            if ($v['reason'] !== 'ok') {
                continue;
            }
            if ($best === null || ($v['forced'] && !$best['forced']) || ($v['forced'] === $best['forced'] && version_compare((string) $v['release']['version'], (string) $best['release']['version'], '>'))) {
                $best = $v;
            }
        }

        return $best;
    }

    /**
     * Whether a hosted release has its stored, active binary for this OS and the stored row still matches the release's SHA-256 (what a download needs).
     *
     * @param array<string,mixed> $r
     */
    private function binaryStored(array $r, string $os): bool
    {
        if ($r['binary_id'] === null) {
            return false;
        }
        $bin = $this->sql->one('SELECT * FROM endpoint_agent_binaries WHERE binary_id = ? AND active = 1 AND arch = ? AND version = ?', [(int) $r['binary_id'], (string) $r['arch'], (string) $r['version']]);

        return $bin !== null && AgentOs::ofRow($bin) === $os && hash_equals((string) $r['sha256'], (string) $bin['sha256']);
    }

    /** The device's 0-99 rollout bucket for a version (raising the percentage only ever adds devices). */
    public static function bucket(int $deviceId, string $version): int
    {
        return crc32($deviceId . '|' . $version) % 100;
    }

    /**
     * Why this device is, or is not, offered an agent update, in words. The same evaluator as {@see offeredRelease()}, so the answer cannot drift from what the device
     * is actually offered. `candidates` has one verdict per active release (`version`, `ring`, `os`, `arch`, `rollout_pct`, `bucket`, `offered`, `reason`, `message`);
     * the top-level `reason` is that of the candidate that got furthest (the offered one, else the one that failed latest in the check order), and `bucket` and
     * `rollout_pct` are that candidate's. Reason codes: ok, updates_feature_off, no_https_service_url, wrong_ring, no_build_for_os_arch, not_newer, below_min_version,
     * version_marked_failed, outside_rollout, no_binary_stored. A device with a forced version (`forced_version`) is flagged `forced`.
     *
     * @param array<string,mixed> $dev a device row (endpoint_agent_devices)
     * @return array{offered:bool,version:?string,reason:string,message:string,bucket:?int,rollout_pct:?int,forced_version:?string,candidates:list<array<string,mixed>>}
     */
    public function explainOffer(array $dev): array
    {
        $dev = $this->withEffectiveRing($dev);
        $forcedVersion = $this->forcedVersion($dev);
        $verdicts = $this->evaluate($dev, true, true);
        $cands = [];
        foreach ($verdicts as $v) {
            $r = $v['release'];
            $cands[] = ['version' => (string) $r['version'], 'ring' => (string) $r['ring'], 'os' => AgentOs::ofRow($r), 'arch' => (string) $r['arch'], 'rollout_pct' => (int) $r['rollout_pct'],
                'bucket' => $v['bucket'], 'offered' => $v['reason'] === 'ok', 'forced' => $v['forced'], 'reason' => $v['reason'], 'message' => self::reasonText($v['reason'], $dev, $r, $v['bucket'])];
        }
        $base = ['offered' => false, 'version' => null, 'bucket' => null, 'rollout_pct' => null, 'forced_version' => $forcedVersion, 'candidates' => $cands];
        if (!$this->settings->featureOn('updates')) {
            return ['reason' => 'updates_feature_off', 'message' => self::reasonText('updates_feature_off', $dev, [], 0)] + $base;
        }
        $top = self::best($verdicts) ?? self::furthest($verdicts);
        if ($top === null) {
            return ['reason' => 'no_build_for_os_arch', 'message' => 'No agent release is published at all.'] + $base;
        }
        $r = $top['release'];
        $ok = $top['reason'] === 'ok';

        return ['offered' => $ok, 'version' => (string) $r['version'], 'reason' => $top['reason'], 'message' => self::reasonText($top['reason'], $dev, $r, $top['bucket']),
            'bucket' => $top['bucket'], 'rollout_pct' => (int) $r['rollout_pct']] + $base;
    }

    /**
     * The verdict that got furthest through the checks (an offered one counts as furthest); the higher version breaks a tie.
     *
     * @param list<array{release:array<string,mixed>,reason:string,bucket:int,forced:bool}> $verdicts
     * @return array{release:array<string,mixed>,reason:string,bucket:int,forced:bool}|null
     */
    private static function furthest(array $verdicts): ?array
    {
        usort($verdicts, static fn (array $a, array $b): int => [array_search($b['reason'], self::CHECK_ORDER, true), $b['release']['version']] <=> [array_search($a['reason'], self::CHECK_ORDER, true), $a['release']['version']]);

        return $verdicts[0] ?? null;
    }

    /**
     * @param array<string,mixed> $dev
     * @param array<string,mixed> $r a release row (empty for the feature switch)
     */
    private static function reasonText(string $reason, array $dev, array $r, int $bucket): string
    {
        $v = (string) ($r['version'] ?? '');
        $os = AgentOs::forDevice($dev);

        return match ($reason) {
            'ok' => "Version $v is offered to this device at its next check-in.",
            'updates_feature_off' => 'Agent updates are switched off on this server, so no device is offered one.',
            'no_https_service_url' => "Version $v is hosted here, but the service URL is not an https address, so the device cannot be given a safe download link.",
            'wrong_ring' => "Version $v is in the {$r['ring']} ring; this device is in the {$dev['ring']} ring.",
            'no_build_for_os_arch' => "Version $v is not built for $os {$dev['arch']}.",
            'not_newer' => "Version $v is not newer than the running agent ({$dev['agent_version']}).",
            'below_min_version' => "Version $v needs an agent of at least {$r['min_version']}; this device runs {$dev['agent_version']}, so an intermediate release must come first.",
            'version_marked_failed' => "Version $v failed on this device before and is skipped until the failure is cleared or the update is pushed.",
            'outside_rollout' => "Version $v is rolling out to {$r['rollout_pct']}% of devices; this device is in bucket $bucket, which is not reached yet.",
            'no_binary_stored' => "Version $v has no stored, active binary for $os {$dev['arch']} that matches the release, so there is nothing to download.",
            default => $reason,
        };
    }

    /**
     * Force one active, hosted release version onto ONE device: it is offered whatever its ring or rollout bucket, and the version is cleared from the device's failed list in the
     * same write. The marker (`forced_version` in update_state_json) is dropped when the device reports that version ok or failed ({@see recordResult()}). Everything else still
     * applies: an active release for the device's OS and architecture, its stored matching binary, a version newer than the running one, `min_version`, an https service URL.
     * The caller has already decided the actor may manage the device (TechnicianActions::pushAgentUpdate()).
     *
     * @param array<string,mixed> $dev a device row
     * @param string $actor who pushed it (an audit name)
     * @return array{ok:bool,code:string,message:string}
     */
    public function pushUpdate(array $dev, string $version, string $actor = ''): array
    {
        if (!RmmProtocol::matches(RmmProtocol::AGENT_VERSION_RE, $version)) {
            return ['ok' => false, 'code' => 'invalid', 'message' => 'The version must look like 1.2.3.'];
        }
        if (!$this->settings->featureOn('updates')) {
            return ['ok' => false, 'code' => 'updates_feature_off', 'message' => self::reasonText('updates_feature_off', $dev, [], 0)];
        }
        // the same evaluator, for this one version, with the forced marker assumed (so ring, rollout and the failed list are ignored)
        $probe = $dev;
        $st = $this->state($dev);
        $st['forced_version'] = $version;
        $probe['update_state_json'] = json_encode($st);
        $verdicts = $this->evaluate($probe, true, true, $version);
        $chosen = self::best($verdicts) ?? self::furthest($verdicts);
        if ($chosen === null) {
            return ['ok' => false, 'code' => 'no_active_release', 'message' => "There is no active release $version."];
        }
        if ($chosen['reason'] !== 'ok') {
            // a legacy (non-hosted) release has no binary here to push: it is only ever offered by its ring and percentage
            $legacy = $chosen['release']['binary_id'] === null;

            return ['ok' => false, 'code' => $legacy ? 'no_binary_stored' : $chosen['reason'],
                'message' => $legacy ? "Version $version is not hosted on this server, so it cannot be pushed to one device." : self::reasonText($chosen['reason'], $dev, $chosen['release'], $chosen['bucket'])];
        }
        $failed = array_values(array_filter($this->failedVersions($dev), static fn (string $f): bool => $f !== $version));
        $st['failed_versions'] = $failed;
        $this->sql->run('UPDATE endpoint_agent_devices SET update_state_json = ? WHERE device_id = ?', [json_encode($st), $dev['device_id']]);
        $this->audit->record('Agent Update Pushed', "Device {$dev['device_id']}: agent update $version pushed" . ($actor !== '' ? " by $actor" : '') . ' (ring and rollout ignored, failure mark cleared)', (int) $dev['client_id'], (int) ($dev['asset_id'] ?? 0));

        return ['ok' => true, 'code' => 'ok', 'message' => "Version $version will be offered to this device at its next check-in."];
    }

    /**
     * @param array<string,mixed> $dev
     * @return array<string,mixed> the decoded update_state_json
     */
    private function state(array $dev): array
    {
        $st = !empty($dev['update_state_json']) ? json_decode((string) $dev['update_state_json'], true) : null;

        return is_array($st) ? $st : [];
    }

    /** @param array<string,mixed> $dev */
    private function forcedVersion(array $dev): ?string
    {
        $v = $this->state($dev)['forced_version'] ?? null;

        return is_string($v) && RmmProtocol::matches(RmmProtocol::AGENT_VERSION_RE, $v) ? $v : null;
    }

    /**
     * Deterministic per (device, version) bucket 0-99, so raising the percentage only ever adds devices.
     *
     * @param array<string,mixed> $release
     */
    public static function inRollout(int $deviceId, array $release): bool
    {
        $pct = (int) $release['rollout_pct'];
        if ($pct <= 0) {
            return false;
        }

        return $pct >= 100 || self::bucket($deviceId, (string) $release['version']) < $pct;
    }

    /**
     * @param array<string,mixed> $dev
     * @return list<string>
     */
    private function failedVersions(array $dev): array
    {
        $st = !empty($dev['update_state_json']) ? json_decode((string) $dev['update_state_json'], true) : null;
        $list = is_array($st) && is_array($st['failed_versions'] ?? null) ? $st['failed_versions'] : [];

        return array_values(array_filter($list, 'is_string'));
    }

    /**
     * The agent's own report of its last update attempt (optional check-in field "update_result":
     * {"version":"1.2.3","state":"ok|failed|rolled_back","detail":"..."}). A failed or rolled-back version is not offered to that
     * device again until an administrator clears it (or a newer release exists).
     *
     * @param array<string,mixed> $dev
     */
    public function recordResult(array $dev, mixed $res): void
    {
        if (!is_array($res) || !is_string($res['version'] ?? null) || !in_array($res['state'] ?? '', ['ok', 'failed', 'rolled_back'], true)
            || !RmmProtocol::matches(RmmProtocol::AGENT_VERSION_RE, $res['version'])) {
            return;
        }
        $st = !empty($dev['update_state_json']) ? (json_decode((string) $dev['update_state_json'], true) ?: []) : [];
        $failed = is_array($st) && is_array($st['failed_versions'] ?? null) ? $st['failed_versions'] : [];
        $detail = DeviceValidator::cleanText($res['detail'] ?? '', 300);
        // A package built for another platform says nothing about the version itself: skip-listing it would stop the device from ever taking the fixed package.
        if ($res['state'] !== 'ok' && !in_array($res['version'], $failed, true) && !self::isWrongPlatform($detail)) {
            $failed[] = $res['version'];
        }
        $old = $st;
        $st = ['failed_versions' => array_slice($failed, -20), 'last' => ['version' => $res['version'], 'state' => $res['state'],
            'detail' => $detail, 'at' => $this->sql->utcNow()]];
        // a pushed version stays pushed until the device reports THAT version (ok, or failed: then it is in the failed list as always)
        if (is_array($old) && is_string($old['forced_version'] ?? null) && $old['forced_version'] !== $res['version']) {
            $st['forced_version'] = $old['forced_version'];
        }
        $this->sql->run('UPDATE endpoint_agent_devices SET update_state_json = ? WHERE device_id = ?', [json_encode($st), $dev['device_id']]);
        if ($res['state'] !== 'ok') {
            $this->audit->record('Agent Update Failed', "Device {$dev['device_id']} reported update to {$res['version']} as {$res['state']}", (int) $dev['client_id'], (int) $dev['asset_id']);
        }
    }

    /** Whether an agent's failure text means "this file is not an executable for my platform" (an ELF refused on Windows, a PE on Linux, a wrong CPU). */
    public static function isWrongPlatform(string $detail): bool
    {
        return preg_match('/wrong platform|not a valid (ELF|PE)|MZ header|exec format|wrong (os|architecture)|machine type/i', $detail) === 1;
    }

    public function clearFailures(int $deviceId): void
    {
        $this->sql->run('UPDATE endpoint_agent_devices SET update_state_json = NULL WHERE device_id = ?', [$deviceId]);
    }

    /**
     * Forget the versions a device (or every device) skip-listed after a failed update, so the release is offered again. With a version only that version is removed
     * (the rest of the update state, `last` included, is kept); without one the whole state is cleared. `$os` limits it to devices of that operating system.
     * Called by {@see \RivetCore\Rmm\Binaries\BinaryStore::publishRelease()} for the version it publishes, and by an edition to recover devices that skip-listed a version
     * for a reason that has been fixed (`RmmAdmin::clearUpdateFailures()`).
     *
     * @param int|null $deviceId one device, or null for all
     * @return int number of devices changed
     */
    public function clearUpdateFailures(?int $deviceId = null, ?string $version = null, ?string $os = null): int
    {
        $where = 'update_state_json IS NOT NULL';
        $args = [];
        if ($deviceId !== null) {
            $where .= ' AND device_id = ?';
            $args[] = $deviceId;
        }
        if ($os !== null) {
            $where .= ' AND os = ?';
            $args[] = $os;
        }
        if ($version !== null) {
            $where .= ' AND update_state_json LIKE ?';
            $args[] = '%' . str_replace(['\\', '%', '_'], ['\\\\', '\\%', '\\_'], $version) . '%';
        }
        $changed = 0;
        foreach ($this->sql->all("SELECT device_id, update_state_json FROM endpoint_agent_devices WHERE $where", $args) as $row) {
            if ($version === null) {
                $this->sql->run('UPDATE endpoint_agent_devices SET update_state_json = NULL WHERE device_id = ?', [$row['device_id']]);
                $changed++;
                continue;
            }
            $st = json_decode((string) $row['update_state_json'], true);
            $list = is_array($st) && is_array($st['failed_versions'] ?? null) ? $st['failed_versions'] : [];
            if (!in_array($version, $list, true)) {
                continue;
            }
            $st['failed_versions'] = array_values(array_filter($list, static fn ($v): bool => $v !== $version));
            $this->sql->run('UPDATE endpoint_agent_devices SET update_state_json = ? WHERE device_id = ?', [json_encode($st), $row['device_id']]);
            $changed++;
        }

        return $changed;
    }

    /** Offer a package hosted elsewhere (legacy manual release). @return string|null error message */
    public function addRelease(string $version, string $url, string $sha256, string $minVersion, string $ring, int $pct, string $notes, int $userId, string $os = AgentOs::WINDOWS): ?string
    {
        $os = AgentOs::normalize($os);
        if ($os === null) {
            return 'The platform must be windows or linux.';
        }
        $osCols = AgentOs::supported($this->sql);
        if ($os !== AgentOs::WINDOWS && !$osCols) {
            return 'This database has not run migration 0037 (agent release platform) yet, so only Windows releases can be added.';
        }
        if (!RmmProtocol::matches(RmmProtocol::AGENT_VERSION_RE, $version) || !RmmProtocol::matches(RmmProtocol::AGENT_VERSION_RE, $minVersion)) {
            return 'Versions must look like 1.2.3.';
        }
        if (preg_match('/^[0-9a-f]{64}$/D', strtolower($sha256)) !== 1) {
            return 'sha256 must be 64 hex characters.';
        }
        $p = parse_url($url);
        if ($p === false || ($p['scheme'] ?? '') !== 'https' || empty($p['host']) || isset($p['user']) || strlen($url) > 500) {
            return 'The package URL must be an https address.';
        }
        $svc = parse_url((string) $this->settings->get()['service_url'], PHP_URL_HOST);
        $svc = is_string($svc) && $svc !== '' ? $svc : (string) $this->hostFallback;
        $svc = strtolower((string) preg_replace('/:\d+$/', '', $svc));
        if ($svc !== '' && strtolower($p['host']) !== $svc) {
            return 'The package must be served from this host (' . $svc . ').';
        }
        if (!in_array($ring, RmmProtocol::RINGS, true)) {
            return 'Unknown ring.';
        }
        $this->sql->run('INSERT INTO endpoint_agent_releases (version, url, sha256, min_version, ring, rollout_pct, notes, created_by, created_at' . ($osCols ? ', os' : '') . ') VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?' . ($osCols ? ', ?' : '') . ')
            ON DUPLICATE KEY UPDATE url = VALUES(url), sha256 = VALUES(sha256), min_version = VALUES(min_version), rollout_pct = VALUES(rollout_pct), notes = VALUES(notes), active = 1',
            array_merge([$version, $url, strtolower($sha256), $minVersion, $ring, max(0, min(100, $pct)), mb_substr($notes, 0, 500), $userId, $this->sql->utcNow()], $osCols ? [$os] : []));
        $this->audit->record('Agent Release Published', "Release $version ($os, $ring, $pct%) published by user $userId", 0, 0);
        $this->clearUpdateFailures(null, $version, $os);
        $this->releasesChanged();

        return null;
    }

    // ------------------------------------------------------------------ hosted binaries (read side)

    /** The configured service URL without a trailing slash, only when it is https (allowInsecureHttp loosens this for loopback tests). */
    public function serviceBase(): ?string
    {
        $u = trim((string) ($this->settings->get()['service_url'] ?? ''));
        $p = parse_url($u);
        if ($p === false || empty($p['host']) || isset($p['user']) || isset($p['query']) || isset($p['fragment'])) {
            return null;
        }
        $scheme = $p['scheme'] ?? '';
        $insecureOk = $this->allowInsecureHttp && $scheme === 'http' && in_array(strtolower($p['host']), ['127.0.0.1', 'localhost', '[::1]'], true);
        if ($scheme !== 'https' && !$insecureOk) {
            return null;
        }

        return rtrim($u, '/');
    }

    /** The https URL a device downloads a hosted release from. Null when no usable service URL is configured. */
    public function updateUrl(string $arch, string $version, string $os = AgentOs::WINDOWS): ?string
    {
        $base = $this->serviceBase();

        // The Windows URL is byte for byte what it always was; another OS adds `&os=` so the request names the platform it wants.
        return $base === null ? null : $base . '/api/v1/agent_update?arch=' . rawurlencode($arch) . '&version=' . rawurlencode($version) . ($os === AgentOs::WINDOWS ? '' : '&os=' . rawurlencode($os));
    }

    /**
     * The binary the installer is stamped from for an architecture.
     *
     * @return array<string,mixed>|null
     */
    public function currentBinary(string $arch, string $os = AgentOs::WINDOWS): ?array
    {
        if (!AgentOs::supported($this->sql)) {
            return $os === AgentOs::WINDOWS ? $this->sql->one('SELECT * FROM endpoint_agent_binaries WHERE arch = ? AND active = 1 AND is_current = 1 ORDER BY binary_id DESC LIMIT 1', [$arch]) : null;
        }

        return $this->sql->one('SELECT * FROM endpoint_agent_binaries WHERE arch = ? AND os = ? AND active = 1 AND is_current = 1 ORDER BY binary_id DESC LIMIT 1', [$arch, $os]);
    }

    /**
     * The hosted binary a device may download right now, or null: only the release the manifest offers THIS device, only for its own
     * architecture and operating system, and only when the stored row still matches the manifest's SHA-256. `$requestedOs` is the optional `os` the agent sent with the
     * request; it must agree with the device's stored OS or nothing is served.
     *
     * @param array<string,mixed> $dev
     * @return array<string,mixed>|null
     */
    public function hostedBinaryFor(array $dev, string $arch, string $version, mixed $requestedOs = null): ?array
    {
        $dev = $this->withEffectiveRing($dev);   // the ring the check-in offered this device by, not only its own
        $os = AgentOs::forDevice($dev);
        $asked = AgentOs::normalize($requestedOs);
        if ($asked !== null && $asked !== $os) {
            return null;   // the agent says it is not the platform the device was enrolled as: serve nothing rather than guess
        }
        // Read the releases UNCACHED: the check-in that offered this version may have seen a different cached list (a rollout change moments ago), and a device that was
        // just offered a release must be able to fetch the very release the table says it may have now.
        $rel = $this->offeredReleaseUncached($dev);
        if ($rel === null || $rel['binary_id'] === null || $rel['version'] !== $version || (string) $dev['arch'] !== $arch || AgentOs::ofRow($rel) !== $os) {
            return null;
        }
        $bin = $this->sql->one('SELECT * FROM endpoint_agent_binaries WHERE binary_id = ? AND active = 1 AND arch = ? AND version = ?', [(int) $rel['binary_id'], $arch, $version]);
        if ($bin === null || AgentOs::ofRow($bin) !== $os || !hash_equals((string) $rel['sha256'], (string) $bin['sha256'])) {
            return null;
        }

        return $bin;
    }

    /**
     * Whether the stored file of a binary row starts with the executable magic of the platform the row claims: true or false, or null when the file cannot be looked at
     * (no directory, a damaged name, a missing file). The read model shows it so an administrator sees a binary stored under the wrong platform.
     *
     * @param array<string,mixed> $row an endpoint_agent_binaries row
     */
    public function platformOk(array $row): ?bool
    {
        $name = (string) $row['storage_name'];
        if ($this->binaryDir === null || preg_match(RmmProtocol::BINARY_STORAGE_NAME_RE . 'D', $name) !== 1) {
            return null;
        }
        $path = rtrim($this->binaryDir, '/') . '/' . $name;

        return is_file($path) ? AgentOs::magicMatches($path, AgentOs::ofRow($row)) : null;
    }

    /**
     * Locate and verify a stored binary and describe it for streaming (size and SHA-256 are checked here, once).
     *
     * @param array<string,mixed> $row an endpoint_agent_binaries row
     * @param string|null $expectOs when set, the file's first bytes must be that OS's executable magic (PE `MZ` or ELF `7f 45 4c 46`); a file that disagrees is never streamed,
     *        the failure is logged and audited and the binary (with its releases) is deactivated so the administrator sees it
     * @return array{0:?RmmFileBody,1:?string} [file body, error message when it cannot be served]
     */
    public function openBinary(array $row, string $trailer = '', ?string $expectOs = null): array
    {
        $name = (string) $row['storage_name'];
        if ($this->binaryDir === null || preg_match(RmmProtocol::BINARY_STORAGE_NAME_RE . 'D', $name) !== 1) {
            return [null, 'The stored agent binary is missing or damaged.'];   // never build a path from anything else (no traversal)
        }
        $path = rtrim($this->binaryDir, '/') . '/' . $name;
        clearstatcache(true, $path);   // a long-running worker must not trust a cached size after the file was replaced
        if (!is_file($path) || (int) filesize($path) !== (int) $row['size_bytes']) {
            return [null, 'The stored agent binary is missing or damaged.'];
        }
        if (!$this->verifiedBefore($path, (string) $row['sha256']) && !hash_equals((string) $row['sha256'], (string) hash_file('sha256', $path))) {
            return [null, 'The stored agent binary failed its integrity check.'];
        }
        $this->rememberVerified($path, (string) $row['sha256']);
        if (!is_readable($path)) {
            return [null, 'The stored agent binary could not be read.'];
        }
        if ($expectOs !== null && !AgentOs::magicMatches($path, $expectOs)) {
            error_log("endpoint agent: binary #{$row['binary_id']} ({$row['version']} {$row['arch']}) is not a $expectOs executable; refusing to serve it and deactivating it");
            $this->sql->run('UPDATE endpoint_agent_binaries SET active = 0, is_current = 0 WHERE binary_id = ?', [$row['binary_id']]);
            $this->sql->run('UPDATE endpoint_agent_releases SET active = 0 WHERE binary_id = ?', [$row['binary_id']]);
            $this->releasesChanged();
            $this->audit->record('Agent Binary Invalid', "Stored agent binary #{$row['binary_id']} ({$row['version']} {$row['arch']}) is not a $expectOs executable (wrong platform); it was deactivated and not served", 0, 0);

            return [null, 'The stored agent binary is not an executable for this platform (wrong platform).'];
        }

        return [new RmmFileBody($path, (int) $row['size_bytes'], $trailer === '' ? null : $trailer), null];
    }

    /** @var array<string,string> path => "sha256|stat fingerprint" of a file that was hashed and found intact, in this worker (CORE-DS-72) */
    private static array $verified = [];

    /** CORE-DS-72: the stat fingerprint (inode, size, mtime, ctime) of a file that was hashed and found intact; any change to the file changes it. */
    private static function fingerprint(string $path): string
    {
        $st = @stat($path);

        return $st === false ? '' : implode(':', [$st['ino'], $st['size'], $st['mtime'], $st['ctime']]);
    }

    private function verifiedBefore(string $path, string $sha256): bool
    {
        $fp = self::fingerprint($path);

        return $fp !== '' && (self::$verified[$path] ?? null) === $sha256 . '|' . $fp;
    }

    private function rememberVerified(string $path, string $sha256): void
    {
        $st = @stat($path);
        // only a file at least two seconds old is remembered: stat times have a one second resolution, so a change in the same second as the check could keep the fingerprint
        if ($st === false || time() - max((int) $st['mtime'], (int) $st['ctime']) < 2) {
            return;
        }
        if (count(self::$verified) > 64) {
            self::$verified = [];
        }
        self::$verified[$path] = $sha256 . '|' . self::fingerprint($path);
    }
}
