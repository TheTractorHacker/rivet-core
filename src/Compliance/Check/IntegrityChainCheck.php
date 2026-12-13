<?php

declare(strict_types=1);

namespace RivetCore\Compliance\Check;

use RivetCore\Audit\AuditChainResult;
use RivetCore\Compliance\CheckResult;
use RivetCore\Compliance\Profile\DataClass;
use RivetCore\Compliance\Profile\FrameworkProfile;
use RivetCore\Compliance\Profile\RequirementType;
use RivetCore\Compliance\Profile\RequirementsProviderInterface;
use RivetCore\Contracts\ClockInterface;

/**
 * Tamper evidence on audit events, RMM logs and change records (phase 3 of #92).
 *
 * Audit events are judged by the audit hash chain (ERR-04): pass an `$auditChain` closure returning {@see AuditChainResult}, normally
 * `fn () => $verifier->verify()`. The hot RMM classes (logs, change records, histories) have no integrity chain yet (sealed batches are the remaining part
 * of phase 3), so a profile that asks for tamper evidence on them gets an honest "not met", never a pass. Without the closure the audit class is
 * "not available" too, which is exactly the behaviour before this check read the chain.
 *
 * @api
 */
final class IntegrityChainCheck extends AbstractProfileCheck
{
    public function id(): string
    {
        return 'integrity_chain';
    }

    public function title(): string
    {
        return 'Logs show tampering (integrity chain)';
    }

    public function category(): string
    {
        return 'Logging and monitoring';
    }

    public function why(): string
    {
        return 'Logs are only evidence if an alteration or a deleted record can be detected afterwards.';
    }

    public function controls(): array
    {
        return ['iso27001' => ['A.8.15'], 'soc2' => ['CC7.2'], 'pci' => ['10.3.4'], 'hipaa' => ['164.312(c)(1)'], 'nist171' => ['3.3.8']];
    }

    public function requirementTypes(): array
    {
        return [RequirementType::TAMPER_EVIDENCE];
    }

    /** @param (\Closure(): AuditChainResult)|null $auditChain verifies the audit hash chain; null = the edition has not wired it */
    public function __construct(RequirementsProviderInterface $profiles, ClockInterface $clock, string $settingsPath = '', private ?\Closure $auditChain = null)
    {
        parent::__construct($profiles, $clock, $settingsPath);
    }

    protected function evaluate(FrameworkProfile $profile): CheckResult
    {
        $classes = array_values(array_unique(array_map(static fn ($r): string => (string) $r->dataClass, $profile->ofType(RequirementType::TAMPER_EVIDENCE))));
        $fix = $this->settingsPath ?: null;
        $lines = [];
        $unmet = [];      // classes that fail
        $unknown = false; // the chain could not be verified (warn)
        $metrics = ['implemented' => false];

        if ($this->auditChain === null) {   // unchanged from before phase 3: nothing is wired
            $names = array_map([DataClass::class, 'label'], $classes);

            return CheckResult::fail(
                'Not available: tamper evidence is not implemented in this release.',
                "Not met: the framework asks for tamper evidence on " . implode(', ', $names) . ".\nEvidence: no integrity chain exists for these records yet (planned as phase 3 of the customizable frameworks work).",
                $fix,
                $metrics,
            );
        }

        foreach ($classes as $class) {
            $label = DataClass::label($class);
            if ($class === DataClass::AUDIT_EVENTS && $this->auditChain !== null) {
                $metrics['implemented'] = true;
                $r = ($this->auditChain)();
                $metrics['audit_chain_status'] = $r->status;
                $metrics['audit_chained'] = $r->chained;
                $metrics['audit_first_broken_id'] = $r->firstBrokenId;
                if ($r->status === AuditChainResult::OK) {
                    $lines[] = "Met: {$label} are hash-chained and the chain verified ({$r->chained} rows" . ($r->legacyUnchained > 0 ? ", {$r->legacyUnchained} older rows pre-date the chain and are not covered" : '') . ').';
                    $lines[] = 'Caveat: someone who can rewrite the whole database can rewrite the chain too, unless the head hash is kept off the database.';
                } elseif (in_array($r->status, [AuditChainResult::EMPTY, AuditChainResult::KEY_UNAVAILABLE, AuditChainResult::KEY_MISMATCH, AuditChainResult::NOT_INSTALLED], true)) {
                    $unknown = true;
                    $lines[] = "Not met: {$label} chain could not be verified ({$r->status}).";
                    $lines[] = 'Evidence: ' . $r->reason;
                } else {
                    $unmet[] = $label;
                    $lines[] = "Not met: the {$label} chain is broken.";
                    $lines[] = 'Evidence: ' . $r->reason;
                }
                continue;
            }
            $unmet[] = $label;
            $lines[] = "Not met: the framework asks for tamper evidence on {$label}.";
            $lines[] = 'Evidence: ' . ($class === DataClass::AUDIT_EVENTS ? 'the audit chain is not wired in this edition.' : 'no integrity chain exists for these records yet (sealed batches for hot RMM data are the remaining part of phase 3).');
        }

        if ($unmet === [] && !$unknown) {
            return CheckResult::pass('Tamper evidence verified for ' . implode(', ', array_map([DataClass::class, 'label'], $classes)) . '.', self::lines($lines), $metrics);
        }
        if ($unmet === []) {
            return CheckResult::warn('Tamper evidence could not be verified.', self::lines($lines), $fix, $metrics);
        }
        $summary = $metrics['implemented'] ? 'Tamper evidence is missing or broken for ' . implode(', ', $unmet) . '.' : 'Not available: tamper evidence is not implemented in this release.';

        return CheckResult::fail($summary, self::lines($lines), $fix, $metrics);
    }
}
