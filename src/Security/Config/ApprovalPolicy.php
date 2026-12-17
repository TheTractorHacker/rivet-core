<?php

declare(strict_types=1);

namespace RivetCore\Security\Config;

/**
 * Who needs a second person's approval and who may give it. Decided by the maintainer: a super admin's change needs none, a technician's needs a super admin
 * or a manager; whether approval is required and which roles approve is configurable, per layer if wanted (a stricter rule for the `client` layer than for a `device`).
 *
 * A role listed in `exempt` needs no approval, a role in `needs` does, and a role in neither needs it (fail closed: an unknown role never skips the check).
 * An author can never approve their own revision, whatever this policy says ({@see ConfigApprovalService}). With `enabled` false nothing needs approval.
 *
 * @api
 */
final class ApprovalPolicy
{
    public const ROLE_RE = '/^[a-z][a-z0-9_]{0,31}$/D';

    public const SUPER_ADMIN = 'super_admin';
    public const MANAGER = 'manager';
    public const TECHNICIAN = 'technician';

    /**
     * @param list<string> $needs roles whose changes need approval
     * @param list<string> $exempt roles whose changes need none
     * @param list<string> $approvers roles that may approve
     * @param array<string,array<string,mixed>> $layers per layer (see {@see ConfigLayer}): any of enabled, needs, exempt, approvers replacing the defaults above
     */
    public function __construct(
        public readonly bool $enabled = true,
        public readonly array $needs = [self::TECHNICIAN],
        public readonly array $exempt = [self::SUPER_ADMIN],
        public readonly array $approvers = [self::SUPER_ADMIN, self::MANAGER],
        public readonly array $layers = [],
    ) {
        foreach ([$needs, $exempt, $approvers] as $roles) {
            foreach ($roles as $r) {
                if (!is_string($r) || preg_match(self::ROLE_RE, $r) !== 1) { // @phpstan-ignore function.alreadyNarrowedType
                    throw new \InvalidArgumentException('Roles are lower-case tokens.');
                }
            }
        }
        foreach ($layers as $layer => $o) {
            if (!ConfigLayer::valid((string) $layer) || !is_array($o) || array_diff(array_keys($o), ['enabled', 'needs', 'exempt', 'approvers']) !== []) { // @phpstan-ignore function.alreadyNarrowedType
                throw new \InvalidArgumentException('A per-layer override names a layer and any of enabled, needs, exempt, approvers.');
            }
        }
    }

    public function needsApproval(string $role, string $layer = ConfigLayer::CLIENT): bool
    {
        $p = $this->forLayer($layer);
        if (!$p->enabled) {
            return false;
        }
        if (in_array($role, $p->exempt, true)) {
            return false;
        }

        return true;   // listed in `needs`, or unknown: both need it
    }

    public function mayApprove(string $role, string $layer = ConfigLayer::CLIENT): bool
    {
        return in_array($role, $this->forLayer($layer)->approvers, true);
    }

    /** The policy with the layer's overrides applied (itself when the layer has none). */
    public function forLayer(string $layer): self
    {
        $o = $this->layers[$layer] ?? null;
        if ($o === null) {
            return $this;
        }

        return new self(
            (bool) ($o['enabled'] ?? $this->enabled),
            array_values((array) ($o['needs'] ?? $this->needs)),
            array_values((array) ($o['exempt'] ?? $this->exempt)),
            array_values((array) ($o['approvers'] ?? $this->approvers)),
        );
    }

    /** @return array<string,mixed> */
    public function toArray(): array
    {
        return ['enabled' => $this->enabled, 'needs' => $this->needs, 'exempt' => $this->exempt, 'approvers' => $this->approvers, 'layers' => $this->layers];
    }

    /** @param array<string,mixed> $a */
    public static function fromArray(array $a): self
    {
        $d = new self();

        return new self(
            (bool) ($a['enabled'] ?? $d->enabled),
            array_values((array) ($a['needs'] ?? $d->needs)),
            array_values((array) ($a['exempt'] ?? $d->exempt)),
            array_values((array) ($a['approvers'] ?? $d->approvers)),
            (array) ($a['layers'] ?? []),
        );
    }
}
