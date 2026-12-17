<?php

declare(strict_types=1);

namespace RivetCore\Security\ClamAv;

/**
 * What to scan. Validated on construction (the job type validates again, and so does the agent).
 *
 * @api
 */
final class ScanRequest
{
    /** @var list<string> */
    public readonly array $paths;

    /** @param list<string> $paths absolute, clean paths */
    public function __construct(array $paths, public readonly bool $recursive = true, public readonly int $maxFindings = ClamAvProtocol::FINDINGS_DEFAULT, public readonly int $maxMinutes = ClamAvProtocol::MINUTES_DEFAULT)
    {
        $params = $this->toParamsFor($paths);
        [, $err] = ClamAvJobTypes::scan($params);
        if ($err !== null) {
            throw new \InvalidArgumentException($err);
        }
        $this->paths = $paths;
    }

    /** Paths in the one-per-line form of the schedule table. */
    public static function fromLines(string $lines, bool $recursive = true, int $maxFindings = ClamAvProtocol::FINDINGS_DEFAULT, int $maxMinutes = ClamAvProtocol::MINUTES_DEFAULT): self
    {
        return new self(explode("\n", $lines), $recursive, $maxFindings, $maxMinutes);
    }

    /** @return array<string,mixed> the `clamav_scan` job parameters */
    public function toParams(): array
    {
        return $this->toParamsFor($this->paths);
    }

    /**
     * @param list<string> $paths
     * @return array<string,mixed>
     */
    private function toParamsFor(array $paths): array
    {
        return ['paths' => implode("\n", $paths), 'recursive' => $this->recursive, 'max_findings' => $this->maxFindings, 'max_minutes' => $this->maxMinutes];
    }
}
