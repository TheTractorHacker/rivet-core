<?php

declare(strict_types=1);

namespace RivetCore\Documents;

/**
 * Renders the PUBLISHED version of a stored template. Reusable sections (`{{> key}}`) are other stored templates with that key
 * (a client-scoped one wins over the organisation-wide one), also taken at their published version. Drafts and archived versions
 * are never rendered here, so an unfinished edit cannot reach a customer.
 *
 * @api
 */
final class TemplateRenderer
{
    private const MAX_PARTIALS = 50;

    public function __construct(private DocumentTemplateStoreInterface $store)
    {
    }

    /**
     * @param array<string,mixed> $context
     * @param int $clientId the client scope to look the template (and its sections) up in; the organisation-wide template is the fallback
     * @throws \InvalidArgumentException when there is no published template with that key
     * @throws MergeException when the template is invalid or breaks a limit
     */
    public function render(string $key, array $context, int $clientId = 0, ?MergeOptions $options = null): RenderedDocument
    {
        $found = $this->published($key, $clientId);
        if ($found === null) {
            throw new \InvalidArgumentException('No published template "' . $key . '".');
        }
        [$template, $version] = $found;
        $base = $options ?? new MergeOptions();

        $partials = [];
        $used = [];
        $queue = [[$version->body, 0]];
        while ($queue !== []) {
            [$source, $depth] = array_shift($queue);
            foreach (Merge::partialKeys($source, $base) as $pk) {
                if (isset($partials[$pk]) || $depth + 1 > $base->maxPartialDepth) {
                    continue;
                }
                if (count($partials) >= self::MAX_PARTIALS) {
                    throw new MergeException('The template uses more than ' . self::MAX_PARTIALS . ' reusable sections.');
                }
                $p = $this->published($pk, $clientId);
                if ($p === null) {
                    continue; // Merge reports it as an unknown partial
                }
                $partials[$pk] = $p[1]->body;
                $used[] = ['key' => $pk, 'version_id' => $p[1]->id, 'version_no' => $p[1]->versionNo, 'content_hash' => $p[1]->contentHash];
                $queue[] = [$p[1]->body, $depth + 1];
            }
        }

        $options = new MergeOptions(
            escapeHtml: $base->escapeHtml,
            partials: $partials + $base->partials,
            missingMarker: $base->missingMarker,
            maxTemplateBytes: $base->maxTemplateBytes,
            maxOutputBytes: $base->maxOutputBytes,
            maxTags: $base->maxTags,
            maxSteps: $base->maxSteps,
            maxPartialDepth: $base->maxPartialDepth,
            maxBlockDepth: $base->maxBlockDepth,
            maxIterations: $base->maxIterations,
        );
        $result = Merge::render($version->body, $context, $options);

        $required = $version->meta['required_fields'] ?? [];
        $missingRequired = [];
        if (is_array($required)) {
            foreach ($required as $path) {
                if (is_string($path) && !self::filled($context, $path)) {
                    $missingRequired[] = $path;
                }
            }
        }

        return new RenderedDocument($result->output, $result->missing, $missingRequired, $template->id, $version->id, $version->versionNo, $version->contentHash, $used);
    }

    /**
     * Fetches the context from an edition's provider and renders.
     *
     * @param array<string,int|string> $refs
     * @throws \InvalidArgumentException when a referenced record does not exist or the actor may not see it
     */
    public function renderFor(string $key, MergeContextProviderInterface $provider, array $refs, ?int $actorUserId, int $clientId = 0, ?MergeOptions $options = null): RenderedDocument
    {
        $context = $provider->context($refs, $actorUserId);
        if ($context === null) {
            throw new \InvalidArgumentException('A record this document needs was not found, or you may not use it.');
        }

        return $this->render($key, $context, $clientId, $options);
    }

    /** @return array{0:DocumentTemplate,1:DocumentTemplateVersion}|null */
    private function published(string $key, int $clientId): ?array
    {
        foreach ($clientId === 0 ? [0] : [$clientId, 0] as $scope) {
            $t = $this->store->findTemplate($key, $scope);
            if ($t === null || $t->isArchived()) {
                continue;
            }
            $v = $this->store->publishedVersion($t->id);
            if ($v !== null) {
                return [$t, $v];
            }
        }

        return null;
    }

    /** @param array<string,mixed> $context */
    private static function filled(array $context, string $path): bool
    {
        $cur = $context;
        foreach (explode('.', $path) as $seg) {
            if (!is_array($cur) || !array_key_exists($seg, $cur)) {
                return false;
            }
            $cur = $cur[$seg];
        }

        return $cur !== null && $cur !== '' && $cur !== [];
    }
}
