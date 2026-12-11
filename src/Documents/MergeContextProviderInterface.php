<?php

declare(strict_types=1);

namespace RivetCore\Documents;

/**
 * What an edition supplies so a document can be filled in from records the platform already has (client, site, asset,
 * project, quote, ...). Core never reads edition tables; it calls this and merges the answer with {@see Merge}.
 *
 * The context is PLAIN DATA keyed by scope name:
 *
 *   ['client' => ['name' => 'Acme', 'address' => '...'], 'project' => ['name' => 'Office move', 'lines' => [[...], [...]]]]
 *
 * Rules an implementation must keep (checked by {@see \RivetCore\Testing\MergeContextProviderConformanceTestCase}):
 *  - only scalars, null and nested arrays (JSON-encodable); no objects, closures or resources;
 *  - NO SECRETS: never a password, token, API key, private key or credential value anywhere in the tree. A document that
 *    must point at a secret carries a reference the reader's own permissions resolve, never the value;
 *  - only scopes listed by {@see scopes()} appear as top-level keys;
 *  - authorization is the edition's: if the actor may not see a referenced record the answer is null, exactly as when the
 *    record does not exist (no hint which one it was);
 *  - deterministic: the same references and data give the same array, in the same order.
 *
 * @api
 */
interface MergeContextProviderInterface
{
    /**
     * Top-level scope names this provider can fill: lowercase letters, digits and underscores, starting with a letter,
     * unique, at least one.
     *
     * @return list<string>
     */
    public function scopes(): array;

    /**
     * @param array<string,int|string> $refs record ids by scope, e.g. ['client' => 7, 'project' => 12]; a scope the provider
     *        does not know is ignored
     * @param int|null $actorUserId the person the document is being made for, so the edition can apply its own access rules;
     *        null means "no user" (a system job) and is treated as the edition sees fit, but never as "everything"
     * @return array<string,mixed>|null the context, or null when a referenced record does not exist or the actor may not see it.
     *         With no refs at all: an empty array.
     */
    public function context(array $refs, ?int $actorUserId): ?array;
}
