<?php

declare(strict_types=1);

namespace RivetCore\Integration;

/**
 * The scopes that let an integration client call an edition's general REST API, with the resource list supplied by the edition.
 *
 * One scope per resource and action: api:<resource>:read | write | delete. No wildcard and no implication between them
 * (write does not include read, delete does not include write): a client holds exactly the strings it was granted.
 * Action by HTTP method: GET/HEAD -> read; POST/PUT/PATCH -> write; DELETE -> delete; anything else is not served.
 *
 * Immutable: build one with the edition's resources, denied routes, module map and route map, then share it.
 *
 * @api
 */
final class ScopeCatalog
{
    public const ACTIONS = ['read', 'write', 'delete'];

    /**
     * @param array<string,string>       $resources    resource => label shown on the API keys page
     * @param list<string>               $deniedRoutes routes no integration client may use whatever it holds (person-bound)
     * @param array<string,list<string>> $modules      role-module name => resources that satisfy it (first = primary); [] = never
     * @param array<string,string>       $routes       first path segment => scope resource
     * @param array<string,string>       $subRoutes    "segment/sub" (underscores written as hyphens) => scope resource; wins over $routes
     */
    public function __construct(
        private readonly array $resources,
        private readonly array $deniedRoutes = [],
        private readonly array $modules = [],
        private readonly array $routes = [],
        private readonly array $subRoutes = [],
    ) {
        foreach ($this->resources as $r => $_) {
            if (preg_match('/^[a-z][a-z_]*$/D', (string) $r) !== 1) {
                throw new \InvalidArgumentException("Invalid scope resource name: $r");
            }
        }
        foreach ([...$this->routes, ...$this->subRoutes] as $target) {
            if (!isset($this->resources[$target])) {
                throw new \InvalidArgumentException("Route maps to unregistered resource: $target");
            }
        }
    }

    /** @return array<string,string> */
    public function resources(): array
    {
        return $this->resources;
    }

    /** @return list<string> */
    public function deniedRoutes(): array
    {
        return $this->deniedRoutes;
    }

    public function isDeniedRoute(string $route): bool
    {
        return in_array($route, $this->deniedRoutes, true);
    }

    public static function scope(string $resource, string $action): string
    {
        return 'api:' . $resource . ':' . $action;
    }

    /** @return list<string> every general-API scope of this edition */
    public function all(): array
    {
        $out = [];
        foreach (array_keys($this->resources) as $r) {
            foreach (self::ACTIONS as $a) {
                $out[] = self::scope((string) $r, $a);
            }
        }
        return $out;
    }

    public function isApiScope(string $s): bool
    {
        return in_array($s, $this->all(), true);
    }

    /** read | write | delete for an HTTP method, or null when the method is not served. */
    public static function actionForMethod(string $method): ?string
    {
        return match (strtoupper($method)) {
            'GET', 'HEAD' => 'read',
            'POST', 'PUT', 'PATCH' => 'write',
            'DELETE' => 'delete',
            default => null,
        };
    }

    /** The scope resource guarding a route, or null (unknown path, or a denied route). */
    public function routeResource(string $resource, ?string $sub): ?string
    {
        if ($this->isDeniedRoute($resource)) {
            return null;
        }
        $sub = $sub === null ? '' : str_replace('_', '-', $sub);
        $segment = str_replace('_', '-', $resource);
        if ($sub !== '' && isset($this->subRoutes[$segment . '/' . $sub])) {
            return $this->subRoutes[$segment . '/' . $sub];
        }
        return $this->routes[$resource] ?? $this->routes[$segment] ?? null;
    }

    /** @param list<string> $scopes */
    public static function has(array $scopes, string $resource, string $action): bool
    {
        return in_array(self::scope($resource, $action), $scopes, true);
    }

    /**
     * Answer for a role-module permission check when the caller is an integration client. $level: 1 = read, 2 = write, 3+ = delete.
     * When the route being served is one of the module's resources that route scope decides; otherwise the client must hold the
     * module's PRIMARY (first) resource. A module with no resources, or an unknown module, is never allowed.
     *
     * @param list<string> $scopes
     */
    public function moduleAllows(array $scopes, string $module, int $level, ?string $routeResource): bool
    {
        $resources = $this->modules[$module] ?? [];
        if ($resources === []) {
            return false;
        }
        $action = $level >= 3 ? 'delete' : ($level === 2 ? 'write' : 'read');
        $resource = $routeResource !== null && in_array($routeResource, $resources, true) ? $routeResource : $resources[0];
        return self::has($scopes, $resource, $action);
    }

    /**
     * The scopes a legacy API key amounts to from its permission (read|write) and delete flag. A read-only key never had delete;
     * an unknown permission grants nothing (deny by default).
     *
     * @return list<string>
     */
    public function fromLegacy(string $permission, bool $allowDelete): array
    {
        if ($permission !== 'read' && $permission !== 'write') {
            return [];
        }
        $actions = $permission === 'read' ? ['read'] : ($allowDelete ? ['read', 'write', 'delete'] : ['read', 'write']);
        $out = [];
        foreach (array_keys($this->resources) as $r) {
            foreach ($actions as $a) {
                $out[] = self::scope((string) $r, $a);
            }
        }
        return $out;
    }
}
