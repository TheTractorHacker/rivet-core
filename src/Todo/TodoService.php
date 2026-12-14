<?php

declare(strict_types=1);

namespace RivetCore\Todo;

use RivetCore\Contracts\AccessDenied;
use RivetCore\Contracts\AccessPolicyInterface;
use RivetCore\Contracts\ClockInterface;
use RivetCore\Contracts\SettingsInterface;
use RivetCore\Database\DatabaseInterface;

/**
 * A personal to-do list: one list per owner, private to that owner. The owner is always the first argument and comes from the
 * edition's session, never from request input. EVERY statement in this class filters on `owner_user_id`; an item that is
 * someone else's and one that does not exist both throw {@see TodoNotFound}. There is no administrator view-all.
 *
 * Optional guards, both skipped when null so the service is usable from a test or a script:
 *  - `$settings`: when given and `core.todo.enabled` is not on, every call throws {@see TodoDisabled}.
 *  - `$policy`: when given, every call asks for ability `todo.use` (subject type `todo`) for the owner and throws
 *    {@see AccessDenied} on a no.
 * `$timezone` is the owner's time zone: it decides what "today" is for due dates and the overdue flag. Build the service per
 * request with the signed-in technician's zone.
 *
 * @api
 */
final class TodoService
{
    /** Rows returned by one {@see changedSince()} call. */
    public const SYNC_PAGE = 500;

    private \DateTimeZone $timezone;

    public function __construct(
        private DatabaseInterface $database,
        private ClockInterface $clock,
        ?\DateTimeZone $timezone = null,
        private ?SettingsInterface $settings = null,
        private ?AccessPolicyInterface $policy = null,
    ) {
        $this->timezone = $timezone ?? new \DateTimeZone('UTC');
    }

    /** The switch, for an edition deciding whether to show the nav entry. Anything but a truthy stored value is off. */
    public static function isEnabled(SettingsInterface $settings): bool
    {
        return in_array(strtolower(trim((string) $settings->get(TodoRules::SETTING_KEY, '0'))), ['1', 'true', 'on', 'yes'], true);
    }

    /** The owner's current date, YYYY-MM-DD. */
    public function today(): string
    {
        return $this->clock->now()->setTimezone($this->timezone)->format('Y-m-d');
    }

    /**
     * @param string|null $due "today", "tomorrow", YYYY-MM-DD or null
     *
     * @throws \InvalidArgumentException bad input
     * @throws TodoLimitReached          the owner already has {@see TodoRules::MAX_OPEN} open items
     */
    public function add(int $owner, string $title, ?string $due = null, bool $starred = false, ?string $notes = null): TodoItem
    {
        $this->guard($owner);
        $title = TodoRules::title($title);
        $notes = TodoRules::notes($notes);
        $due = TodoRules::due($due, $this->today());

        return $this->database->transaction(function () use ($owner, $title, $notes, $due, $starred): TodoItem {
            $this->assertRoom($owner);
            $now = $this->now();
            $r = $this->database->execute(
                'INSERT INTO todo_items (owner_user_id, title, notes, due_date, starred, completed_at, created_at, updated_at, deleted_at) VALUES (?, ?, ?, ?, ?, NULL, ?, ?, NULL)',
                [$owner, $title, $notes, $due, $starred ? 1 : 0, $now, $now]
            );

            return $this->mustGet($owner, (int) $r->insertId);
        });
    }

    /** @throws TodoNotFound */
    public function get(int $owner, int $id): TodoItem
    {
        $this->guard($owner);

        return $this->mustGet($owner, $id);
    }

    /**
     * Change fields of an item. Keys: `title`, `notes` (null or "" clears), `due` (as in {@see add()}, null clears), `starred`.
     * Any other key is an error. Works on done items too.
     *
     * @param array<string,mixed> $changes
     *
     * @throws TodoNotFound
     * @throws \InvalidArgumentException
     */
    public function update(int $owner, int $id, array $changes): TodoItem
    {
        $this->guard($owner);
        $sets = [];
        $params = [];
        foreach ($changes as $key => $value) {
            switch ($key) {
                case 'title':
                    $sets[] = 'title = ?';
                    $params[] = TodoRules::title(TodoRules::text($value, 'title'));
                    break;
                case 'notes':
                    $sets[] = 'notes = ?';
                    $params[] = TodoRules::notes($value === null ? null : TodoRules::text($value, 'notes'));
                    break;
                case 'due':
                    $sets[] = 'due_date = ?';
                    $params[] = TodoRules::due($value === null ? null : TodoRules::text($value, 'due'), $this->today());
                    break;
                case 'starred':
                    $sets[] = 'starred = ?';
                    $params[] = TodoRules::flag($value, 'starred') ? 1 : 0;
                    break;
                default:
                    throw new \InvalidArgumentException('Unknown field "' . (string) $key . '".');
            }
        }
        $this->mustGet($owner, $id);
        if ($sets === []) {
            return $this->mustGet($owner, $id);
        }
        $sets[] = 'updated_at = ?';
        $params[] = $this->now();
        $this->write(sprintf('UPDATE todo_items SET %s WHERE id = ? AND owner_user_id = ? AND deleted_at IS NULL', implode(', ', $sets)), [...$params, $id, $owner]);

        return $this->mustGet($owner, $id);
    }

    /**
     * Star or unstar.
     *
     * @throws TodoNotFound
     */
    public function setStarred(int $owner, int $id, bool $starred): TodoItem
    {
        return $this->update($owner, $id, ['starred' => $starred]);
    }

    /**
     * Tick an item. Ticking a done item again changes nothing.
     *
     * @throws TodoNotFound
     */
    public function complete(int $owner, int $id): TodoItem
    {
        $this->guard($owner);
        $item = $this->mustGet($owner, $id);
        if (!$item->isDone()) {
            $now = $this->now();
            $this->write('UPDATE todo_items SET completed_at = ?, updated_at = ? WHERE id = ? AND owner_user_id = ? AND deleted_at IS NULL AND completed_at IS NULL', [$now, $now, $id, $owner]);
        }

        return $this->mustGet($owner, $id);
    }

    /**
     * Untick a done item (it counts against the open cap again).
     *
     * @throws TodoNotFound
     * @throws TodoLimitReached
     */
    public function reopen(int $owner, int $id): TodoItem
    {
        $this->guard($owner);

        return $this->database->transaction(function () use ($owner, $id): TodoItem {
            $item = $this->mustGet($owner, $id);
            if ($item->isDone()) {
                $this->assertRoom($owner);
                $this->write('UPDATE todo_items SET completed_at = NULL, updated_at = ? WHERE id = ? AND owner_user_id = ? AND deleted_at IS NULL AND completed_at IS NOT NULL', [$this->now(), $id, $owner]);
            }

            return $this->mustGet($owner, $id);
        });
    }

    /**
     * Soft delete: the row stays, marked deleted, so a synced device can be told.
     *
     * @throws TodoNotFound
     */
    public function delete(int $owner, int $id): void
    {
        $this->guard($owner);
        $this->mustGet($owner, $id);
        $now = $this->now();
        $this->write('UPDATE todo_items SET deleted_at = ?, updated_at = ? WHERE id = ? AND owner_user_id = ? AND deleted_at IS NULL', [$now, $now, $id, $owner]);
    }

    /**
     * "Clear done": soft-deletes the owner's completed items.
     *
     * @return int how many
     */
    public function clearDone(int $owner): int
    {
        $this->guard($owner);
        $now = $this->now();

        return $this->database->execute(
            'UPDATE todo_items SET deleted_at = ?, updated_at = ? WHERE owner_user_id = ? AND deleted_at IS NULL AND completed_at IS NOT NULL',
            [$now, $now, $owner]
        )->affectedRows;
    }

    /**
     * Open items: starred first, then by due date (soonest first, no date last), then oldest first.
     *
     * @return list<TodoItem>
     */
    public function open(int $owner): array
    {
        $this->guard($owner);
        $rows = $this->database->fetchAll(
            'SELECT * FROM todo_items WHERE owner_user_id = ? AND deleted_at IS NULL AND completed_at IS NULL'
            . ' ORDER BY starred DESC, CASE WHEN due_date IS NULL THEN 1 ELSE 0 END ASC, due_date ASC, created_at ASC, id ASC LIMIT ' . TodoRules::MAX_OPEN,
            [$owner]
        );

        return $this->items($rows);
    }

    /**
     * Done items, most recently completed first.
     *
     * @return list<TodoItem>
     */
    public function done(int $owner): array
    {
        $this->guard($owner);
        $rows = $this->database->fetchAll(
            'SELECT * FROM todo_items WHERE owner_user_id = ? AND deleted_at IS NULL AND completed_at IS NOT NULL ORDER BY completed_at DESC, id DESC LIMIT ' . TodoRules::MAX_OPEN,
            [$owner]
        );

        return $this->items($rows);
    }

    /** How many open items the owner has (the nav badge, the cap). */
    public function openCount(int $owner): int
    {
        $this->guard($owner);

        return (int) ($this->database->fetchOne('SELECT COUNT(*) AS c FROM todo_items WHERE owner_user_id = ? AND deleted_at IS NULL AND completed_at IS NULL', [$owner])['c'] ?? 0);
    }

    /** Open items due before today: what the nav badge flags. */
    public function overdueCount(int $owner): int
    {
        $this->guard($owner);

        return (int) ($this->database->fetchOne('SELECT COUNT(*) AS c FROM todo_items WHERE owner_user_id = ? AND deleted_at IS NULL AND completed_at IS NULL AND due_date < ?', [$owner, $this->today()])['c'] ?? 0);
    }

    /**
     * For a later mobile sync: the owner's rows (deleted ones included, `deletedAt` set) changed after `$since`, oldest change first,
     * at most {@see SYNC_PAGE}. Page by passing the last row's `updatedAt` plus its id handling in the caller; rows sharing one
     * second can repeat across pages, so a client must treat the feed as idempotent upserts.
     *
     * @return list<TodoItem>
     */
    public function changedSince(int $owner, \DateTimeImmutable $since): array
    {
        $this->guard($owner);
        $rows = $this->database->fetchAll(
            'SELECT * FROM todo_items WHERE owner_user_id = ? AND updated_at >= ? ORDER BY updated_at ASC, id ASC LIMIT ' . self::SYNC_PAGE,
            [$owner, $since->setTimezone(new \DateTimeZone('UTC'))->format('Y-m-d H:i:s')]
        );

        return $this->items($rows);
    }

    private function guard(int $owner): void
    {
        if ($this->settings !== null && !self::isEnabled($this->settings)) {
            throw new TodoDisabled();
        }
        if ($owner <= 0) {
            throw new \InvalidArgumentException('A to-do list belongs to a signed-in user.');
        }
        if ($this->policy !== null) {
            AccessDenied::unless($this->policy, $owner, TodoRules::ABILITY, 'todo');
        }
    }

    private function assertRoom(int $owner): void
    {
        $c = (int) ($this->database->fetchOne('SELECT COUNT(*) AS c FROM todo_items WHERE owner_user_id = ? AND deleted_at IS NULL AND completed_at IS NULL', [$owner])['c'] ?? 0);
        if ($c >= TodoRules::MAX_OPEN) {
            throw new TodoLimitReached();
        }
    }

    /** @throws TodoNotFound */
    private function mustGet(int $owner, int $id): TodoItem
    {
        $row = $this->database->fetchOne('SELECT * FROM todo_items WHERE id = ? AND owner_user_id = ? AND deleted_at IS NULL', [$id, $owner]);
        if ($row === null) {
            throw new TodoNotFound($id);
        }

        return $this->item($row, $this->today());
    }

    /**
     * Runs an UPDATE written with the owner predicate. The affected-row count is not checked: MySQL reports changed rows, so a
     * write that sets identical values would read as "nothing happened". Callers re-read the row afterwards, which is where a
     * concurrent delete shows up as not found.
     *
     * @param list<mixed> $params
     */
    private function write(string $sql, array $params): void
    {
        $this->database->execute($sql, $params);
    }

    /**
     * @param list<array<string,mixed>> $rows
     *
     * @return list<TodoItem>
     */
    private function items(array $rows): array
    {
        $today = $this->today();

        return array_map(fn (array $r): TodoItem => $this->item($r, $today), $rows);
    }

    /** @param array<string,mixed> $r */
    private function item(array $r, string $today): TodoItem
    {
        $done = $r['completed_at'] !== null;
        $due = $r['due_date'] !== null ? (string) $r['due_date'] : null;

        return new TodoItem(
            (int) $r['id'],
            (int) $r['owner_user_id'],
            (string) $r['title'],
            $r['notes'] !== null ? (string) $r['notes'] : null,
            $due,
            (int) $r['starred'] === 1,
            $done ? (string) $r['completed_at'] : null,
            (string) $r['created_at'],
            (string) $r['updated_at'],
            $r['deleted_at'] !== null ? (string) $r['deleted_at'] : null,
            $done ? 'none' : TodoRules::dueState($due, $today),
        );
    }

    private function now(): string
    {
        return $this->clock->now()->setTimezone(new \DateTimeZone('UTC'))->format('Y-m-d H:i:s');
    }
}
