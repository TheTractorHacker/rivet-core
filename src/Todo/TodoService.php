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
 * An item is a task or, one level down, a subtask (`parent_id` set to a top-level task of the same owner). Subtasks never have subtasks.
 * {@see open()}, {@see done()}, {@see board()} and {@see counts()} list top-level tasks; a task carries `subtaskCount` / `subtasksDone`
 * and {@see children()} returns the subtasks. Every open row, task or subtask, counts toward {@see TodoRules::MAX_OPEN}.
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
     * @param int|null $parent id of a top-level, not-deleted task of the same owner: the new item becomes its subtask
     *
     * @throws TodoNotFound              `$parent` is missing, deleted or someone else's
     * @throws \InvalidArgumentException `$parent` is itself a subtask
     * @throws TodoLimitReached          the owner already has {@see TodoRules::MAX_OPEN} open items
     */
    public function add(int $owner, string $title, ?string $due = null, bool $starred = false, ?string $notes = null, ?string $priority = null, ?string $list = null, string $status = 'todo', ?int $parent = null): TodoItem
    {
        $this->guard($owner);
        $title = TodoRules::title($title);
        $notes = TodoRules::notes($notes);
        $due = TodoRules::due($due, $this->today());
        $prio = TodoRules::priority($priority);
        $listName = TodoRules::listName($list);
        if (!in_array($status, TodoRules::OPEN_STATUSES, true)) {
            throw new \InvalidArgumentException('A new item starts as todo or doing; tick it to finish it.');
        }

        return $this->database->transaction(function () use ($owner, $title, $notes, $due, $starred, $prio, $listName, $status, $parent): TodoItem {
            if ($parent !== null) {
                $this->assertCanParent($owner, $parent, null);
            }
            $this->assertRoom($owner);
            $now = $this->now();
            $pos = $this->nextPosition($owner, $status, $parent);
            $r = $this->database->execute(
                'INSERT INTO todo_items (owner_user_id, title, notes, due_date, starred, completed_at, created_at, updated_at, deleted_at, status, position, priority, list_name, parent_id) VALUES (?, ?, ?, ?, ?, NULL, ?, ?, NULL, ?, ?, ?, ?, ?)',
                [$owner, $title, $notes, $due, $starred ? 1 : 0, $now, $now, $status, $pos, $prio, $listName, $parent]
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
     * Change fields of an item. Keys: `title`, `notes` (null or "" clears), `due` (as in {@see add()}, null clears), `starred`,
     * `priority` (none|low|medium|high, null = none), `list` (a short name, null or "" clears), `status` (todo|doing|done, same as
     * {@see setStatus()}: the item goes to the end of that column and `completed_at` follows), `parent` (a top-level task id makes it that
     * task's subtask, null makes it a top-level task again; a task that has subtasks cannot become a subtask). Any other key is an error.
     * Works on done items too.
     *
     * @param array<string,mixed> $changes
     *
     * @throws TodoNotFound
     * @throws \InvalidArgumentException
     */
    public function update(int $owner, int $id, array $changes): TodoItem
    {
        $this->guard($owner);

        return $this->database->transaction(fn (): TodoItem => $this->applyUpdate($owner, $id, $changes));
    }

    /**
     * @param array<string,mixed> $changes
     */
    private function applyUpdate(int $owner, int $id, array $changes): TodoItem
    {
        $sets = [];
        $params = [];
        $newStatus = null;
        $reparent = false;
        $newParent = null;
        foreach ($changes as $key => $value) {
            switch ($key) {
                case 'parent':
                    $reparent = true;
                    $newParent = $value === null || $value === '' ? null : (is_int($value) ? $value : (is_string($value) && ctype_digit($value) ? (int) $value : throw new \InvalidArgumentException('The parent must be an item id.')));
                    break;
                case 'status':
                    $newStatus = TodoRules::status($value);
                    break;
                case 'priority':
                    $sets[] = 'priority = ?';
                    $params[] = TodoRules::priority($value === null ? null : TodoRules::text($value, 'priority'));
                    break;
                case 'list':
                    $sets[] = 'list_name = ?';
                    $params[] = TodoRules::listName($value === null ? null : TodoRules::text($value, 'list'));
                    break;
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
        $current = $this->mustGet($owner, $id);
        if ($reparent && $newParent !== $current->parentId) {
            if ($newParent !== null) {
                $this->assertCanParent($owner, $newParent, $id);
            }
            $this->write(
                'UPDATE todo_items SET parent_id = ?, position = ?, updated_at = ? WHERE id = ? AND owner_user_id = ? AND deleted_at IS NULL',
                [$newParent, $this->nextPosition($owner, $current->status, $newParent), $this->now(), $id, $owner]
            );
        }
        if ($sets !== []) {
            $sets[] = 'updated_at = ?';
            $params[] = $this->now();
            $this->write(sprintf('UPDATE todo_items SET %s WHERE id = ? AND owner_user_id = ? AND deleted_at IS NULL', implode(', ', $sets)), [...$params, $id, $owner]);
        }
        if ($newStatus !== null) {
            return $this->applyStatus($owner, $id, $newStatus);
        }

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
     * Tick an item: status `done`, `completed_at` set, placed at the end of the Done column. Ticking a done item again changes nothing.
     *
     * @throws TodoNotFound
     */
    public function complete(int $owner, int $id): TodoItem
    {
        return $this->setStatus($owner, $id, 'done');
    }

    /**
     * Untick a done item: back to `todo`, at the end of that column (it counts against the open cap again). An item that is not done is returned unchanged.
     *
     * @throws TodoNotFound
     * @throws TodoLimitReached
     */
    public function reopen(int $owner, int $id): TodoItem
    {
        $this->guard($owner);
        $item = $this->mustGet($owner, $id);

        return $item->isDone() ? $this->setStatus($owner, $id, 'todo') : $item;
    }

    /**
     * Put an item in a board column (`todo`, `doing` or `done`) at the end of it. `completed_at` follows: set (now) when it becomes done,
     * cleared when it leaves done, kept when it is already done. Setting the status it already has changes nothing.
     * Finishing a task finishes its open subtasks too (they get the same completion time); finishing the last open subtask does NOT finish
     * the task; reopening a task leaves its subtasks as they are.
     *
     * @throws TodoNotFound
     * @throws TodoLimitReached leaving done while the owner already has {@see TodoRules::MAX_OPEN} open items
     * @throws \InvalidArgumentException unknown status
     */
    public function setStatus(int $owner, int $id, string $status): TodoItem
    {
        $this->guard($owner);
        $status = TodoRules::status($status);

        return $this->database->transaction(fn (): TodoItem => $this->applyStatus($owner, $id, $status));
    }

    /** setStatus() without its own transaction: the caller holds one. */
    private function applyStatus(int $owner, int $id, string $status): TodoItem
    {
        $item = $this->mustGet($owner, $id);
        if ($item->status === $status) {
            return $item;
        }
        $this->relocate($owner, $item, $status, null);
        if ($status === 'done' && $item->parentId === null) {
            $this->completeSubtasks($owner, $id);
        }

        return $this->mustGet($owner, $id);
    }

    /**
     * Drag-and-drop: put an item in column `$status` at index `$position` (0 = top; past the end = bottom), shifting the items below it.
     * Changing column behaves like {@see setStatus()}; staying in the column only reorders it. Items whose position changes get a new `updated_at`.
     *
     * @throws TodoNotFound
     * @throws TodoLimitReached leaving done while the owner already has {@see TodoRules::MAX_OPEN} open items
     * @throws \InvalidArgumentException unknown status or a negative position
     */
    public function move(int $owner, int $id, string $status, int $position): TodoItem
    {
        $this->guard($owner);
        $status = TodoRules::status($status);
        if ($position < 0) {
            throw new \InvalidArgumentException('The position cannot be negative.');
        }

        return $this->database->transaction(function () use ($owner, $id, $status, $position): TodoItem {
            $item = $this->mustGet($owner, $id);
            $this->relocate($owner, $item, $status, $position);
            if ($status === 'done' && !$item->isDone() && $item->parentId === null) {
                $this->completeSubtasks($owner, $id);
            }

            return $this->mustGet($owner, $id);
        });
    }

    /**
     * Soft delete: the row stays, marked deleted, so a synced device can be told. Deleting a task deletes its subtasks with it.
     *
     * @throws TodoNotFound
     */
    public function delete(int $owner, int $id): void
    {
        $this->guard($owner);
        $this->mustGet($owner, $id);
        $now = $this->now();
        $this->database->transaction(function () use ($owner, $id, $now): void {
            $this->write('UPDATE todo_items SET deleted_at = ?, updated_at = ? WHERE parent_id = ? AND owner_user_id = ? AND deleted_at IS NULL', [$now, $now, $id, $owner]);
            $this->write('UPDATE todo_items SET deleted_at = ?, updated_at = ? WHERE id = ? AND owner_user_id = ? AND deleted_at IS NULL', [$now, $now, $id, $owner]);
        });
    }

    /**
     * "Clear done": soft-deletes the owner's completed items (and the subtasks of a completed task, done or not).
     *
     * @return int how many completed items were cleared (subtasks removed only because their task was done are not counted)
     */
    public function clearDone(int $owner): int
    {
        $this->guard($owner);
        $now = $this->now();

        return $this->database->transaction(function () use ($owner, $now): int {
            // Subtasks of a done task go with it, whatever their own state.
            $this->write(
                'UPDATE todo_items SET deleted_at = ?, updated_at = ? WHERE owner_user_id = ? AND deleted_at IS NULL AND parent_id IN (SELECT id FROM (SELECT id FROM todo_items WHERE owner_user_id = ? AND deleted_at IS NULL AND completed_at IS NOT NULL) AS d)',
                [$now, $now, $owner, $owner]
            );

            return $this->database->execute(
                'UPDATE todo_items SET deleted_at = ?, updated_at = ? WHERE owner_user_id = ? AND deleted_at IS NULL AND completed_at IS NOT NULL',
                [$now, $now, $owner]
            )->affectedRows;
        });
    }

    /**
     * Open top-level tasks (status todo or doing); subtasks only with the `parent` filter or through {@see children()}. Default order: starred first, then due date (soonest first, no date last), then oldest first.
     *
     * `$filter` keys, all optional: `status` (todo|doing), `list` (a list name; "" = items with no list), `priority` (none|low|medium|high),
     * `parent` (a task id: that task's subtasks instead of the top-level tasks), `order` (`default`, `board` = todo column then doing column, each by manual position, or `priority` = highest first, then the default).
     * An unknown key or value is an error.
     *
     * @param array<string,mixed> $filter
     *
     * @return list<TodoItem>
     */
    public function open(int $owner, array $filter = []): array
    {
        $this->guard($owner);
        [$where, $params, $order] = $this->filterSql($filter, true);
        $orders = [
            'default' => 'starred DESC, CASE WHEN due_date IS NULL THEN 1 ELSE 0 END ASC, due_date ASC, created_at ASC, id ASC',
            'board' => "CASE status WHEN 'todo' THEN 0 ELSE 1 END ASC, position ASC, id ASC",
            'priority' => 'priority DESC, starred DESC, CASE WHEN due_date IS NULL THEN 1 ELSE 0 END ASC, due_date ASC, created_at ASC, id ASC',
        ];
        $rows = $this->database->fetchAll(
            'SELECT * FROM todo_items WHERE owner_user_id = ? AND deleted_at IS NULL AND completed_at IS NULL' . $where
            . ' ORDER BY ' . $orders[$order] . ' LIMIT ' . TodoRules::MAX_OPEN,
            [$owner, ...$params]
        );

        return $this->items($rows);
    }

    /**
     * Done items, most recently completed first (`order` => `board` sorts by manual position instead). `$filter` takes `list`, `priority`
     * and `order` as in {@see open()}; `status` is not allowed here.
     *
     * @param array<string,mixed> $filter
     *
     * @return list<TodoItem>
     */
    public function done(int $owner, array $filter = []): array
    {
        $this->guard($owner);
        [$where, $params, $order] = $this->filterSql($filter, false);
        $orders = ['default' => 'completed_at DESC, id DESC', 'board' => 'position ASC, id ASC', 'priority' => 'priority DESC, completed_at DESC, id DESC'];
        $rows = $this->database->fetchAll(
            'SELECT * FROM todo_items WHERE owner_user_id = ? AND deleted_at IS NULL AND completed_at IS NOT NULL' . $where
            . ' ORDER BY ' . $orders[$order] . ' LIMIT ' . TodoRules::MAX_OPEN,
            [$owner, ...$params]
        );

        return $this->items($rows);
    }

    /**
     * The board in one call: the three columns, each in manual position order. `$filter` takes `list` and `priority`. The Done column is cut
     * to its `$doneLimit` most recently completed items (a board does not need a year of history); the counts are not cut.
     *
     * @param array<string,mixed> $filter
     *
     * @return array{todo: list<TodoItem>, doing: list<TodoItem>, done: list<TodoItem>, children: array<int, list<TodoItem>>} `children` maps the id of
     *                                                                                                                         each task shown to its subtasks
     */
    public function board(int $owner, array $filter = [], int $doneLimit = 50): array
    {
        $this->guard($owner);
        $filter = array_diff_key($filter, ['status' => 1, 'order' => 1]);
        $cols = ['todo' => [], 'doing' => []];
        foreach ($this->open($owner, $filter + ['order' => 'board']) as $i) {
            $cols[$i->status][] = $i;
        }
        $done = $this->done($owner, $filter);   // newest completion first
        $done = array_slice($done, 0, max(0, $doneLimit));

        $ids = array_map(static fn (TodoItem $i): int => $i->id, [...$cols['todo'], ...$cols['doing'], ...$done]);

        return ['todo' => $cols['todo'], 'doing' => $cols['doing'], 'done' => $done, 'children' => $this->children($owner, $ids)];
    }

    /**
     * The subtasks of the given tasks, by parent id: open ones first in manual order, then done ones. A task without subtasks has no entry.
     * Ids that are not the owner's tasks are simply absent.
     *
     * @param list<int> $parentIds
     *
     * @return array<int, list<TodoItem>>
     */
    public function children(int $owner, array $parentIds): array
    {
        $this->guard($owner);
        $parentIds = array_values(array_unique(array_filter(array_map('intval', $parentIds), static fn (int $i): bool => $i > 0)));
        $out = [];
        foreach (array_chunk($parentIds, 500) as $chunk) {
            $rows = $this->database->fetchAll(
                'SELECT * FROM todo_items WHERE owner_user_id = ? AND deleted_at IS NULL AND parent_id IN (' . implode(',', array_fill(0, count($chunk), '?')) . ')'
                . ' ORDER BY CASE WHEN completed_at IS NULL THEN 0 ELSE 1 END ASC, position ASC, id ASC',
                [$owner, ...$chunk]
            );
            foreach ($this->items($rows) as $i) {
                $out[(int) $i->parentId][] = $i;
            }
        }

        return $out;
    }

    /**
     * Top-level tasks per board column plus the overdue count (every open overdue row, subtasks included). Not cut by any filter.
     *
     * @return array{todo: int, doing: int, done: int, overdue: int}
     */
    public function counts(int $owner): array
    {
        $this->guard($owner);
        $out = ['todo' => 0, 'doing' => 0, 'done' => 0, 'overdue' => 0];
        foreach ($this->database->fetchAll('SELECT status, COUNT(*) AS c FROM todo_items WHERE owner_user_id = ? AND deleted_at IS NULL AND parent_id IS NULL GROUP BY status', [$owner]) as $r) {
            if (isset($out[(string) $r['status']])) {
                $out[(string) $r['status']] = (int) $r['c'];
            }
        }
        $out['overdue'] = $this->overdueCount($owner);

        return $out;
    }

    /**
     * The owner's list names with how many open and done top-level tasks each has, by name. Tasks with no list are not included.
     *
     * @return list<array{name: string, open: int, done: int}>
     */
    public function lists(int $owner): array
    {
        $this->guard($owner);
        $rows = $this->database->fetchAll(
            'SELECT MIN(list_name) AS name, SUM(CASE WHEN completed_at IS NULL THEN 1 ELSE 0 END) AS open_c, SUM(CASE WHEN completed_at IS NULL THEN 0 ELSE 1 END) AS done_c'
            . ' FROM todo_items WHERE owner_user_id = ? AND deleted_at IS NULL AND parent_id IS NULL AND list_name IS NOT NULL GROUP BY list_name ORDER BY list_name ASC',
            [$owner]
        );

        return array_map(static fn (array $r): array => ['name' => (string) $r['name'], 'open' => (int) $r['open_c'], 'done' => (int) $r['done_c']], $rows);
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

    /**
     * Validate a filter and turn it into a WHERE tail (always starts with " AND ", or is empty) with its bound values.
     *
     * @param array<string,mixed> $filter
     *
     * @return array{0: string, 1: list<mixed>, 2: string} where, params, order name
     */
    private function filterSql(array $filter, bool $open): array
    {
        $where = '';
        $parent = null;
        $params = [];
        $order = 'default';
        foreach ($filter as $key => $value) {
            switch ($key) {
                case 'status':
                    if (!$open) {
                        throw new \InvalidArgumentException('done() has no status filter.');
                    }
                    $st = TodoRules::status($value);
                    if ($st === 'done') {
                        throw new \InvalidArgumentException('open() lists todo and doing; use done() for done items.');
                    }
                    $where .= ' AND status = ?';
                    $params[] = $st;
                    break;
                case 'list':
                    $name = TodoRules::listName($value === null ? null : TodoRules::text($value, 'list'));
                    $where .= $name === null ? ' AND list_name IS NULL' : ' AND list_name = ?';
                    if ($name !== null) {
                        $params[] = $name;
                    }
                    break;
                case 'priority':
                    $where .= ' AND priority = ?';
                    $params[] = TodoRules::priority(TodoRules::text($value, 'priority'));
                    break;
                case 'parent':
                    if (!is_int($value) || $value <= 0) {
                        throw new \InvalidArgumentException('The parent filter is a task id.');
                    }
                    $parent = $value;
                    break;
                case 'order':
                    $order = (string) (is_string($value) ? $value : '');
                    if (!in_array($order, ['default', 'board', 'priority'], true)) {
                        throw new \InvalidArgumentException('The order must be default, board or priority.');
                    }
                    break;
                default:
                    throw new \InvalidArgumentException('Unknown filter "' . (string) $key . '".');
            }
        }

        if ($parent === null) {
            $where .= ' AND parent_id IS NULL';
        } else {
            $where .= ' AND parent_id = ?';
            $params[] = $parent;
        }

        return [$where, $params, $order];
    }

    /** The position after the last item of a column (top-level tasks, or the subtasks of `$parent`). */
    private function nextPosition(int $owner, string $status, ?int $parent = null): int
    {
        $r = $this->database->fetchOne('SELECT MAX(position) AS m FROM todo_items WHERE owner_user_id = ? AND deleted_at IS NULL AND status = ? AND parent_id <=> ?', [$owner, $status, $parent]);

        return isset($r['m']) ? (int) $r['m'] + 1 : 0;
    }

    /**
     * Move an item into column `$status` at `$position` (null = the end), keeping completed_at in step and renumbering only the rows
     * whose position changes. Runs inside the caller's transaction.
     */
    private function relocate(int $owner, TodoItem $item, string $status, ?int $position): void
    {
        $now = $this->now();
        if ($item->isDone() && $status !== 'done') {
            $this->assertRoom($owner);
            if ($item->parentId !== null && $this->mustGet($owner, $item->parentId)->isDone()) {
                throw new \InvalidArgumentException('Reopen the task before reopening its subtask.');
            }
        }
        $others = $this->database->fetchAll(
            'SELECT id, position FROM todo_items WHERE owner_user_id = ? AND deleted_at IS NULL AND status = ? AND parent_id <=> ? AND id <> ? ORDER BY position ASC, id ASC',
            [$owner, $status, $item->parentId, $item->id]
        );
        $at = $position === null ? count($others) : min($position, count($others));
        $completed = $status === 'done' ? ($item->isDone() ? $item->completedAt : $now) : null;
        $this->write(
            'UPDATE todo_items SET status = ?, completed_at = ?, position = ?, updated_at = ? WHERE id = ? AND owner_user_id = ? AND deleted_at IS NULL',
            [$status, $completed, $at, $now, $item->id, $owner]
        );
        foreach ($others as $i => $row) {
            $want = $i < $at ? $i : $i + 1;
            if ((int) ($row['position'] ?? -1) !== $want) {
                $this->write('UPDATE todo_items SET position = ?, updated_at = ? WHERE id = ? AND owner_user_id = ? AND deleted_at IS NULL', [$want, $now, (int) $row['id'], $owner]);
            }
        }
    }

    /**
     * `$parent` must be a not-deleted, top-level task of this owner, and `$child` (when re-parenting an existing item) must not be that
     * task and must not have subtasks of its own.
     *
     * @throws TodoNotFound
     * @throws \InvalidArgumentException
     */
    private function assertCanParent(int $owner, int $parent, ?int $child): void
    {
        $p = $this->mustGet($owner, $parent);
        if ($p->parentId !== null) {
            throw new \InvalidArgumentException('A subtask cannot have subtasks of its own.');
        }
        if ($p->isDone()) {
            throw new \InvalidArgumentException('Reopen the task before adding a subtask to it.');
        }
        if ($child !== null) {
            if ($child === $parent) {
                throw new \InvalidArgumentException('An item cannot be its own subtask.');
            }
            if ($this->mustGet($owner, $child)->subtaskCount > 0) {
                throw new \InvalidArgumentException('A task that has subtasks cannot become a subtask.');
            }
        }
    }

    /** Finish the open subtasks of a task (call after the task itself is done), stamping them with the task's completion time and putting them at the end of the subtask Done column. */
    private function completeSubtasks(int $owner, int $parent): void
    {
        $stamp = $this->database->fetchOne('SELECT completed_at FROM todo_items WHERE id = ? AND owner_user_id = ? AND deleted_at IS NULL', [$parent, $owner]);
        $now = isset($stamp['completed_at']) ? (string) $stamp['completed_at'] : $this->now();   // the task's own completion time
        $pos = $this->nextPosition($owner, 'done', $parent);
        $open = $this->database->fetchAll('SELECT id FROM todo_items WHERE owner_user_id = ? AND deleted_at IS NULL AND parent_id = ? AND completed_at IS NULL ORDER BY position ASC, id ASC', [$owner, $parent]);
        foreach ($open as $r) {
            $this->write(
                "UPDATE todo_items SET status = 'done', completed_at = ?, position = ?, updated_at = ? WHERE id = ? AND owner_user_id = ? AND deleted_at IS NULL AND completed_at IS NULL",
                [$now, $pos++, $now, (int) $r['id'], $owner]
            );
        }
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

        return $this->item($row, $this->today(), $this->subtaskCounts($owner, [(int) $row['id']]));
    }

    /**
     * @param list<int> $ids
     *
     * @return array<int, array{0: int, 1: int}> parent id => [subtasks, done subtasks]
     */
    private function subtaskCounts(int $owner, array $ids): array
    {
        $out = [];
        foreach (array_chunk($ids, 500) as $chunk) {
            $rows = $this->database->fetchAll(
                'SELECT parent_id, COUNT(*) AS n, SUM(CASE WHEN completed_at IS NULL THEN 0 ELSE 1 END) AS d FROM todo_items WHERE owner_user_id = ? AND deleted_at IS NULL AND parent_id IN ('
                . implode(',', array_fill(0, count($chunk), '?')) . ') GROUP BY parent_id',
                [$owner, ...$chunk]
            );
            foreach ($rows as $r) {
                if (isset($r['parent_id'], $r['n'])) {
                    $out[(int) $r['parent_id']] = [(int) $r['n'], (int) ($r['d'] ?? 0)];
                }
            }
        }

        return $out;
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
        if ($rows === []) {
            return [];
        }
        $today = $this->today();
        $owner = (int) $rows[0]['owner_user_id'];
        $top = [];
        foreach ($rows as $r) {
            if (($r['parent_id'] ?? null) === null) {
                $top[] = (int) $r['id'];
            }
        }
        $counts = $top === [] ? [] : $this->subtaskCounts($owner, $top);

        return array_map(fn (array $r): TodoItem => $this->item($r, $today, $counts), $rows);
    }

    /**
     * @param array<string,mixed>                $r
     * @param array<int, array{0: int, 1: int}> $counts
     */
    private function item(array $r, string $today, array $counts = []): TodoItem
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
            (string) ($r['status'] ?? ($done ? 'done' : 'todo')),
            (int) ($r['position'] ?? 0),
            TodoRules::PRIORITIES[(int) ($r['priority'] ?? 0)] ?? 'none',
            isset($r['list_name']) ? (string) $r['list_name'] : null,
            isset($r['parent_id']) ? (int) $r['parent_id'] : null,
            $counts[(int) $r['id']][0] ?? 0,
            $counts[(int) $r['id']][1] ?? 0,
        );
    }

    private function now(): string
    {
        return $this->clock->now()->setTimezone(new \DateTimeZone('UTC'))->format('Y-m-d H:i:s');
    }
}
