<?php

declare(strict_types=1);

namespace RivetCore\Todo;

/**
 * One to-do item as the owner sees it. `dueState` is relative to the owner's today at the time it was read: `none`, `overdue`
 * (due before today and not done), `today`, `upcoming`. A completed item is never `overdue`. Timestamps are UTC
 * `Y-m-d H:i:s`; `dueDate` is `Y-m-d`. `status` is the board column (`todo`, `doing`, `done`; `done` exactly when `completedAt` is set), `position` the
 * 0-based manual order inside that column, `priority` one of `none`, `low`, `medium`, `high`, `list` an optional list name,
 * `parentId` the task this is a subtask of (null for a top-level task), `subtaskCount` / `subtasksDone` how many subtasks a task has and how many of them are done
 * ("2/5"; always 0 on a subtask).
 *
 * @api
 */
final readonly class TodoItem
{
    public function __construct(
        public int $id,
        public int $ownerUserId,
        public string $title,
        public ?string $notes,
        public ?string $dueDate,
        public bool $starred,
        public ?string $completedAt,
        public string $createdAt,
        public string $updatedAt,
        public ?string $deletedAt,
        public string $dueState,
        public string $status = 'todo',
        public int $position = 0,
        public string $priority = 'none',
        public ?string $list = null,
        public ?int $parentId = null,
        public int $subtaskCount = 0,
        public int $subtasksDone = 0,
    ) {
    }

    public function isDone(): bool
    {
        return $this->completedAt !== null;
    }

    public function isDeleted(): bool
    {
        return $this->deletedAt !== null;
    }

    /** @return array<string,mixed> */
    public function toArray(): array
    {
        return [
            'id' => $this->id,
            'title' => $this->title,
            'notes' => $this->notes,
            'due_date' => $this->dueDate,
            'due_state' => $this->dueState,
            'starred' => $this->starred,
            'done' => $this->isDone(),
            'completed_at' => $this->completedAt,
            'created_at' => $this->createdAt,
            'updated_at' => $this->updatedAt,
            'deleted_at' => $this->deletedAt,
            'status' => $this->status,
            'position' => $this->position,
            'priority' => $this->priority,
            'list' => $this->list,
            'parent_id' => $this->parentId,
            'subtask_count' => $this->subtaskCount,
            'subtasks_done' => $this->subtasksDone,
        ];
    }
}
