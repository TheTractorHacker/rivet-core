<?php

declare(strict_types=1);

namespace RivetCore\Todo;

/** Limits and input rules of the to-do module. Violations throw \InvalidArgumentException with a message fit to show the user. @api */
final class TodoRules
{
    public const SETTING_KEY = 'core.todo.enabled';
    public const ABILITY = 'todo.use';
    public const MAX_OPEN = 2000;
    public const MAX_TITLE = 500;
    public const MAX_NOTES = 5000;

    public static function title(string $title): string
    {
        $title = trim((string) preg_replace('/\s*[\r\n]+\s*/u', ' ', $title));
        if (!mb_check_encoding($title, 'UTF-8')) {
            throw new \InvalidArgumentException('The title is not valid text.');
        }
        if ($title === '') {
            throw new \InvalidArgumentException('Give the item a title.');
        }
        if (mb_strlen($title, 'UTF-8') > self::MAX_TITLE) {
            throw new \InvalidArgumentException('The title is longer than ' . self::MAX_TITLE . ' characters.');
        }

        return $title;
    }

    /** @return string|null null when empty (stored as NULL) */
    public static function notes(?string $notes): ?string
    {
        $notes = trim((string) $notes);
        if ($notes === '') {
            return null;
        }
        if (!mb_check_encoding($notes, 'UTF-8')) {
            throw new \InvalidArgumentException('The notes are not valid text.');
        }
        if (mb_strlen($notes, 'UTF-8') > self::MAX_NOTES) {
            throw new \InvalidArgumentException('The notes are longer than ' . self::MAX_NOTES . ' characters.');
        }

        return $notes;
    }

    /**
     * "today", "tomorrow" (any case) or a real calendar date YYYY-MM-DD; null or "" = no due date.
     *
     * @param string $today the owner's current date, YYYY-MM-DD
     */
    public static function due(?string $input, string $today): ?string
    {
        $input = strtolower(trim((string) $input));
        if ($input === '') {
            return null;
        }
        if ($input === 'today') {
            return $today;
        }
        if ($input === 'tomorrow') {
            return (new \DateTimeImmutable($today . ' 00:00:00', new \DateTimeZone('UTC')))->modify('+1 day')->format('Y-m-d');
        }
        $d = \DateTimeImmutable::createFromFormat('!Y-m-d', $input, new \DateTimeZone('UTC'));
        if ($d === false || $d->format('Y-m-d') !== $input) {
            throw new \InvalidArgumentException('The due date must be today, tomorrow or a date like 2026-12-31.');
        }

        return $input;
    }

    /** @return 'none'|'overdue'|'today'|'upcoming' */
    public static function dueState(?string $dueDate, string $today): string
    {
        if ($dueDate === null) {
            return 'none';
        }

        return $dueDate < $today ? 'overdue' : ($dueDate === $today ? 'today' : 'upcoming');
    }
}
