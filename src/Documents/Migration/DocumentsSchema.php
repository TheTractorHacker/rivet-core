<?php

declare(strict_types=1);

namespace RivetCore\Documents\Migration;

/**
 * The tables of the Documents module, created by migration 0059. CREATE TABLE IF NOT EXISTS with an explicit engine, charset
 * and collation; nothing existing is altered. Do not edit a released statement, add a new migration instead.
 *
 * No foreign keys, like every other Core table: editions run their own cleanup and the runner must work on a database
 * where only some tables exist. The version-to-template link is enforced in {@see \RivetCore\Documents\DbDocumentTemplateStore}.
 *
 * @internal
 */
final class DocumentsSchema
{
    /** @return array<string,string> table name => CREATE TABLE IF NOT EXISTS statement (no trailing semicolon) */
    public static function tables(): array
    {
        return [
            // One row per template identity. `client_id` 0 = the whole organisation; a client id scopes a template to one client
            // (the same convention as the rmm_* tables). `doc_type` = sow, estimate, checklist, partial, ... free text, validated in code.
            'doc_templates' => <<<'SQL'
CREATE TABLE IF NOT EXISTS `doc_templates` (
  `id` bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  `template_key` varchar(100) NOT NULL,
  `client_id` int(11) NOT NULL DEFAULT 0,
  `doc_type` varchar(40) NOT NULL DEFAULT 'document',
  `title` varchar(200) NOT NULL,
  `created_by` int(11) DEFAULT NULL,
  `created_at` datetime NOT NULL,
  `archived_at` datetime DEFAULT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uniq_doc_template_key_scope` (`template_key`,`client_id`),
  KEY `idx_doc_templates_type` (`doc_type`,`archived_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci
SQL,
            // One row per version of a template. `body` is merge source ({@see \RivetCore\Documents\Merge}); `meta_json` holds the
            // required-field definitions. A published version's content never changes; only `state` (published -> archived).
            'doc_template_versions' => <<<'SQL'
CREATE TABLE IF NOT EXISTS `doc_template_versions` (
  `id` bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  `template_id` bigint(20) unsigned NOT NULL,
  `version_no` int(10) unsigned NOT NULL,
  `state` varchar(10) NOT NULL DEFAULT 'draft',
  `source` varchar(10) NOT NULL DEFAULT 'custom',
  `body` mediumtext NOT NULL,
  `meta_json` text DEFAULT NULL,
  `content_hash` char(64) NOT NULL,
  `based_on_version_id` bigint(20) unsigned DEFAULT NULL,
  `change_note` varchar(255) DEFAULT NULL,
  `author_user_id` int(11) DEFAULT NULL,
  `created_at` datetime NOT NULL,
  `updated_at` datetime NOT NULL,
  `published_at` datetime DEFAULT NULL,
  `published_by` int(11) DEFAULT NULL,
  `archived_at` datetime DEFAULT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uniq_doc_version_no` (`template_id`,`version_no`),
  KEY `idx_doc_version_state` (`template_id`,`state`),
  KEY `idx_doc_version_hash` (`content_hash`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci
SQL,
        ];
    }
}
