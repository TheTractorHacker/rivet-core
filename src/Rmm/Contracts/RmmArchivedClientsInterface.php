<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Contracts;

/**
 * OPTIONAL companion of {@see RmmTenancyInterface}: the clients the edition has archived. Core has no client table, so it cannot tell on its own; a tenancy adapter that
 * implements this interface is picked up by {@see \RivetCore\Rmm\RmmModule} automatically, and the fleet lists, bulk patch decisions, automatic updates, software deployment, script
 * schedules and script runs on a target then leave out the computers of those clients (see {@see \RivetCore\Rmm\Read\ActiveSelection}). One that does not leaves every client active. Existing adapters keep working unchanged.
 *
 * When the call fails, script schedules, automatic updates and software deployment stop for ALL clients until it works again: housekeeping then answers
 * `schedule_archived_unknown`, `patch_archived_unknown` or `deploy_archived_unknown` 1, and one audit line for each says so when it begins.
 *
 * @api
 */
interface RmmArchivedClientsInterface
{
    /**
     * @return list<int> ids of the archived clients (asked once per request; any number up to {@see \RivetCore\Rmm\Read\ActiveSelection::MAX_ARCHIVED}, beyond that Core refuses with a clear error instead of leaving some clients out)
     */
    public function archivedClientIds(): array;
}
