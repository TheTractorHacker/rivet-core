# ADR-009: IPAM scope

Status: **Accepted 2026-12-11 by the maintainer.**

## Context

Requirement 7 lists IPAM, VLANs and switch port mapping.

## Options considered

- (a) Documentation-grade only: existing networks plus VLAN, IP allocation (ranges, reservations), switch port map. **Chosen.**
- (b) Discovery-driven IPAM. Rejected: a product of its own.
- (c) Integrate NetBox or phpIPAM. Rejected for now.

## Decision

Option (a): unique constraints per network, CIDR validation, no scanning, no DHCP management. Tables live in the editions (they hang off edition assets and networks); IT first. Not built in phase 1.

## Consequences

Data can go stale without discovery.

## Cost if wrong

Scope creep into a separate product.
