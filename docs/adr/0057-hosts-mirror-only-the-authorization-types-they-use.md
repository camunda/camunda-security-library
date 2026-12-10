# ADR-0057: Hosts mirror only the authorization types they use

**DRI**: Ben Sheppard (Ben-Sheppard)

**Deciders**: Ben Sheppard (Ben-Sheppard), p-wunderlich

**Status**: Proposed

**Purpose**: Record that a host mirrors only the catalogue types that it uses, and treats the other catalogue types as unknown names. This ADR supersedes [ADR-0054](0054-hub-resource-types-get-zeebe-protocol-counterparts.md).

**Audience**: CSL maintainers, and Orchestration Cluster, Hub and Optimize engineers who add resource types or permission types.

## Context

[ADR-0008](0008-authz-enum-ownership-and-layered-usage.md) makes the CSL `AuthorizationResourceType` and `PermissionType` enums the canonical catalogue. The catalogue is the full list of resource types and permission types. The Zeebe engine in the Orchestration Cluster (OC) keeps its own protocol enums for serialization stability. `AuthzModelMapper` in OC translates between the two by name. ADR-0008 requires that every protocol value has a CSL value.

[ADR-0054](0054-hub-resource-types-get-zeebe-protocol-counterparts.md) added a rule: each Hub resource type also gets a protocol counterpart in OC. Its reason was that OC must know every type to reject the Hub types for its own resources.

CSL 2.0.0 added 15 Hub resource types and 7 permission types ([#872](https://github.com/camunda/camunda-security-library/pull/872)). The work to add the counterparts in OC ([camunda/camunda#72890](https://github.com/camunda/camunda/pull/72890)) showed three problems:

- OC records store a resource type or permission type as its name, in the log and in the RocksDB state. After a release, a record can contain the name of each protocol constant. OC must then keep the constant, or it cannot replay those records. To remove it needs a migration.
- OC must keep each type that it does not use out of its REST API, its configuration, its default roles and its policy sync. Each new type of another product forces a protocol change and an OC release.
- OC does not need to know a Hub type to reject it. An unknown name gives the same result. Hub can also run a newer catalogue than OC, so OC must handle unknown names in all cases.

## Decision

**D1. A host mirrors only the catalogue types that it uses.**
A catalogue type that a host does not use gets no counterpart in that host. For OC, this means no protocol constant. This narrows the obligation in ADR-0008: a new catalogue value gets a protocol counterpart only when OC uses it. The mapping rule stays in one direction: every protocol value has a CSL value.

**D2. A host treats a catalogue type that it does not mirror as an unknown name.**
Hub types are not a special case. Each entry point that receives catalogue values from outside the host handles an unknown name. In OC, these entry points are:

- Configured authorizations reject an unknown resource type or permission type.
- Hub policy sync ignores an authorization, or an authorization delete, on an unknown resource type, and logs it. It rejects the change set for each other unknown name. This includes an unknown permission type on a known resource type, because to ignore it can leave an older, broader grant in place.
- The REST API accepts only its own enum.

**D3. CSL keeps the complete catalogue.**
The other decisions in ADR-0008 stay in effect. Hub reads all types from CSL.

**D4. This ADR supersedes ADR-0054.**

## Alternatives considered

- **Mirror every catalogue type, and mark the types that the host uses.** This is ADR-0054. The first version of camunda/camunda#72890 implemented it with an allow-list. Rejected: after a release, OC must keep each constant because records can contain its name, each type of each product forces a protocol change in each host, and the host must still handle unknown names when the versions differ.
- **Hosts own their catalogues ([ADR-0052](0052-hosts-own-the-authorization-type-catalogues.md)).** The team rejected this before because of capacity. This ADR does not reopen it. CSL stays the owner of the catalogue. This ADR only removes the obligation to mirror types that a host does not use.

## Consequences

- The OC protocol enums hold only OC types. No record in the OC log or the RocksDB state can contain the name of a Hub type, so OC has no Hub type to keep for replay.
- To add a type that only another product uses is a CSL change only. It needs no OC change and no OC release.
- `AuthzModelMapperTest` in OC checks the mapping in one direction. `AuthzModelMapper.toProtocolIfKnown` takes a CSL value and returns its protocol counterpart. If the CSL value has no counterpart, it returns an empty result and not an exception. The entry points in D2 use this empty result to find an unknown name.
- Hub policy sync ignores a misspelt resource type and logs it. A misspelt permission type on a known resource type still rejects the change set.
- If OC later uses a type that only Hub uses now, OC adds the counterpart at that time, as for each new type.
- [camunda/camunda#72245](https://github.com/camunda/camunda/issues/72245) closes without implementation.

## Source

- The review discussion on [camunda/camunda#72890](https://github.com/camunda/camunda/pull/72890#discussion_r4870813559).
- [ADR-0008](0008-authz-enum-ownership-and-layered-usage.md), [ADR-0052](0052-hosts-own-the-authorization-type-catalogues.md), [ADR-0054](0054-hub-resource-types-get-zeebe-protocol-counterparts.md).
- [#872](https://github.com/camunda/camunda-security-library/pull/872), [camunda/camunda#72245](https://github.com/camunda/camunda/issues/72245).
