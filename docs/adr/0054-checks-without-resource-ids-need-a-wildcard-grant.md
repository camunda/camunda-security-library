# ADR-0054: A check without resource IDs needs a grant on all resources

**DRI**: Ben Sheppard (Ben-Sheppard)

**Deciders**: Ben Sheppard (Ben-Sheppard)

**Status**: Accepted (1.5.0)

**Purpose**: Defines what an authorization check means when its requirement names no resource IDs or no resource property names.

**Audience**: CSL maintainers, and OC and Hub engineers who build `RequiredAuthorization` values or map authorization rejections.

## Context

A `RequiredAuthorization` pairs a resource type with a permission type. It can also name resource IDs or resource property names. `AuthorizationService` checks each named ID against the grants of the principal. Before this decision, a check with no IDs did not read the grants. It allowed every principal, and it did not check the resource type or the permission type. A property-based check without property names also allowed every principal. This was fail-open: a requirement such as "create a process instance" with no IDs gave access to a principal without grants.

In Camunda 8.9, the engine used a different rule. A request without resource IDs needed a grant on all resources (`*`) for its resource type and permission. CSL did not keep this rule when it took over the check ([ADR-0014](0014-unified-authz-framework-in-core.md)). An audit of OC found no caller that depends on the allow. OC already passes `*` as the resource ID when it means "any resource".

## Decision

**D1. A check without resource IDs needs a grant on all resources (`*`) for its resource type and permission type.**
A requirement with no IDs, or an empty ID list, means "this operation on any resource of this type". Thus the principal must hold a grant on `*`. A grant on one resource ID is not sufficient. This restores the Camunda 8.9 rule.

**D2. A property-based check without resource property names is evaluated by resource ID.**
It uses the resource IDs of the requirement, or the ID its `resourceIdSupplier` finds for the resource. If there are none, it uses `*`, as in D1. This is also true for a resource type with a `ResourceAttributeExtractor` ([ADR-0041](0041-conditional-memberships.md)) when the requirement has no IDs, no supplier and no property names. There, only global roles count, because the conditions of a membership say nothing about all resources. A check never allows without a grant while authorization is enabled. A property-based check with property names does not change.

**D3. A requirement that cannot be evaluated fails fast.**
A requirement without a resource type or a permission type throws `IllegalArgumentException`, on every overload and every path. The check does not allow or deny it silently.

**D4. A denied check without resource IDs names `*` as the resource.**
The rejection is `AuthorizationRejection.Permission(type, permission, "*")`, or `AuthorizationRejection.Tenant("*")` for the `TENANT` resource type. Hosts map it as they map a denied `*` check today. A `null` resource ID would break host rejection mappers that read the ID.

## Alternatives considered

- **A setting, off by default, that changes the allow into a deny.** This keeps the fail-open rule for each host that does not set it. The audit found no caller that needs the allow, so the setting has no user.
- **Deny every check without resource IDs.** This removes a valid question: "Can this principal do this operation on any resource?" A grant on `*` must answer yes to that question.

## Consequences

- The change breaks a host that builds a requirement without IDs and depends on the allow. Such a host must grant `*`, or pass the resource IDs.
- With authorization disabled, every check still allows. The store is not read.
- The claims-based check now always resolves the claims. A resolver failure that the old allow skipped now occurs.
- A check without IDs makes one more store query than before. The query is the same as a check on `*`.

## Source

- [camunda/camunda-security-library#749](https://github.com/camunda/camunda-security-library/issues/749)
- [ADR-0014: Unified authorization framework in core](0014-unified-authz-framework-in-core.md)
- Camunda 8.9 `AuthorizationCheckBehavior.isAuthorizedByScopes` (camunda/camunda, `stable/8.9`)
