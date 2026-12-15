# Camunda Security Library (CSL)

The Camunda Security Library is a unified identity and authorization library for the [Camunda 8](https://camunda.com/) platform. It replaces two separate identity stacks — OC Identity (embedded in each Orchestration Cluster) and Management Identity (a standalone service for Web Modeler, Console, and Optimize) — with a single, shared implementation.

## Why

Camunda currently maintains two independent identity stacks that solve the same problem in different ways. This creates real costs:

- **Capability gaps** — identity features are implemented twice, or only in one stack, creating inconsistencies that confuse customers and generate avoidable support tickets.
- **Silent configuration drift** — configuration that works in one stack can silently fail or behave differently in the other, leading to long debugging cycles.
- **Double maintenance burden** — two codebases to test, maintain, and audit for compliance, with behavior diverging over time.
- **Integration friction** — Hub integration would require a third implementation path unless the underlying stacks are unified first.

The CSL solves this by implementing authentication, authorization, policy authoring, and policy propagation once. Hub and every Orchestration Cluster embed the same library, configured for their deployment context.

For customers: one set of concepts, one configuration surface, one place to look when something goes wrong.
For the platform team: one codebase to maintain, one security surface to audit, one upgrade path.

## Architecture

The CSL is a **hexagonal (ports and adapters) Spring Boot library** embedded into host applications (Hub, Orchestration Clusters, Optimize). For new code, interfaces in the core should be modeled as ports: inbound ports model use cases, and outbound ports model dependencies on persistence, IdP clients, engine commands, and outbox delivery. Host applications provide adapters that implement those outbound ports.

No host-specific code leaks into the library domain. Swapping a database, replacing an IdP client, or adding a new deployment topology requires only a new adapter.

### Module boundaries

- `core`: internal domain + hexagonal ports used by the library implementation.
- `api`: public consumer-facing types intended to be imported by host applications.
  - Put shared public models in `api/model` (for example `CamundaAuthentication`).
  - Put shared public context/helper contracts in `api/context` (for example holders, providers, converters).
- `spring-boot-starter`: Spring configuration classes for authentication filter chains, activated by explicit `@Import` — no auto-configuration, see [ADR-0003](docs/adr/0003-no-spring-boot-auto-configuration.md).
- `client`: Spring-free client that adds credentials (OIDC client credentials or Basic) to outgoing calls to CSL-protected services, see [ADR-0049](docs/adr/0049-spring-free-client-for-csl-protected-services.md) and [the usage guide](docs/adopters/outbound-client.md).
- `adapters` *(planned)*: non-Spring infrastructure adapter code for environments that do not use Spring Boot.

Rule of thumb: if a type is a hexagonal inbound or outbound port, keep it in `core`. Use `api` for public adopter-facing models and helper/context contracts that are not hexagonal ports.

### Deployment Strategies

Active capabilities are selected via a **deployment strategy configuration property** (not Spring profiles). **Not yet implemented:** no such property exists in the codebase yet — the strategy names below are design intent, and Authoring/Outbox Dispatch/Engine Projection are all still under development — see the [rollout status table](docs/architecture/02-current-state.md#21-rollout-status-at-a-glance).

| Strategy | Policy Authority | Authoring | Outbox Dispatch | Engine Projection |
|---|---|---|---|---|
| `oc-standalone` | OC (local source of truth) | Yes | No | Yes |
| `oc-managed` | Receives from Hub | No (read-only) | No | Yes |
| `hub` | Hub (central source of truth) | Yes | Yes | No |

> **Note:** The property values above carry an `oc-` prefix; a rename to the shorter names (`standalone`, `managed`) is planned.

Authentication is **always active** in every strategy. Authorization enforcement is always active for
OC's read/check path; Hub and Optimize authorization still runs through Management Identity — see
[rollout status](docs/architecture/02-current-state.md#21-rollout-status-at-a-glance).

### Unified Policy Model

A single policy model is shared across Hub and all Orchestration Clusters:

In CSL, a **Policy** is the effective access configuration for a scope, built from roles, groups, mapping rules, principals, and authorizations.

- **Organization** — top-level tenant boundary
- **Tenant** — logical isolation within an organization
- **Role** — a named set of permissions
- **Group** — a collection of principals
- **Mapping Rule** — maps external identity attributes to internal roles/groups
- **Principal** — a user or machine identity
- **Authorization** — a granted permission scoped to a resource

Iteration one starts with explicit modeling of roles, groups, mapping rules, principals, and authorizations. If future requirements demand a higher-level aggregate, we can evolve this into a first-class `Policy` entity without changing the core concepts above.

Authorizations have three authorization levels: `ALL`, `TENANT`, or `PHYSICAL_TENANT`.

## Getting Started

The library ships as a Spring Boot starter. Hosts include the artefact, import the configuration they want, and set a few properties; the central security filter chains plus their dependencies (JWT decoder, OAuth2 client beans, default failure handler) are then wired for them. Nothing activates from adding the dependency alone.

```xml
<dependency>
  <groupId>io.camunda</groupId>
  <artifactId>camunda-security-library-spring-boot-starter</artifactId>
  <version>${camunda.security.library.version}</version>
</dependency>
```

```yaml
camunda:
  security:
    authentication:
      method: oidc                                            # or "basic"
      oidc:
        issuer-uri: https://login.example.com/realms/camunda
        client-id: camunda-app
        client-secret: ...
```

The only mandatory host-supplied bean is a `SecurityPathPort` that declares which paths are API, webapp, and unprotected. Everything else — JWT decoder, client registration, OAuth2 client manager, RFC 7807 problem-detail failure handler — is library-supplied with `@ConditionalOnMissingBean` so hosts override any layer by registering their own bean.

See [`docs/adopters/security-filter-chains.md`](docs/adopters/security-filter-chains.md) for the full configuration reference, extension hooks, and migration guide. Design rationale lives in [ADR-0003](docs/adr/0003-no-spring-boot-auto-configuration.md).

## Related

- [Tracking issue — camunda/product-hub#3607](https://github.com/camunda/product-hub/issues/3607)
- [Architecture vision — camunda/camunda#49865](https://github.com/camunda/camunda/issues/49865)
- [Common Identity Stack — camunda/product-hub#3412](https://github.com/camunda/product-hub/issues/3412)

## License

Except for the folders `schemas/` and `typescript/security-client/`, which are licensed under the Apache License 2.0 (see the LICENSE files in those folders), this repository is licensed under the Camunda License 1.0.
The Apache License 2.0 text is in [`schemas/LICENSE`](schemas/LICENSE). The Camunda License 1.0 text is in [`LICENSE`](LICENSE).

The Camunda License is also at [legal.camunda.com](https://legal.camunda.com/).
