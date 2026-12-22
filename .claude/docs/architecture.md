# Architecture

## Module / Package Map

The CSL is a multi-module Maven library. Modules will be added as implementation progresses — update this map when they are.

- `api/` — Public, host-facing surface: model records adopters consume (`api/model/`), context interfaces hosts implement (`api/context/`), and configuration records bound by Spring in the starter (`api/model/config/`). No dependencies on `core/`.
- `core/` — Framework-free domain logic and port interfaces. For new code, contracts live under `port/in/` and `port/out/`. Depends on `api/` so port signatures can speak the public model types directly. Zero Spring or zeebe-protocol dependencies (enforced by `DomainArchTest`).
- `spring-boot-starter/` — Spring configuration classes for filter chains, authentication beans, and related infrastructure. **No Spring Boot auto-configuration is registered by CSL** (see [ADR-0003](../../docs/adr/0003-no-spring-boot-auto-configuration.md)): there is no `AutoConfiguration.imports` file. Hosts opt in either by `@Import`ing individual configuration classes, or by activating the opt-in umbrella `CamundaSecurityAutoConfiguration` via `@ImportAutoConfiguration` / their own `AutoConfiguration.imports`. Every library-supplied bean has `@ConditionalOnMissingBean` so hosts can override individual beans without touching the configuration class.
- `client/` — Spring-free client that adds credentials (OIDC client credentials or Basic) to outgoing calls to CSL-protected services, behind `OutboundCredentialsProvider`. Java 8 (`--release 8`, see [client/README.md](../../client/README.md)); the token request uses the Nimbus OAuth SDK (`oauth2-oidc-sdk`); no dependency on any other CSL module (enforced by `ClientArchTest`). In the starter, `CamundaSecurityLibraryProperties` binds the named clients under `camunda.security.client.<name>.*`. `OutboundCredentialsConfiguration` builds the providers from them. See [ADR-0049](../../docs/adr/0049-spring-free-client-for-csl-protected-services.md).
- `typescript/security-client/` — The TypeScript package `@camunda8/security-client`. It logs in a user with the authorization code flow and PKCE for c8ctl and Desktop Modeler, stores the tokens, refreshes them and logs out. It is not a Maven module. It has its own npm build, tests, CI workflow (`.github/workflows/security-client.yml`) and npm release. It reads the discovery document of the Java side ([ADR-0056](../../docs/adr/0056-public-client-discovery-endpoint.md)). See [ADR-0060](../../docs/adr/0060-typescript-security-client-interface.md).

## Key Boundaries

- `core/` has zero framework dependencies — no Spring annotations, no JPA, no HTTP types. This boundary will be enforced by ArchUnit via `DomainArchTest` (planned in [#5](https://github.com/camunda/camunda-security-library/issues/5)).
- Inbound port implementations are services; outbound adapters implement outbound ports. Implementations never call each other directly.
- Dependency direction: `core` → `api`. The public types live in `api/`; `core` ports import them. Implementations (services, adapters) depend on the port contracts, not the reverse.
- `*Port` contracts speak domain types only; transport translation is the caller's responsibility
- Outbound adapter implementations must never leak infrastructure exceptions (JPA, SQL, HTTP client) into the domain

## Deployment Strategy Architecture

The CSL is embedded into host applications. Active capabilities are selected via configuration properties (not Spring profiles):

- **Authentication method**: `camunda.security.authentication.method=basic|oidc` selects the auth-mode chains.
- **API protection**: `camunda.security.authentication.unprotected-api=true|false` swaps the API protection chain for the dev-mode permit-all variant.
- **Deployment strategy** (`oc-standalone` / `oc-managed` / `hub`): design intent for the policy work; **no such property exists in the codebase yet** — neither the strategy names nor a binding type. Authentication is always active in every strategy. Authorization enforcement is always active for OC's read/check path; Hub and Optimize authorization still runs through Management Identity — see [rollout status](../../docs/architecture/02-current-state.md#21-rollout-status-at-a-glance).

**Important:** The CSL does not use Spring Boot auto-configuration (see [ADR-0003](../../docs/adr/0003-no-spring-boot-auto-configuration.md)). `@ConditionalOnProperty` annotations on configuration classes are present for future use but have no effect until the host explicitly `@Import`s the class. Nothing activates by simply adding the Maven dependency.

## Unified Policy Model

Shared across Hub and all OCs:

- `Organization` — top-level boundary
- `Tenant` — logical isolation within an organization
- `Role` — named set of permissions
- `Group` — collection of principals
- `MappingRule` — maps external identity attributes to internal roles/groups
- `Principal` — user or machine identity
- `Authorization` — granted permission scoped to a resource

Authorization levels: `ALL`, `TENANT`, `PHYSICAL_TENANT`.

### Permission Model: Resource -> Action

Every permission in CSL is expressed as a `Resource -> Action` pair — a resource type paired with
the operation a principal wants to perform on it. Two building blocks make up each side of the
pair:

- [`AuthorizationResourceType`](../../api/src/main/java/io/camunda/security/api/model/authz/AuthorizationResourceType.java)
  — the resource being acted on (e.g. `PROCESS_DEFINITION`, `USER_TASK`, `BATCH`). Each constant
  declares the set of `PermissionType`s that are meaningful for it via
  `getSupportedPermissionTypes()`.
- [`PermissionType`](../../api/src/main/java/io/camunda/security/api/model/authz/PermissionType.java)
  — the action being requested (e.g. `READ_PROCESS_INSTANCE`, `UPDATE_USER_TASK`,
  `CREATE_BATCH_OPERATION_CANCEL_PROCESS_INSTANCE`).

**Rule for new types and permissions.** Use this rule for every host, when you add to the
catalogue:

- A subordinate entity is its own resource type when it has its own ID, its own lifecycle, and its
  own endpoints. Examples: `COMMENT`, `WORKSPACE_MEMBERSHIP`.
- It is a permission on the parent when it is an action on the parent or a state of the parent.
  Examples: `REQUEST_REVIEW` and `SUBMIT_REVIEW` on `PROJECT_SNAPSHOT`, `SHARE` on `FILE`.
- Use the same permission name again on different types when the action is similar. CSL always
  checks a permission together with its resource type, so each pair is a separate grant. Write
  the meaning for each type in the type's issue. Example: `RESTORE` on `FILE` undoes a delete, and
  `RESTORE` on `FILE_VERSION` makes that version the latest state.

[`RequiredAuthorization<T>`](../../core/src/main/java/io/camunda/security/core/auth/RequiredAuthorization.java)
pairs the two into what a caller must have for an operation to be allowed, and can scope that
requirement three ways:

- statically, via `resourceIds()` (a fixed list of IDs known up front) — the only scoping
  mechanism the scope-based `AuthorizationCheckPort#check(authentication, requiredAuthorization)`
  overload (below) evaluates.
- dynamically, via `resourceIdSupplier()` (a `Function<T, String>` that would derive the ID from
  the runtime document) — settable via the builder and readable through its own accessor (which is
  all the existing `RequiredAuthorizationTest` assertions exercise, along with the `with*` copy
  methods that carry it forward). Only the property-based `check(authentication,
  requiredAuthorization, resource)` reads it, and only when it has no resource IDs.
- by property, via `resourcePropertyNames()` (e.g. `"assignee"`) — evaluated by
  `AuthorizationService`, but through its separate property-based
  `check(authentication, requiredAuthorization, resource)` overload, not the resource-ID path
  above (see below).

`RequiredAuthorization` only *describes* what is required — it carries no logic to grant or deny
anything. Evaluating it against what a principal actually has is
[`AuthorizationService`](../../core/src/main/java/io/camunda/security/core/authz/AuthorizationService.java)'s
job, the default `AuthorizationCheckPort` implementation:

- If authorization is disabled globally, every check passes.
- If the `RequiredAuthorization` has no `resourceIds()` at all (`hasAnyResourceIds()` is `false`),
  the principal needs a grant on all resources (`*`) for the resource type and permission type.
  Without it, the check returns `AuthorizationRejection.Permission(type, permission, "*")`,
  or `AuthorizationRejection.Tenant("*")` for the `TENANT` resource type.
- If it has IDs, for every ID in `resourceIds()`, [`AuthorizationChecker`](../../core/src/main/java/io/camunda/security/core/authz/AuthorizationChecker.java)
  asks the host-implemented
  [`AuthorizationScopeRepositoryPort`](../../core/src/main/java/io/camunda/security/core/port/out/AuthorizationScopeRepositoryPort.java)
  whether the principal (resolved to its user/client/group/role/mapping-rule IDs) holds a granted
  `AuthorizationScope` covering that ID *or* the wildcard resource ID, for the required
  `resourceType` + `permissionType`. Every ID must be covered; the first uncovered one denies the
  whole check.
- The property-based path (`AuthorizationCheckPort#check(authentication, requiredAuthorization,
  resource)`): for a resource type without a `ResourceAttributeExtractor`, it differs as follows. If
  the `RequiredAuthorization` has no `resourcePropertyNames()`, this path checks the resource IDs as
  above. It uses `resourceIds()`, or the ID that `resourceIdSupplier()` finds for the resource. It
  uses `*` when there is no ID. It never allows without a grant. When it does have declared
  property names, the check passes only when the principal holds a
  stored `PROPERTY`-matcher `AuthorizationScope` for one of them, *and* a registered
  [`PropertyAuthorizationEvaluator`](../../api/src/main/java/io/camunda/security/api/context/PropertyAuthorizationEvaluator.java)
  for that property name confirms the concrete resource matches (e.g. the caller is the resource's
  `assignee`). Neither condition alone is sufficient.

Note: [`Authorization`](../../api/src/main/java/io/camunda/security/api/model/authz/Authorization.java)
is a separate record describing the "data shape" a host's authorization store holds (it even uses
a distinct, if currently identical, `ResourceType` enum rather than `AuthorizationResourceType`).
Per its own Javadoc, it carries no behaviour and is not what the checker above operates on — the
live check path works over `AuthorizationScope` records returned by
`AuthorizationScopeRepositoryPort`, not over `Authorization` instances.

**Worked examples**, each built via `RequiredAuthorization.Builder`:

1. `PROCESS_DEFINITION -> READ_PROCESS_INSTANCE`, scoped to specific process definition IDs known
   up front — evaluated by the resource-ID path above:

   ```java
   RequiredAuthorization.of(b -> b.processDefinition().readProcessInstance().resourceIds(ids));
   ```

2. `USER_TASK -> READ`, scoped by property rather than by resource ID — `authorizedByAssignee()`
   declares that a stored `PROPERTY`-matcher grant for `"assignee"` satisfies this requirement (see
   `RequiredAuthorizationTest`/`ResourceAccessChecksTest` for the same pattern). With no
   `resourceIds()`, the property-based `check(authentication, requiredAuthorization, resource)`
   overload evaluates the property scoping. The scope-based `check(authentication,
   requiredAuthorization)` overload needs a grant on `*` for `USER_TASK -> READ`:

   ```java
   RequiredAuthorization.of(b -> b.userTask().read().authorizedByAssignee());
   ```

3. `BATCH -> CREATE_BATCH_OPERATION_CANCEL_PROCESS_INSTANCE`, with a resource ID supplied via
   `resourceIdSupplier`. Only the property-based overload reads the supplier; the scope-based
   overload has no resource, so it needs a grant on `*` unless `resourceIds()` is populated.
   `ExampleBatchOperationRequest` here is an illustrative
   caller-defined document type (the generic `T`), not a class that exists in this repository:

   ```java
   RequiredAuthorization.<ExampleBatchOperationRequest>of(
       b -> b.batchOperation()
           .permissionType(PermissionType.CREATE_BATCH_OPERATION_CANCEL_PROCESS_INSTANCE)
           .resourceIdSupplier(ExampleBatchOperationRequest::processDefinitionId));
   ```

**Authorization levels.** `ALL`, `TENANT`, and `PHYSICAL_TENANT` (introduced above under "Unified
Policy Model") are part of the wider Hub/OC policy-propagation model — they appear as the
`authorization_level` field on the `EntityRevision` and `PolicyVersionChange` propagation records
in the conceptual schema at
[05-building-block-view.md §5.3.4](../../docs/architecture/05-building-block-view.md), not as a
field on any type in this repository. Grepping this codebase for `AuthorizationLevel` or
`PHYSICAL_TENANT` turns up nothing outside documentation: `RequiredAuthorization`, `Authorization`,
and `AuthorizationScope` have no notion of a level today, and the resource-ID check path described
above only ever distinguishes a wildcard resource ID from a specific one — it does not know
whether a specific ID happens to name a logical tenant, a physical tenant, or something else. How
(or whether) an incoming `authorization_level` gets projected into a specific resource ID on the
`AuthorizationScope`s a host's `AuthorizationScopeRepositoryPort` returns is a decision for that
projection step, outside CSL's own check logic — CSL's `RequiredAuthorization` → `AuthorizationScope`
check only ever sees the resulting resource ID, not the level it came from.

## Data Flow

### Policy propagation (Hub → OC) — target design, not yet implemented

Authentication is shipped across Hub, OC, and Optimize; OC's authorization *read* path is shipped
behind `AuthorizationCheckPort` (ADR-0014). The flow below — Hub → OC policy distribution and the
OC → engine forwarding step — is design-target only: `EngineCommandPort` is not yet defined in
`core/port/out/`, and no outbox/dispatch mechanism exists yet. See
[rollout status](../../docs/architecture/02-current-state.md#21-rollout-status-at-a-glance).

```
Policy change committed in Hub
  → PolicyVersion created (organization + cluster scoped)
  → Outbox event recorded in same transaction
  → Hub dispatcher sends POLICY_SNAPSHOT to target OC
  → OC Camunda Security Library receives and applies snapshot
  → OC forwards identity state as engine commands (via EngineCommandPort, not yet defined)
  → Engine persists to primary storage (RocksDB)
  → Exporter writes to secondary storage (ES/OS/RDBMS)
```

### Request authorization (OC)

```
Caller invokes a `*Port` method with domain types
  → `port/in/` (`*Port` interface — the library's inbound entry point)
  → `*Service` (domain service — executes authorization logic against local policy projection)
  → `port/out/` (outbound `*Port` interface for policy/identity lookups)
  → `*Adapter` (reads from local store or external systems)
```

## Where New Code Goes

- Domain logic → `core/`
- Public models and config → `api/model/` (adopters need to understand these)
- New inbound use case → define the `*Port` interface in `core/port/in/`, implement it as a responsibility-named service (typically in `spring-boot-starter/`)
- New persistence operation → define the outbound `*Port` interface in `core/port/out/` first, then implement it as an adapter
- New external integration → define the outbound `*Port` interface in `core/port/out/` first, then implement it as an adapter
- Configuration classes (non-record classes bound via `@ConfigurationProperties`):
  - **Data model** (plain, no Spring deps): `api/model/config/` — e.g., `AuthenticationConfiguration`, `OidcConfiguration`
  - **Spring binding logic**: `spring-boot-starter/` — @ConfigurationProperties binds `api/model/config/` classes
- Configuration, default beans, conditional activation → `spring-boot-starter/` (under `io.camunda.security.spring.*`). Use plain `@Configuration`, not `@AutoConfiguration` — only the umbrella `CamundaSecurityAutoConfiguration` carries that annotation, and it is intentionally left out of `AutoConfiguration.imports`. Do not register library configuration classes in `AutoConfiguration.imports`; hosts opt in via `@Import` of individual classes or `@ImportAutoConfiguration(CamundaSecurityAutoConfiguration.class)`. When adding a new library configuration class, also add it to the umbrella's `@Import` list (and to `CamundaSecurityAutoConfigurationTest`).
  - **Exception:** the `client` config types are immutable final classes (Java 8) outside `api/model/config/` ([ADR-0049](../../docs/adr/0049-spring-free-client-for-csl-protected-services.md)).

## What Not to Touch

- Domain contracts (`port/in/`, `port/out/`, and model records) must never import from service or adapter implementation packages.
- `*Port` interfaces are contracts; changing a signature requires updating every service or adapter that satisfies it.
- ADRs in `docs/adr/` are historical records — do not modify decided ADRs. Add new ADRs for new decisions.
- Generated code (if any) — edit the source definitions, not the output
