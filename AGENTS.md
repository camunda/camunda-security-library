# Camunda Security Library (CSL)

A unified identity and authorization library for the Camunda 8 platform. The CSL is embedded as a hexagonal Spring Boot library into host applications (Hub, Orchestration Clusters) — it is not a standalone service.

## Stack

- Java 21 / Spring Boot 4 / Spring Web MVC / Maven 3.9 (the `client` module: Java 8, see [client/README.md](client/README.md))
- TypeScript (`typescript/security-client`): the npm package `@camunda8/security-client` for user login in c8ctl and Desktop Modeler. Node.js, no Maven module. See [ADR-0060](docs/adr/0060-typescript-security-client-interface.md) and the [package README](typescript/security-client/README.md).
- Architecture: Hexagonal (ports and adapters)
- Testing: JUnit 5, Mockito, AssertJ, ArchUnit, Testcontainers, Pact
- Formatting: Google Java Format (Spotless)

## Architecture

Hexagonal (ports and adapters). The domain has zero framework dependencies — enforced by ArchUnit.

All persistence, IdP clients, engine commands, and outbox delivery sit behind outbound `*Port` contracts defined in the library core. Host applications (Hub, OC) provide outbound adapter implementations. No host-specific code leaks into the library domain.

Public consumer-facing types are exposed from the `api` module:

- `api/model`: public models used by adopters (for example authentication context records)
- `api/context`: public context/helper contracts used by adopters (for example holders/providers/converters)

Outbound calls to CSL-protected services use the `client` module (not a hexagonal port, see [ADR-0049](docs/adr/0049-spring-free-client-for-csl-protected-services.md)). It is plain Java with no Spring and no dependency on other CSL modules. In the starter, `CamundaSecurityLibraryProperties` binds the named clients under `camunda.security.client.<name>.*`. `OutboundCredentialsConfiguration` builds the providers from them.

### Deployment Strategies

Active capabilities are selected via a deployment strategy configuration property (not Spring profiles). **Not yet implemented:** no such property exists in the codebase yet — the strategy names below are design intent, and Authoring/Outbox Dispatch/Engine Projection are all still under development — see [rollout status](docs/architecture/02-current-state.md#21-rollout-status-at-a-glance).

| Strategy | Policy Authority | Authoring | Outbox Dispatch | Engine Projection |
|---|---|---|---|---|
| `oc-standalone` | OC (local SoT) | Yes | No | Yes |
| `oc-managed` | Receives from Hub | No (read-only) | No | Yes |
| `hub` | Hub (central SoT) | Yes | Yes | No |

Authentication is always active in every strategy. Authorization enforcement is always active for
OC's read/check path; Hub and Optimize authorization still runs through Management Identity — see
[rollout status](docs/architecture/02-current-state.md#21-rollout-status-at-a-glance).

> **Note:** The property values above carry an `oc-` prefix; a rename to the shorter names (`standalone`, `managed`) is planned.

### Unified Policy Model

Shared across Hub and all OCs: `Organization`, `Tenant`, `Role`, `Group`, `MappingRule`, `Principal` (User + Machine), `Authorization`. Authorization levels: `ALL`, `TENANT`, `PHYSICAL_TENANT`.

In CSL, a policy is the effective access configuration derived from those building blocks. Iteration one models roles/groups/mapping rules/principals/authorizations directly; introduce a first-class `Policy` aggregate only if future requirements require it.

## Key Conventions

- **Models:** always Java records (never mutable classes)
- **Config classes:** cannot be records (Spring `@ConfigurationProperties` needs mutability) Exception: the `client` module uses immutable final classes for its config types, because it targets Java 8, see [ADR-0049](docs/adr/0049-spring-free-client-for-csl-protected-services.md).
- **Sealed by default:** all production classes must be `final` unless they are intentional extension points
- **No auto-configuration by default:** Configuration classes in `spring-boot-starter/` are plain `@Configuration` classes that host applications activate by explicit `@Import`. Do NOT register classes in CSL's own `META-INF/spring/org.springframework.boot.autoconfigure.AutoConfiguration.imports` — nothing must activate automatically from adding the dependency. The single exception is the opt-in umbrella `CamundaSecurityAutoConfiguration`, which is annotated `@AutoConfiguration` but deliberately left out of `AutoConfiguration.imports`; hosts activate it explicitly via `@ImportAutoConfiguration(CamundaSecurityAutoConfiguration.class)` or by listing it in their own imports file. See ADR-0003.
- **`@ConditionalOnMissingBean`:** every library-supplied default bean must have `@ConditionalOnMissingBean` so a host that imports the configuration can still override individual beans.
- **No `System.out.print`:** use SLF4J (`LOG.debug/info/warn/error`)
- **All new classes must have tests**

### Naming

An interface is always a `Port`. Use `port/in/` for inbound ports and `port/out/` for outbound ports. `Adapter` is reserved for implementations of outbound ports.

- Inbound port interfaces: suffixed with `Port`, in `port/in/` (e.g., `GroupPort`)
- Inbound port implementations (business logic): named by responsibility, typically `*Service` (e.g., `GroupService`)
- Outbound port interfaces: suffixed with `Port`, in `port/out/` (e.g., `GroupPersistencePort`, `IdpClientPort`)
- Outbound port implementations (external-system I/O): suffixed with `Adapter` (e.g., `GroupPersistenceAdapter`, `IdpClientAdapter`)
- Never use `*Impl` as a naming convention for implementations
- **`core` has no notion of a physical tenant** — only an opaque *scope* key that a host maps to
  its own concept (a physical tenant, a base path, etc.); `core` never learns what a scope means.
  Host-facing types that assemble or resolve something per scope are conventionally prefixed
  `Scoped*` (e.g. `ScopedSessionStorePortProvider`, `ScopedWebSessionRepositoryFactory`,
  `ScopedAuthorizationCheckPortFactory`). Don't introduce tenant-flavored names (`*TenantPort`,
  `*PhysicalTenant*`) in `core` — that's the host's vocabulary, not the library's. See ADR-0013,
  ADR-0009, ADR-0019.

### Error Handling

- Domain exceptions carry business meaning and are defined in the domain layer
- Domain exceptions propagate out of `*Port` methods unchanged; callers are responsible for translating them to their transport
- Outbound adapter implementations must never leak infrastructure exceptions into the domain

### Logging

Good logs are the first line of defence when diagnosing production failures. Every change
that touches observable behaviour must leave enough signal to reconstruct what happened
without a debugger attached.

**Level discipline:**
- `DEBUG` — detailed flow tracing; expect it to be disabled in production. Use for
  operation entry/exit, intermediate state, and retry attempts.
- `INFO` — significant lifecycle events (e.g. snapshot applied, auth chain selected,
  strategy activated). Should be sparse enough to scan at a glance.
- `WARN` — recoverable unexpected conditions; the system continued but something was off.
- `ERROR` — failures requiring attention. Always include the exception and enough context
  to identify the affected entity.

**What to include in every non-trivial log statement:**
- The relevant entity identifiers (e.g. organisation ID, tenant ID, principal ID,
  strategy name) — as structured MDC fields where the module already uses MDC, otherwise
  inline in the message.
- The operation being attempted when a failure occurs, not just the exception class.

**What to avoid:**
- Secrets, tokens, passwords, or any PII — never log these at any level.
- `INFO`/`WARN`/`ERROR` in tight loops — use `DEBUG` with an `isDebugEnabled()` guard.
- Silent catch blocks — if you catch and do not rethrow, log at least at `WARN` with
  context explaining what was swallowed and why.

### Testing

- Unit tests for domain logic (no Spring context)
- Integration tests for adapters (`@SpringBootTest` or Testcontainers)
- Contract tests for APIs (Pact consumer-driven contracts)
- ArchUnit tests enforce hexagonal boundaries
- Mockito style: use `@ExtendWith(MockitoExtension.class)` with `@Mock` fields; use `@InjectMocks` when possible for the unit under test; avoid `Mockito.mock(...)` in new tests
- **No `Thread.sleep` in tests.** A fixed sleep is either too short (flaky) or too long (slow, for no reason), and says nothing when it fails. Wait on a condition with Awaitility (`await().atMost(...).until(...)`), or control the event yourself (e.g. a `CountDownLatch` that a fake endpoint waits on), or inject a controllable clock where the code accepts one. See ADR-0043.
- All new classes must have corresponding tests

### Writing style

All documentation, ADRs, Javadoc prose, and PR descriptions use Simplified Technical English (STE) in Plain mode. Claude Code loads the `simple-english` skill from `.claude/skills/simple-english`. Other agents read `.claude/skills/simple-english/SKILL.md`.

New and changed text must pass the self-check in that skill. Fix existing text when you change it. Do not rewrite it in bulk.

ADR field labels (`**DRI**`, `**Status**`) and decision headlines (`**D1. ...**`) are structure. They are allowed, although STE forbids bold. The prose under them follows STE.

## Key Commands

Commands will be documented as the build is established. Expect standard Maven conventions:

```
mvn clean install
mvn test
mvn test -pl <module> -Dtest=ClassName#methodName
mvn verify
```

## Workflow

- Branch naming: `<type>/<short-description>` (e.g., `feat/add-policy-model`)
- Commit format: Conventional Commits — `<type>(<scope>): <subject>`
- Breaking change: put `!` before the colon in the PR title and the commit header, and add a `BREAKING CHANGE:` footer. The release notes read only the PR title.
- Squash-merge to keep main history clean
- A pre-push hook will enforce quality gates before code reaches the remote

### User documentation

CSL is a library, but changes to it can surface as user-visible behaviour in the host
applications it is embedded in (security configuration, authentication flows, OIDC
settings, error responses, supported property values).

Before completing any PR:
1. Check whether the change affects anything a host-application operator or end-user
   would observe or configure.
2. If it does, identify the relevant section in
   [camunda/camunda-docs](https://github.com/camunda/camunda-docs) and add a note to
   the PR description: which page needs updating and what the update should say.
3. If the docs change is well-scoped (e.g. a new config property or changed default),
   include a concrete proposed diff or wording — don't leave it as "docs TBD".

Reviewers should treat a missing docs note for a user-visible change as a blocker,
the same way they would treat a missing test.

## Agent Workflows

Common AI-assisted workflows are documented in `docs/workflows/` and are usable by any agent:

| Workflow | File | Triggers |
|---|---|---|
| Orientation tour | `docs/workflows/tour.md` | "tour", "show me around", "what can I do here", "I'm new here" |
| Creating bug issues | `docs/workflows/bug-issues.md` | "track this bug", "this is broken", "the behavior should be X" |
| Creating feature issues | `docs/workflows/feature-issues.md` | "we should be able to", "add support for", "I want to be able to" |
| Creating task issues | `docs/workflows/tasks.md` | "track this task", "break this into tasks", "we need to implement X" |
| Documenting code | `docs/workflows/documenting-code.md` | "document this", "add docs for", "write documentation for" |
| Writing ADRs | `docs/workflows/adr.md` | "create an ADR", "document this decision", or before a fundamental, lasting architectural decision |

Claude Code users can invoke these as slash commands (`/tour`, `/bug`, `/feature`, `/task`, `/docs`) via `.claude/skills/`. The ADR command `/create-architecture-decision` comes from the actora plugin, not from `.claude/skills/`. When a trigger matches, other agents read the `docs/workflows/` file directly. `/tour` is the recommended starting point for anyone new to the repo. It links out to everything else.

### Features vs tasks

- **Feature** — a user-facing outcome ("users should be able to bulk-assign roles"). Often too large to deliver in a single reviewable PR.
- **Task** — a small, self-contained, independently mergeable unit of implementation work. Can be standalone, or one of several tasks that together deliver a feature. Each task must be safe to merge on its own without breaking the codebase.

When a feature is too large to land in a single small PR, break it into tasks and link them from the feature's Implementation Plan section.

### What makes an issue work for cold-start resolution

Every issue created via these workflows must be **self-contained** — a fresh session with no prior context must be able to read it and deliver a complete, correct result.

The **Location in Code** and **Acceptance Criteria** fields are what make the difference between an issue that requires a conversation and one that an agent can resolve cold. Be specific. "Fix the bug" is not an acceptance criterion. "Authorizations with authorization_level=PHYSICAL_TENANT are persisted during snapshot apply and a unit test covers this path" is.

## ADRs

Architecture decisions are documented in `docs/adr/`. Read these before making changes that touch architectural boundaries.

An ADR records a fundamental, lasting architectural decision. Write one when a change adds a new Maven module, or a new public contract (SPI) that host applications implement. Write one when a change chooses between viable architectural approaches or adds or replaces a runtime dependency. Write one when a change alters how deployment strategies, policy propagation, authentication, or authorization work. Also write one when a change alters data flow, storage patterns, or persistence shape, or sets a project-wide convention. Bug fixes, style-only changes, and internal refactors that keep all public behavior and set no new convention do not need an ADR.

Each new ADR has a `**DRI**` line and a `**Deciders**` line. The `**Deciders**` line lists the people who agreed the change. The process lives in [docs/workflows/adr.md](docs/workflows/adr.md). In Claude Code, use `/create-architecture-decision`. Number ADRs in sequence from the highest existing entry in `docs/adr/`. Add a link to the new ADR in [docs/architecture/09-architecture-decisions.md](docs/architecture/09-architecture-decisions.md) (§9.1).
