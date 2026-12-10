# ADR-0056: Hosts read the principal claims from the authentication configuration

**DRI**: Patrick Wunderlich (p-wunderlich)

**Deciders**: Patrick Wunderlich (p-wunderlich), Sebastian Bathke (megglos)

**Status**: Accepted (3.1.0)

**Purpose**: Defines how a host gets the principal claims of an OIDC provider. Partly supersedes ADR-0034.

**Audience**: CSL maintainers, and host engineers who build claim converters themselves.

## Context

A named provider (`providers.oidc.<id>`) uses the value of the default slot (`oidc.*`) for each of `username-claim`, `client-id-claim` and `prefer-username-claim` that it does not set ([ADR-0034](0034-named-providers-inherit-principal-claims.md)). ADR-0034 tells a host to apply this rule with `OidcPrincipalClaims.resolve(provider, defaultSlot)`.

Thus each host must find the correct default slot for each provider. The getters of `OidcConfiguration` stay available, and they give the defaults (`sub`, no client-id claim, `false`) for a claim that a named provider does not set. A host that reads the getters of a named provider gets an incorrect principal. A user resolves to `sub`, and an M2M client resolves to a user. The user or the client loses its permissions, and no error occurs (camunda/camunda#65633).

The groups claim does not have this problem. `AuthenticationConfiguration#getGroupsClaim(issuer)` applies the inheritance of `groups-claim` in CSL, and the host does not see the default slot.

`AuthenticationConfiguration` holds the default slot and the named providers of one scope. Thus it can apply the rule of ADR-0034 without help from the host.

## Decision

**D1. `AuthenticationConfiguration` gives the principal claims.** `defaultPrincipalClaims()` gives the principal claims of the default slot. `getPrincipalClaims(registrationId)` gives the principal claims of the provider with this registration ID, with the rule of ADR-0034.

**D2. Hosts use these methods.** A host that builds claim converters itself gets the principal claims from the `AuthenticationConfiguration` that holds the provider. The host does not read the principal claims from the getters of a named provider. A host that pairs a provider with the default slot of another configuration cannot use D1. That host calls `OidcPrincipalClaims.resolve`, which stays public.

**D3. The lookup uses the providers of the client registrations.** `getPrincipalClaims` looks at the named providers first, and then at the registration ID of the default slot. The default slot is a provider only when it has a `client-id`. A named provider with the registration ID of the default slot replaces the default slot. Both rules are the same as in `ScopedClientRegistrationFactory#flatten`.

**D4. An unknown registration ID is an error.** `getPrincipalClaims` throws `IllegalArgumentException` for a registration ID that no provider has. A fallback to the default slot gives a host the wrong claims without an error. Context describes this failure. The registration ID must come from this configuration. A registration that a host adds elsewhere has no principal claims here.

**D5. No lookup by issuer.** The bearer routing of CSL (`IssuerOwnership`) is in the `spring-boot-starter` module, and `api` cannot use it. A lookup by issuer in `api` can select a provider that is different from the provider that CSL selects. Add a lookup by issuer when a host needs one.

## Supersedes

| Superseded statement | Record | Now |
|---|---|---|
| Hosts use `OidcPrincipalClaims.resolve` where they build claim converters from providers themselves | ADR-0034 | Hosts use `AuthenticationConfiguration#getPrincipalClaims(registrationId)` and `#defaultPrincipalClaims()`. Only a host that pairs a provider with the default slot of another configuration uses `OidcPrincipalClaims.resolve` (D2) |

All other decisions of ADR-0034 stay in force. `OidcPrincipalClaims.resolve` stays public, and CSL uses it in the methods of D1.

## Consequences

- A host does not pair a provider with a default slot. Thus it cannot select an incorrect default slot.
- A host can find direct reads of the getters with a static check, for example an ArchUnit rule. The Orchestration Cluster adds such a rule (camunda/camunda#65737).
- The getters of `OidcConfiguration` do not change. Their Javadoc refers to the new methods.

## Alternatives considered

- **Keep ADR-0034 as it is.** Rejected. Each host must then prevent direct reads of the getters itself.
- **A lookup by issuer in `api`.** Rejected for now (D5).
- **A fallback to the default slot for an unknown registration ID.** Rejected (D4).
- **Deprecate the getters.** Rejected. The getters are correct for the default slot and for code that copies a configuration.

## Source

- [ADR-0034](0034-named-providers-inherit-principal-claims.md)
- [ADR-0040](0040-derive-groups-modes-from-every-oidc-provider.md)
- camunda/camunda-security-library#945
- camunda/camunda#65737
