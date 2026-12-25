## 9. Architecture Decision Records

This unified architecture builds on existing identity arc42 docs and ADRs for OC Identity and Management Identity; those ADRs remain the canonical source for detailed trade-offs. The main new decisions here are:

- Use a shared hexagonal Camunda Security Library with SPIs for persistence, propagation, IdP, and OC commands; the engine runs the same CSL `core` directly rather than a separate, optional integration (see [ADR-0014](../adr/0014-unified-authz-framework-in-core.md)).
- Use Hub as policy SoT whenever present; OC-only deployments are treated as documented first-class modes, not afterthoughts.
- Ship a single shared Admin UI package, feature-gated by configuration for Hub vs OC, standalone vs Hub-managed.
- Make logical-tenant and Physical-Tenant support explicit in the core model and diagrams, not side effects.

### 9.1 Detailed ADRs

This section contains detailed Architectural Decision Records (ADRs) for the Camunda Security Library. Each ADR documents a specific decision, the context, alternatives considered, and consequences.

> When adding a new ADR file to `docs/adr/`, add a corresponding entry to this list.

- [ADR-0001: Placement of the Camunda Security Library (embedded vs standalone service)](../adr/0001-placement-of-the-security-gateway-framework.md)
- [ADR-0002: Frontend integration approach for Hub and Orchestration Cluster Admin UI](../adr/0002-frontend-integration-for-hub-and-oc.md)
- [ADR-0003: Security configuration: chain catalog and explicit host activation](../adr/0003-no-spring-boot-auto-configuration.md)
- [ADR-0004: Admin-user setup SPIs (`AdminUserPresencePort`, `AdminUserMissingHandlerPort`)](../adr/0004-admin-user-setup-spis.md)
- [ADR-0005: Lazy-load membership fields on `CamundaAuthentication`](../adr/0005-lazy-load-authentication-memberships.md)
- [ADR-0006: Additive multi-IdP OIDC configuration with an issuer-aware `JwtDecoder`](../adr/0006-multi-idp-oidc-configuration.md)
- [ADR-0007: OIDC UserInfo — the login-time `userInfoEnabled` toggle and request-time claim augmentation](../adr/0007-oidc-user-info-enabled-toggle.md)
- [ADR-0008: CSL authz enums as the canonical source for Service, Search, Exporter, and Persistence layers](../adr/0008-authz-enum-ownership-and-layered-usage.md)
- [ADR-0009: Own the web-session lifecycle behind `SessionStorePort`, with one session filter per surface and one OIDC logout handler per chain](../adr/0009-session-store-port-and-web-session-ownership.md)
- [ADR-0010: User-resolution ports — `CamundaUserPort` (user view) and `BasicAuthUserDetailsPort` (basic-auth credentials)](../adr/0010-user-details-port.md)
- [ADR-0011: OIDC bearer-token validation lives on the API chain only](../adr/0011-oidc-bearer-tokens-on-api-chain-only.md)
- [ADR-0012: Dedicated `validation` module for entity validators](../adr/0012-validation-module.md)
- [ADR-0013: `CamundaSecurityScopeProvider` SPI for host-contributed path-scoped API and webapp chains](../adr/0013-camunda-security-scope-provider-spi.md)
- [ADR-0014: Unify authorization checking in CSL `core` behind `AuthorizationCheckPort`](../adr/0014-unified-authz-framework-in-core.md)
- [ADR-0015: Reject Microsoft Entra v1 tokens at the token-claims conversion layer](../adr/0015-reject-entra-v1-tokens.md)
- [ADR-0016: Host customization hooks for security filter chains](../adr/0016-cors-and-https-redirect-host-hooks.md)
- [ADR-0017: JVM-local, session-ID-keyed guard for authentication refresh dedup](../adr/0017-jvm-local-session-refresh-guard.md)
- [ADR-0018: Optimize reuses the stateful OIDC webapp chain and the JWT-cookie chain is retired](../adr/0018-optimize-reuses-stateful-oidc-webapp-chain.md)
- [ADR-0019: `core`-owned assembly factories and native latency instrumentation for `AuthorizationCheckPort`](../adr/0019-authorization-check-latency-metric.md)
- [ADR-0020: Configurable session idle timeout driven by client activity, not request traffic](../adr/0020-configurable-activity-driven-session-idle-timeout.md)
- [ADR-0021: Hand-author spring-configuration-metadata.json for camunda.security.* properties](../adr/0021-hand-authored-spring-configuration-metadata.md)
- [ADR-0022: Camunda-branded multi-IdP login picker, shown only when there is a real choice](../adr/0022-camunda-branded-multi-idp-login-picker.md)
- [ADR-0023: Suppress `post_logout_redirect_uri` by configuration for IdPs that cannot register it](../adr/0023-configurable-post-logout-redirect-suppression.md)
- [ADR-0024: Per-issuer claim-converter map for multi-provider bearer-token principal resolution](../adr/0024-per-issuer-token-claims-converter-map.md)
- [ADR-0025: Deferred OIDC resolution at first use](../adr/0025-deferred-oidc-resolution.md)
- [ADR-0026: Make `post_logout_redirect_uri` configurable and resolve it per client registration](../adr/0026-per-registration-post-logout-redirect-uri.md)
- [ADR-0027: Enforce CSRF unconditionally on the login endpoint](../adr/0027-enforce-csrf-on-login-unconditionally.md)
- [ADR-0028: OIDC login fails soft when the IdP rejects UserInfo, unless required](../adr/0028-oidc-userinfo-fail-soft-login.md)
- [ADR-0029: Warn instead of block on provider-block validation](../adr/0029-warn-instead-of-block-on-provider-block-validation.md)
- [ADR-0030: Key the login flow's supplementary JWK Set URIs by registration ID, not by issuer](../adr/0030-additional-jwk-set-uris-by-registration-id.md)
- [ADR-0031: Send the session idle timeout as OIDC `max_age` on SaaS authorization requests](../adr/0031-oidc-max-age-in-saas.md)
- [ADR-0032: Scope the login CSRF guard to state-changing requests](../adr/0032-scope-login-csrf-guard-to-state-changing-requests.md)
- [ADR-0033: Carry the interactive-login settings in the client registration](../adr/0033-login-settings-carried-by-the-registration.md)
- [ADR-0034: Named providers inherit the principal claims of the default slot](../adr/0034-named-providers-inherit-principal-claims.md)
- [ADR-0035: Explain failed OIDC browser logins on a page the host can word](../adr/0035-explain-failed-oidc-browser-logins.md)
- [ADR-0036: Revoke the session refresh token on OIDC logout](../adr/0036-revoke-refresh-token-on-oidc-logout.md)
- [ADR-0037: Resolve the web app authorization flag per request](../adr/0037-resolve-web-app-authorization-flag-per-request.md)
- [ADR-0038: A verified token carries the principal claims of the provider that verified it](../adr/0038-verified-token-carries-its-provider-claims.md)
- [ADR-0039: API chains refresh the session access token, with their own authorized-client stack](../adr/0039-refresh-access-tokens-on-api-chains.md)
- [ADR-0040: Derive the groups modes from every OIDC provider](../adr/0040-derive-groups-modes-from-every-oidc-provider.md)
- [ADR-0041: Limit a membership with conditions](../adr/0041-conditional-memberships.md)
- [ADR-0042: An OIDC client type, and `none` as a client authentication method](../adr/0042-oidc-client-type-and-client-authentication-method-none.md)
- [ADR-0043: Revoke the refresh token when a web session expires](../adr/0043-revoke-refresh-token-on-session-expiry.md)
- [ADR-0044: CSL sends PKCE through the default of Spring Security](../adr/0044-pkce-through-the-spring-security-default.md)
- [ADR-0045: Integration tests run against a container, in the verify phase](../adr/0045-integration-tests-in-the-verify-phase.md)
- [ADR-0046: Scheduled refresh-ahead JWKS caching and realistic HTTP timeouts](../adr/0046-resilient-jwks-refresh-and-timeouts.md)
- [ADR-0047: No `Thread.sleep` in tests; wait on conditions with Awaitility](../adr/0047-no-thread-sleep-in-tests-use-awaitility.md)
- [ADR-0048: The existing claim settings recognise user tokens on the API chains](../adr/0048-recognising-user-tokens-on-the-api-chains.md)
- [ADR-0049: A Spring-free client adds credentials to calls to CSL-protected services](../adr/0049-spring-free-client-for-csl-protected-services.md)
- [ADR-0050: `TokenValidatorFactory` is final, and hosts add token checks through extra validators](../adr/0050-token-validator-factory-is-final.md)
- [ADR-0051: The filter is the source of truth for a resource-access result](../adr/0051-filter-is-the-source-of-truth-for-resource-access.md)
- [ADR-0052: Hosts own the authorization type catalogues; CSL reasons over abstract resource and permission types](../adr/0052-hosts-own-the-authorization-type-catalogues.md) (rejected)
- [ADR-0053: Declare nullness with JSpecify and check it with NullAway](../adr/0053-jspecify-nullness-and-nullaway.md)
- [ADR-0054: Hub resource types get Zeebe-protocol counterparts, not a host-only category](../adr/0054-hub-resource-types-get-zeebe-protocol-counterparts.md)
- [ADR-0055: An unreachable JWK Set answers 503 and is reported once per endpoint](../adr/0055-unreachable-jwk-set-answers-503.md)
- [ADR-0056: CSL serves the public client discovery endpoint from its own security chain](../adr/0056-public-client-discovery-endpoint.md)
- [ADR-0058: One shared access-management UI package, in its own repo, for Hub, the Orchestration Cluster and Optimize](../adr/0058-shared-access-management-ui-package.md)
- [ADR-0059: Hosts read the principal claims from the authentication configuration](../adr/0059-hosts-read-principal-claims-from-the-authentication-configuration.md)
- [ADR-0060: The TypeScript security client has a key-based, plain-data interface](../adr/0060-typescript-security-client-interface.md)
- [ADR-0061: Hosts add sources to the Content-Security-Policy](../adr/0061-hosts-add-sources-to-the-content-security-policy.md)

### 9.2 Vision documents (proposed, not yet decided)

These documents describe designs for capabilities that are not yet implemented — see
[rollout status](./02-current-state.md#21-rollout-status-at-a-glance). They are not accepted
ADRs; each will be promoted into `docs/adr/` as a new, sequentially-numbered ADR once work on
the topic actually begins.

- [PolicyVersion commits with full-policy propagation (iteration one)](../vision/policy-version-change-sets.md)
- [Push vs Pull Policy Propagation (Hub ↔ Orchestration Clusters)](../vision/push-vs-pull-policy-propagation.md)
- [Identity data persistence in the Orchestration Cluster](../vision/oc-identity-data-persistence-and-engine-command-scope.md)

---

