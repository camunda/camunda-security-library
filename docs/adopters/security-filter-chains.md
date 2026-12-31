# Adopting the central security filter chains

This guide is for host applications (Hub, Orchestration Cluster (OC) gateways, future Camunda services) that embed the Camunda Security Library. It explains how to wire the central filter chains, what host-side beans are required, and how to extend or override library defaults.

For the rationale behind this design — why the chains live in CSL, and why hosts opt in via explicit `@Import` rather than relying on Spring Boot auto-configuration — see [ADR-0003](../adr/0003-no-spring-boot-auto-configuration.md).

## Why a central library owns the filter chains

Authentication and authorization enforcement must be on for every Camunda platform component, and the surface around it (CSRF, hardened HTTP headers, OAuth2 refresh handling, RFC 7807 failure responses) has to be consistent across hosts. Owning these chains in one library means:

- Every host gets the same hardened defaults — CSRF cookie name, CSP, HSTS, X-Frame-Options, COOP/COEP/CORP, permissions policy.
- The 401 vs 403 distinction, JSON problem-detail bodies, and bearer-token failure logging behave identically everywhere.
- Refresh-token expiry, forced-logout-on-failure, and the OIDC entry-point delegation (browser → 302, API → 401) are wired once and tested once.
- A security regression in any of these areas is a single PR in the CSL, not a coordinated rollout across N host repos.

Hosts retain control of *which* paths to protect (`SecurityPathPort`), the values of the configurable knobs (CSRF on/off, auth method, OIDC issuer, etc.), and any per-host extension behaviour through the library's extension hooks.

## Quickstart

1. Add the starter to your build:

   ```xml
   <dependency>
     <groupId>io.camunda</groupId>
     <artifactId>camunda-security-library-spring-boot-starter</artifactId>
     <version>${camunda.security.library.version}</version>
   </dependency>
   ```

2. Provide a `SecurityPathPort` bean — the only mandatory host-supplied bean:

   ```java
   @Bean
   public SecurityPathPort securityPaths() {
     return new SecurityPathPort() {
       @Override public Set<String> apiPaths() { return Set.of("/api/**", "/v2/**"); }
       @Override public Set<String> unprotectedApiPaths() { return Set.of("/v2/license", "/v2/status"); }
       @Override public Set<String> unprotectedPaths() { return Set.of("/actuator/**", "/error"); }
       @Override public Set<String> webappPaths() { return Set.of("/login/**", "/operate/**"); }
       @Override public Set<String> webComponentNames() { return Set.of("operate", "tasklist"); }
       @Override public Set<String> unauthenticatedWebappPaths() {
         return Set.of("/default-ui.css", "/tasklist/assets/**");
       }
     };
   }
   ```

3. `@Import` the configuration classes you want active. The CSL does not use Spring Boot auto-configuration ([ADR-0003](../adr/0003-no-spring-boot-auto-configuration.md)) — nothing activates by simply adding the dependency. Hosts opt in to each capability explicitly:

   ```java
   @Configuration
   @Import({
       BaseSecurityConfiguration.class,            // discovery endpoint + unprotected paths + catch-all deny
       OidcWebappSecurityConfiguration.class,      // OIDC browser session chain
       OidcApiSecurityConfiguration.class,         // OIDC bearer-token API chain
       OidcBeansConfiguration.class,               // JwtDecoder / ClientRegistrationRepository / etc.
       AuthFailureHandlerConfiguration.class       // RFC 7807 problem-detail responses
   })
   public class HostSecurityConfiguration {}
   ```

   For HTTP basic auth instead, swap `OidcWebappSecurityConfiguration` / `OidcApiSecurityConfiguration` / `OidcBeansConfiguration` for `BasicAuthWebappSecurityConfiguration` / `BasicAuthApiSecurityConfiguration`. For development without authentication, replace the protected API config with `UnprotectedApiSecurityConfiguration`. Each configuration's beans are gated by `@ConditionalOnMissingBean` so a host that registers its own `JwtDecoder`, `AuthFailureHandler`, etc. silently overrides the library default.

4. Set the auth method and any auth-mode-specific properties in `application.yaml`:

   ```yaml
   camunda:
     security:
       authentication:
         method: oidc
         oidc:
           issuer-uri: https://login.example.com/realms/camunda
           client-id: camunda-app
           client-secret: ...
           redirect-uri: "{baseUrl}/sso-callback"
   ```

   `@Import` is the activation enabler — without it the configuration is never processed. `@ConditionalOnProperty` annotations on the imported configurations are still evaluated by Spring, so both gates must pass: a host that `@Import`s `OidcWebappSecurityConfiguration` without setting `camunda.security.authentication.method=oidc` will silently get no OIDC chain. Match the property to the configuration you import.

For HTTP basic auth instead, set:

```yaml
camunda:
  security:
    authentication:
      method: basic
```

Under basic auth the library resolves users through the outbound [`BasicAuthUserDetailsPort`](./ports.md#basicauthuserdetailsport): the host provides a `BasicAuthUserDetailsPort` adapter (a scope-agnostic username lookup), and CSL supplies the `UserDetailsService` (`CamundaUserDetailsService`) plus a default delegating `PasswordEncoder`. Spring Boot assembles the global `AuthenticationManager` from those two beans, so the `BasicAuthApiSecurityConfiguration` / `BasicAuthWebappSecurityConfiguration` chains need no extra wiring. Both library beans are `@ConditionalOnMissingBean`, so a host can register its own `UserDetailsService` or `PasswordEncoder` to override the default; without a `BasicAuthUserDetailsPort` bean the CSL `UserDetailsService` does not activate. See [ADR-0010](../adr/0010-user-details-port.md).

For local development without authentication, set:

```yaml
camunda:
  security:
    authentication:
      unprotected-api: true
```

The library logs a `WARN` at startup when `unprotected-api=true` so this configuration can't quietly leak into a production deployment.

## Configuration reference

All properties live under `camunda.security.*`. Spring's relaxed binding accepts kebab-case and camelCase.

### `camunda.security.authentication.*`

| Property | Type | Default | Effect |
|---|---|---|---|
| `method` | `BASIC` \| `OIDC` | unset | Selects the auth-mode chains. If unset, only the unprotected-paths and catch-all chains run; protected API and webapp chains are inactive. |
| `unprotected-api` | boolean | `false` | When `true`, swaps the protected API chain for a permit-all variant. Development only. |

The property key strings for `method` and `unprotected-api` are exposed as public constants in [`CamundaSecurityFilterChainConstants`](../../spring-boot-starter/src/main/java/io/camunda/security/spring/security/CamundaSecurityFilterChainConstants.java) so hosts can reference them without hardcoding the literal string:

```java
import io.camunda.security.spring.security.CamundaSecurityFilterChainConstants;

// e.g. when writing a custom @Conditional or reading the property programmatically
environment.getProperty(CamundaSecurityFilterChainConstants.AUTHENTICATION_METHOD_PROPERTY);
environment.getProperty(CamundaSecurityFilterChainConstants.UNPROTECTED_API_PROPERTY);
```

Use the constants in `@ConditionalOnProperty` declarations to avoid typos and to surface any future key renames at compile time:

```java
@ConditionalOnProperty(
    name = CamundaSecurityFilterChainConstants.AUTHENTICATION_METHOD_PROPERTY,
    havingValue = "oidc")
```

For most conditional use cases the CSL ships purpose-built meta-annotations (see [Conditional annotations](./conditional-annotations.md)) that are type-safe and encode the correct defaults — prefer those over raw `@ConditionalOnProperty` strings in host code.

### `camunda.security.authentication.oidc.*` (consulted when `method=oidc`)

| Property | Type | Default | Effect |
|---|---|---|---|
| `issuer-uri` | string | unset | OIDC issuer. The library uses this to discover the JWK set if `jwk-set-uri` is unset. |
| `client-id` | string | unset | OAuth2 client id. |
| `client-secret` | string | unset | OAuth2 client secret. |
| `jwk-set-uri` | string | unset | Explicit JWK set URI. If unset, derived from `issuer-uri`. |
| `additional-jwk-set-uris` | list&lt;string&gt; | empty | Secondary JWK Set URIs consulted when the primary `jwk-set-uri` does not resolve a token's signing key. See [Multiple JWK Set URIs](#multiple-jwk-set-uris) below and [ADR-0006](../adr/0006-multi-idp-oidc-configuration.md). |
| `authorization-uri`, `token-uri`, `user-info-uri` | string | unset | Endpoint overrides for non-discovery flows. |
| `user-info-enabled` | boolean | `true` | When `false`, the built `ClientRegistration` has its `userInfoUri` nulled so Spring Security does not call the IdP's UserInfo endpoint after token exchange. See [Disabling the UserInfo fetch](#disabling-the-userinfo-fetch) below and [ADR-0007](../adr/0007-oidc-user-info-enabled-toggle.md). |
| `user-info-required` | boolean | `false` | When `true`, a UserInfo fetch the IdP rejects fails login instead of degrading to ID-token-only claims. See [Disabling the UserInfo fetch](#disabling-the-userinfo-fetch) below and [ADR-0028](../adr/0028-oidc-userinfo-fail-soft-login.md). |
| `user-info-augmentation.enabled` | boolean | `false` | When `true`, enables request-time claim augmentation from the UserInfo endpoint. See [UserInfo claim augmentation](#userinfo-claim-augmentation) below. |
| `user-info-augmentation.cache-ttl` | duration | `5m` | How long a successful UserInfo response is cached per token identity (`iss+jti`, or `iss+sub+iat+exp` when `jti` is absent). |
| `user-info-augmentation.cache-max-size` | int | `10000` | Maximum number of entries in the UserInfo claims cache. |
| `user-info-augmentation.negative-cache-ttl` | duration | `5s` | How long a failed UserInfo fetch is cached before retrying. Limits retry traffic when the IdP is degraded. |
| `redirect-uri` | string | unset (effective `{baseUrl}/sso-callback`) | OAuth2 `redirect_uri` that CSL sends to the IdP, and the path where the webapp chain mounts its redirection endpoint. CSL rejects the value at startup if it cannot be both. See [`redirect-uri` and the redirection endpoint](#redirect-uri-and-the-redirection-endpoint). |
| `scope` | list&lt;string&gt; | `[openid, profile]` | OAuth2 scopes requested. |
| `audiences` | list&lt;string&gt; | empty | Reserved; not consumed by the default beans. |
| `registration-id` | string | `oidc` | Spring Security client registration id. |
| `client-authentication-method` | string | `client_secret_basic` (`none` when `type: public` leaves it unset) | Spring Security `ClientAuthenticationMethod` literal. CSL supports `client_secret_basic`, `private_key_jwt` and `none`. Another literal that Spring accepts is used as configured and warned about. See [Client types](#client-types). |
| `type` | string | `confidential` | The kind of OAuth2 client this registration describes: `confidential`, `public` or `hybrid`. See [Client types](#client-types). |
| `advertise` | boolean | `false` | When `true`, CSL lists this registration in the public client discovery document, if the registration also passes the rules in [Advertised registrations](#advertised-registrations). The property does not change the login or the token check. See [ADR-0056](../adr/0056-public-client-discovery-endpoint.md). |
| `username-claim` | string | `sub` | The claim that holds the user name of a token. See [Telling a user token from a machine token](#telling-a-user-token-from-a-machine-token). |
| `client-id-claim` | string | unset | The claim that holds the client ID of a token. Unset means every token resolves to a user. See [Telling a user token from a machine token](#telling-a-user-token-from-a-machine-token). |
| `prefer-username-claim` | boolean | `false` | When `true`, a token that carries both claims resolves to a user. See [Telling a user token from a machine token](#telling-a-user-token-from-a-machine-token). |

### Advertised registrations

`advertise` is a property of a registration. It works in the flat block (`camunda.security.authentication.oidc.advertise`) and in a provider entry (`camunda.security.authentication.providers.oidc.<id>.advertise`). The default is `false`, so an existing deployment advertises nothing.

CSL advertises a registration only if all of these rules are true:

- `advertise` is `true`.
- CSL uses the registration. It has a registration ID, and its `type` does not contradict its other properties. See [Client types](#client-types).
- `type` is `public` or `hybrid`.
- `issuer-uri` is an absolute URI with a host and with no user information, no query and no fragment. OpenID Connect Discovery 1.0 requires this for an issuer. The endpoint has no authentication, so a user name or a password in the URI must not go into the document. The scheme is `http` or `https`, and a port, if the URI names one, is in the range 1-65535. A client cannot get the metadata of an issuer that breaks these rules. The URI has only ASCII characters, because the JSON Schema format `uri` (RFC 3986) does not allow other characters. CSL does not require `https`, so a local IdP with `http` stays possible.
- `client-id` has text.
- Each `resource` value is an absolute URI with no fragment (RFC 8707) and with only ASCII characters. CSL checks the values that the login sends: the `resource` property when it is not empty, else the key `resource` of `authorize-request.additional-parameters`. A value of that key must be a string, a number, a boolean, or a list of these. CSL converts it to strings, and a map value cannot be converted.

A registration that sets its endpoints one by one and has no `issuer-uri` is not advertised.

For each registration that has `advertise: true` and that CSL does not advertise, CSL logs a `WARN` at startup, when it validates the configuration, and not for each request. One message for each registration names the registration and all reasons. It names a bad `resource` value by its position in the list, and it never shows the value of `issuer-uri` or of a `resource`. A registration with `advertise: false` causes no new warning.

A registration that CSL uses but does not advertise stays usable. It still serves the login and the token check. For example, an `issuer-uri` with user information, or a `resource` value that is not an absolute URI with no fragment, stops the advertising only.

### Client types

`type` says what kind of OAuth2 client a provider block describes. It is read case-insensitively, and an unset value is `confidential`, so every configuration written before the property existed keeps its behaviour exactly.

| `type` | Client authentication | Use |
|---|---|---|
| `confidential` (default) | A client secret, or a `private_key_jwt` assertion | The host application's own login and its token exchanges, as before this property existed. |
| `public` | None. `client-authentication-method` defaults to `none`. | A login with PKCE and no secret, or only to validate tokens that a Camunda client application such as c8ctl obtained for itself. The type does not say which of the two, so no login-only property becomes required. |
| `hybrid` | A client secret, exactly as `confidential` | One registration that serves both: the host application logs in with the secret, and the identity provider also permits PKCE for the same client. Validated exactly as `confidential`. |

Three properties contradict `type: public`, because a public client sends no client authentication at all:

| Property | Verdict for `public` |
|---|---|
| `client-secret` | Must be empty. Use `type: hybrid` for a client that has both a secret and PKCE. |
| `client-authentication-method` | Must be `none`, or left unset so it defaults to `none`. The comparison is case-sensitive, because the value reaches Spring unchanged. |
| `assertion.keystore.*` | Must be unset. The key material exists only to sign a `private_key_jwt` assertion, which `none` rules out. |

`none` is valid only with `type: public`. A `confidential` or `hybrid` registration that asks for it is contradictory in the same way.

No property is required by any type, and nothing is forbidden for `confidential` or `hybrid` that was permitted before. `resource` in particular stays optional for every type: identity providers request an audience in different ways, and an existing deployment that checks the audience on its resource server instead must keep working.

A provider block whose `type` contradicts its other properties, or whose `type` is not one of the three values, logs a `WARN` naming the provider and the property, and CSL then behaves as if that provider was not configured: `findByRegistrationId` answers `null` for it, no login link appears for it, and no token decoder or validator is built from it. The application still starts, and the other providers of the same deployment are unaffected ([ADR-0029](../adr/0029-warn-instead-of-block-on-provider-block-validation.md), [ADR-0042](../adr/0042-oidc-client-type-and-client-authentication-method-none.md)). A rejected block makes no further check either, so a login-only misconfiguration on it cannot stop the start.

The warning comes from the startup validation pass, which runs when CSL builds the client registration repository. A host that registers its own `ClientRegistrationRepository` bean runs no such pass, for this check or for any other provider block check, so that deployment gets no startup warning.

A registration in such a repository joins the provider map by registration ID alone, so it can share the ID of a dropped block. CSL gives it nothing from that block: it refuses each token for that registration, and writes one `WARN` with the registration ID at the first token decode. For logout, it uses the chain-wide default for `post_logout_redirect_uri`, so it can still send that parameter. It loads no assertion key from the dropped block. Correct the provider block, or give the registration an ID that no provider block uses.

This applies only to a registration that CSL did not build. A registration built by CSL, which includes every registration of a scope and every registration of a `LazyClientRegistrationRepository` that the host application wires itself, carries its own issuer and audiences and keeps its own checks. A scope therefore keeps working when its own block under a registration ID is usable and the block of another scope with the same ID was dropped.

If every configured provider is dropped, the application still starts. The first token decode then fails, and the failure names each dropped provider.

One exception applies to UserInfo augmentation. A scope that enables it needs at least one provider that can map an issuer to a UserInfo endpoint. If a rejection removes the last such provider, that scope does not start. Disable `user-info-augmentation.enabled` for the scope, or correct the rejected provider.

> **Behaviour change.** `client-authentication-method: none` was never a supported value, but Spring accepted the literal, so a registration configured that way was built. It now needs `type: public`; without it the registration is dropped with a warning that says so.

PKCE on the authorization request, the token exchange without a secret, and refresh and revocation without a secret are not part of this property yet. Until they land, a `public` registration validates and builds, and it is useful for token validation rather than for a browser login.

### Telling a user token from a machine token

A Camunda client application such as c8ctl or Desktop Modeler signs a user in itself, with PKCE and
a `public` or `hybrid` registration, and calls the API with the access token it receives. There is
no session. A machine client calls the same API with a token of the client credentials flow. Both
tokens arrive as `Authorization: Bearer <token>` on an API path, and CSL must give the first one a
user principal and the second one a client principal.

CSL reads the token for this, not the registration. Three properties control it:

| Property | Type | Default | Effect |
|---|---|---|---|
| `username-claim` | string | `sub` | The claim that holds the user name. A plain claim name, or a JSONPath expression that starts with `$`. |
| `client-id-claim` | string | unset | The claim that holds the client ID. Unset means CSL can never recognise a client, so every token becomes a user. |
| `prefer-username-claim` | boolean | `false` | When `true`, a token that has both claims becomes a user. |

The order is:

1. If the client ID claim is present, the caller is a client.
2. Else, if the user name claim is present, the caller is a user.
3. With `prefer-username-claim: true`, steps 1 and 2 change places.
4. If neither claim is present, CSL refuses the token.

So the settings must name a claim that only one of the two token kinds carries. Which claim that is
depends on the identity provider.

The principal that comes out is the key of every membership and every authorization, so it must
also be stable. A claim that an operator can change, such as a user name or an email address,
moves the identity of the person with it. Prefer a claim that the identity provider never reuses
and never rewrites.

A mutable user name claim carries a second risk, and it is the worse of the two. If the identity
provider later gives the same value to another account, that account becomes the same principal
here. It inherits every membership and every authorization that is still keyed to that value, and
the audit trail names the person who left. Remove the grants of a person before the identity
provider can give their user name to somebody else, or stop the provider from reusing a user name
at all. A stable claim that the provider never reassigns, such as `sub` on Keycloak or `uid` on
Okta, avoids both risks.

#### Recommended settings per identity provider

| Identity provider | `username-claim` | `client-id-claim` | `prefer-username-claim` | Why |
|---|---|---|---|---|
| Keycloak | `sub` (the default) | `client_id` | `false` | Keycloak adds `client_id` to a service account token only, through the `service_account` client scope. That claim alone separates the two kinds, so the user name claim does not have to, and it stays on the stable `sub`. Do not use `azp`: a user token carries it too, so `client-id-claim: azp` turns every user into a client. Do not set `prefer-username-claim: true`: a service account token carries `preferred_username` as `service-account-<client>`, so it would turn every machine into a user. |
| Microsoft Entra ID | `preferred_username` | `azp` | `true` | **Read the caveat below before using this row.** A user token and an app-only token both carry `azp`, `sub` and `oid`, so no stable claim separates them. `preferred_username` needs the `profile` scope. A client credentials request can only ask for `<resource>/.default`, so an app-only token never carries it. The token must be v2.0; CSL refuses a v1.0 Entra token. |
| Auth0 | a user-only claim from an Action, holding the `user_id` | `azp`, or `client_id` on the RFC 9068 profile | `true` | An Auth0 access token carries the client ID and `sub` in both flows, and no claim that only a user has. Add an Action that writes a namespaced claim for user flows, and put the stable `user_id` in it. Without the Action, no setting separates the two. The claim that names the client depends on the token profile of the API: the Auth0 profile emits `azp` and no `client_id`, the RFC 9068 profile emits `client_id` and no `azp`. |
| Okta (custom authorization server) | `uid` | `cid` | `true` | `cid` is the client that requested the token and is in both flows. `uid` is the stable identifier of the user, and Okta leaves it out when no user is bound to the token, which is every client credentials token. |
| PingFederate | the user attribute of the access token manager contract, for example a stable user identifier | `client_id` | `true` | An access token manager instance has one attribute contract and one access token mapping per context. Fill the user attribute in the mapping of the user flow and leave it empty in the client credentials mapping. `client_id` is the default name of the client ID claim, configurable on the Instance Configuration tab of the instance. |

#### Caveat for Microsoft Entra ID

Entra is the one provider where the two goals pull apart. Its stable identifiers of a person,
`sub` and `oid`, appear in an app-only token as well, where they name the service principal, so
neither can separate the two kinds of token. The user-only claims that identify the person
are `preferred_username`, `upn`, `name` and `email`, and Microsoft states that every one of them
is mutable and must not drive authorization decisions. Which of them a token carries depends on
the account and on the optional claims the application requests.

A real token pair carries two more user-only claims, and neither helps. `scp` holds the scopes
that were requested and consented to, so it describes what the token may do and not who holds it,
and any number of people share one value. `sid` is the session identifier, so it changes at every
sign-in. A claim must identify the person to be a user name claim, and these two do not.

The kind of account changes the shape as well. In the tokens measured against a Camunda
development tenant in November 2026, a member carried `upn` while a B2B guest carried `email` and
`idp` and no `upn`. Do not read that as a rule for every tenant: the optional claim
`include_externally_authenticated_upn` puts a `upn` in a guest token, and the claim configuration
of the application changes the rest. Decode one token of each kind your own deployment issues
before you choose the claim.

So on Entra a deployment picks one:

- **Recognise machine tokens.** Use the row above. The principal of a person is then
  `preferred_username`, and a rename at the identity provider gives that person a new identity in
  Camunda, with no memberships and no authorizations until an operator re-creates them.
- **Keep a stable principal.** Leave `client-id-claim` unset and use `username-claim: oid`. Every
  token on the chain then resolves to a user, which is the behaviour of every release before this
  table, and the chain cannot tell a machine token from a user token.

A deployment that needs both on the same chain is not served by these settings today. Report it,
so the trade-off can be weighed with real deployments behind it.

The rows do not rest on the same evidence.
[ADR-0048](../adr/0048-recognising-user-tokens-on-the-api-chains.md) lists every source.

- Keycloak is measured against a real server in `KeycloakUserBearerTokenIT`, on every build.
- Entra is measured. Three real tokens from one application in a Camunda identity development
  tenant on 2026-11-20: one app-only token, and one user token each for a member and a guest. The
  row is also what Camunda already ships, because the Helm guide for an external Entra tenant
  configures these three settings today.
- Auth0 is measured, although not here: the behaviour of a user login against the Camunda Auth0
  tenant was tested in November 2026, and a post-login action adds the user-only claim that this
  row needs.
- Okta and PingFederate rest on the reference pages of the provider alone. For Okta, the
  Camunda JWT claims reference names other claims than Okta's own reference does, so check the
  first token your deployment issues before you trust either.

The PingFederate row is a pattern rather than a fixed token shape, because every claim of a
PingFederate access token comes from the attribute contract the operator defines. It says what to
map, not what to expect.

Every row is covered by `IdpTokenShapePrincipalResolutionTest`, which also shows what the settings
next to the recommended ones do.

#### What the defaults do

The defaults are `username-claim: sub`, no `client-id-claim` and `prefer-username-claim: false`. A
deployment that sets none of them turns every token into a user, which is what a user Bearer token
needs, and which is the behaviour of every release before these settings were written down. Set
`client-id-claim` only when the deployment must recognise machine tokens too.

#### Other rules on this path

- A Bearer token is accepted on an API path only. A Bearer token on a webapp path gets HTTP 401. A
  host that wants Bearer access on a path must declare that path under `apiPaths()`. See
  [ADR-0011](../adr/0011-oidc-bearer-tokens-on-api-chain-only.md).
- The token checks are the same for both kinds of token: the time, the issuer, and the audience
  when `audiences` is set. CSL does not check the client ID of a token and does not refuse a token
  because of it.
- A named provider inherits each of the three settings that it does not set from the flat block.
  See [ADR-0034](../adr/0034-named-providers-inherit-principal-claims.md).
- See [ADR-0048](../adr/0048-recognising-user-tokens-on-the-api-chains.md) for the analysis behind
  this table.

### `redirect-uri` and the redirection endpoint

One value decides two things: the `redirect_uri` that CSL sends to the IdP, and the path where the webapp chain mounts its redirection endpoint. A host can therefore point the callback at a path that its IdP client already has (see [ADR-0018](../adr/0018-optimize-reuses-stateful-oidc-webapp-chain.md)). Spring expands only `{baseUrl}`, `{baseScheme}`, `{baseHost}`, `{basePort}`, `{basePath}`, `{registrationId}` and `{action}` in the value, and it expands them for each request. `{basePort}` and `{basePath}` expand with their own `:` and `/`.

The value does not decide which chain serves the callback. A scoped (per-tenant) chain mounts the redirection endpoint for the same value that it validates, so the two uses agree. The unscoped chain mounts one endpoint, and it derives that endpoint from the flat `camunda.security.authentication.oidc.redirect-uri` only. CSL still sends a `redirect-uri` that only `providers.oidc.<id>` sets to the IdP, but the unscoped chain does not listen on that path. A flat block with a `client-id` adds a registration of its own, and CSL then sends and serves the flat value. One exception applies: a provider entry that reuses the flat `registration-id` [replaces the flat entry](#combining-the-flat-and-providers-shapes). That entry then gives the value CSL sends, while the flat value still decides the served path, so such an entry must repeat the flat `redirect-uri`. A flat block that sets only `redirect-uri` moves the served path and changes no value a provider sends. An unscoped deployment on the providers shape must therefore set a custom callback path in two places: in the flat block, which moves the mounted endpoint, and in each provider entry, which gives the value for the IdP. Routing is also a property of the host: a chain sees the callback only if its own `securityMatcher` includes that path. For the webapp chain, `SecurityPathPort.webappPaths()` gives that matcher, so a host that moves the callback off the webapp paths must add the new path there.

Two callers derive a redirection endpoint from the value: the webapp client beans, and the webapp chains. Such a caller rejects the value at startup unless the value expands, under the `server.servlet.context-path` of the deployment, to all of these:

- an absolute `http`/`https` URL with a host, a path, and a port in 1–65535 if it has a port;
- a URL without a fragment, because RFC 6749 §3.1.2 does not permit a fragment in a redirection endpoint URI (a query is permitted, and CSL sends it to the IdP);
- a path that the default `StrictHttpFirewall` of Spring Security permits: the firewall rejects an empty segment (`//`), a dot segment (`/./`, `/../`), a semicolon, a backslash, a percent escape of one of these, and a control character, and it rejects such a request before a chain examines it;
- a callback path that the redirection endpoint derived from the same value serves.

A rejection in the provider map names the provider and both properties that can set the value. A flat `redirect-uri` that adds no registration of its own names only `camunda.security.authentication.oidc.redirect-uri`, because there is no provider to name. Two callers derive no browser login route: the token validation of an API chain, and UserInfo augmentation. Neither redirects a browser, and neither mounts a redirection endpoint, so neither makes this check. Both also do not make the registration-id check below, because they use the id as a registration key and never resolve `/oauth2/authorization/<id>`. Neither checks `end-session-endpoint-uri`, because the webapp logout handler is its only consumer. An API-only deployment therefore continues to start with a `redirect-uri` it cannot serve, or with an id the login route cannot address, and the login paths continue to reject both values.

The same startup pass rejects each provider block that Spring itself cannot make a `ClientRegistration` from: a blank `client-id` or `client-authentication-method`; a `scope` entry that holds a list separated by spaces instead of one value per entry; an incorrect value in a configured endpoint URL (`issuer-uri`, `authorization-uri`, `token-uri`, `jwk-set-uri`, `additional-jwk-set-uris`, `end-session-endpoint-uri`, and `user-info-uri` unless `user-info-enabled: false` discards it; `end-session-endpoint-uri` for a caller that mounts a login chain), which is a value that is not an absolute `http`/`https` URL with a host, or that has a port outside 1–65535; and a registration id that is not addressable as one path segment (the login route is `<basePath>/oauth2/authorization/<id>`). No value becomes mandatory. The failure only moves from the first login attempt to startup, where the configuration is.

Values that look correct and are rejected:

| Value | Why |
|-------|-----|
| `{baseUrl}api/callback` | no `/` after the placeholder, so the value expands to a different host (`https://hostapi/callback`) |
| `https://example.com/{basePath}/sso-callback` | `{basePath}` is in a segment of its own: it is empty on a root deployment, and it is an additional segment under a context path |
| `https://example.com:{basePort}/sso-callback` | `{basePort}` brings its own `:`, so a port that is not the default expands to `example.com::8443` |
| `https://example.com/orchestration` under `server.servlet.context-path=/orchestration` | the complete path is the context path, so no callback segment stays for the redirection endpoint |
| `https://example.com:99999/sso-callback` | URI syntax accepts the port, but no component can open a TCP connection to it |

### UserInfo claim augmentation

The `user-info-augmentation` block enables an opt-in, request-time mechanism that calls the IdP's `/userinfo` endpoint and merges the returned claims onto the JWT. This is distinct from the `user-info-enabled` toggle (which controls whether Spring Security calls UserInfo during the *login* flow): augmentation operates on every authenticated API request using the bearer token.

**When to use augmentation vs. `user-info-enabled`:**

- Use `user-info-enabled: false` when you want to skip the UserInfo call entirely during the webapp OAuth2 login flow (e.g. the IdP does not expose `/userinfo`, or you only need id-token claims for the session).
- Use `user-info-augmentation.enabled: true` when your IdP omits authorization-relevant claims (groups, roles, custom attributes) from the access token. Augmentation fetches these at request time and merges them in.

> **Note:** augmentation sources the UserInfo endpoint URI from the `ClientRegistration`. Setting `user-info-enabled: false` nulls that URI. If that leaves *every* configured provider without a UserInfo URI (a single-IdP setup, or a multi-IdP setup where all providers disable it), CSL fails fast at startup with an `IllegalStateException` rather than silently running without augmentation — enabling augmentation with nothing it can ever augment is treated as a configuration mismatch. That check reads the configuration only; a provider whose resolved metadata exposes no UserInfo URI fails the claims lookups of its own issuer instead. If you supply your own `ClientRegistrationRepository`, CSL cannot read the configuration behind it, so the same mismatch reaches the first claims lookup that needs augmentation, as an `AuthenticationServiceException` (HTTP 500) with the `IllegalStateException` as its cause. In a multi-IdP setup where only *some* providers disable `user-info-enabled`, the coupling is silent instead: tokens from those providers' issuers skip augmentation at request time with no error surfaced (logged at DEBUG). Leave `user-info-enabled` at its default (`true`) for any provider you want augmentation to cover. See [ADR-0007](../adr/0007-oidc-user-info-enabled-toggle.md) for the full mechanism, and [ADR-0025](../adr/0025-deferred-oidc-resolution.md) for the scope of a resolution failure.

**JWT-wins invariant.** UserInfo claims are merged additively: JWT claims always win on any conflict. The UserInfo response can never override `sub`, `iss`, `aud`, `exp`, or any other claim that is already present in the signed token. This preserves the cryptographic trust boundary of the JWT.

**Fail-open.** If the `/userinfo` call fails (network error, non-2xx status, JSON parse error, or a `sub` mismatch per OIDC §5.3.2), the auth chain continues with the original JWT claims unchanged. Failed fetches are negatively cached for `negative-cache-ttl` to limit retry traffic while the IdP is degraded.

**Example:**

```yaml
camunda:
  security:
    authentication:
      method: oidc
      oidc:
        issuer-uri: https://keycloak.example.com/realms/camunda
        client-id: camunda
        client-secret: ${KEYCLOAK_SECRET}
        user-info-augmentation:
          enabled: true
          cache-ttl: 5m
          cache-max-size: 10000
          negative-cache-ttl: 5s
```

Tuning `negative-cache-ttl`: a lower value recovers faster after the IdP returns to health; a higher value reduces load on a degraded endpoint. The 5-second default is conservative — raise it (e.g. `30s`) if your IdP has frequent short outages that generate high retry traffic.

### Multi-IdP OIDC (`camunda.security.authentication.providers.oidc.<id>.*`)

The library supports multiple OIDC providers by binding a map of `OidcConfiguration` instances under `camunda.security.authentication.providers.oidc.<id>.*`. Each map key becomes the Spring Security `registrationId`, so login routing works through Spring's standard `/oauth2/authorization/<id>` URL — no chain customisation is required. The shape mirrors OC's [`ProvidersConfiguration`](https://github.com/camunda/camunda/blob/main/security/security-core/src/main/java/io/camunda/security/configuration/ProvidersConfiguration.java) so hosts migrating from OC keep their existing configuration. See [ADR-0006](../adr/0006-multi-idp-oidc-configuration.md) for the design rationale.

Each entry under `providers.oidc.<id>` accepts the same properties as the flat `oidc.*` block, with one exception: `registration-id` is ignored — the map key is always used as the Spring Security registration id. Configuring `providers.oidc.keycloak.registration-id: something-else` does not change the registration id; the value is silently overwritten by `keycloak`.

Two-provider example:

```yaml
camunda:
  security:
    authentication:
      method: oidc
      providers:
        oidc:
          keycloak:
            issuer-uri: https://keycloak.example.com/realms/camunda
            client-id: camunda-keycloak
            client-secret: ${KEYCLOAK_SECRET}
          azure:
            issuer-uri: https://login.microsoftonline.com/<tenant-id>/v2.0
            client-id: camunda-azure
            client-secret: ${AZURE_SECRET}
```

With this configuration, users start a login at `/oauth2/authorization/keycloak` or `/oauth2/authorization/azure`.

The callback path has two sides, and a custom path must be set on both sides. The unscoped webapp chain mounts its single redirection endpoint from the flat `camunda.security.authentication.oidc.redirect-uri`. The value CSL sends to the IdP comes from the `redirect-uri` of each provider entry. The examples here set neither value, so the callback stays at the default `/sso-callback` for each provider, which is the path the chain mounts. To serve the conventional path of Spring instead, set `redirect-uri: "{baseUrl}/login/oauth2/code/{registrationId}"` on the flat block **and** on each provider entry. The flat value moves the mounted endpoint, and the `{registrationId}` in it becomes a wildcard for one segment, so one endpoint serves each registration. The provider values put the related callback in the authorization request. If you set the value in one of the two places only, CSL sends the browser to a path nothing listens on, or a chain listens on a path CSL never sends to the IdP. See [`redirect-uri` and the redirection endpoint](#redirect-uri-and-the-redirection-endpoint). A flat `redirect-uri` needs no `client-id` next to it if the flat block must add no provider of its own.

> **Multi-provider token validation** works automatically — the library builds an issuer-aware `JwtDecoder` when multiple providers are configured. No flat `oidc.*` block or custom `@Bean JwtDecoder` is required. See [JwtDecoder selection rules](#resource-server-jwtdecoder-selection).

#### Combining the flat and providers shapes

The flat `oidc.*` block and the `providers.oidc.*` map are **additive**. When `oidc.client-id` is non-blank, the flat block contributes a `ClientRegistration` under its own `registration-id` (default `oidc`); the providers map is then merged on top, so a colliding provider id overwrites the flat entry. This matches OC's [`OidcAuthenticationConfigurationRepository`](https://github.com/camunda/camunda/blob/main/authentication/src/main/java/io/camunda/authentication/config/OidcAuthenticationConfigurationRepository.java), so hosts migrating from OC with both blocks set behave identically.

Migrating a single-IdP host to the providers shape:

```yaml
# Before — flat shape only
camunda:
  security:
    authentication:
      method: oidc
      oidc:
        issuer-uri: https://keycloak.example.com/realms/camunda
        client-id: camunda
        client-secret: ${KEYCLOAK_SECRET}

# After — providers shape, login URL becomes /oauth2/authorization/keycloak
camunda:
  security:
    authentication:
      method: oidc
      providers:
        oidc:
          keycloak:
            issuer-uri: https://keycloak.example.com/realms/camunda
            client-id: camunda
            client-secret: ${KEYCLOAK_SECRET}
```

The flat shape stays supported indefinitely — there is no deprecation. Migrate when adding a second provider, or stay on the flat shape if a single IdP is all the host needs.

#### One registration per issuer

A token carries its provider in the `iss` claim alone, so one provider can own an issuer. Where two registrations declare the same `issuer-uri`, the first of them owns it, and the second contributes nothing to the handling of that issuer's tokens: not its `jwk-set-uri` and `additional-jwk-set-uris`, not its `audiences` and validation rules, not its `username-claim`, `client-id-claim` and `prefer-username-claim`, and not its UserInfo endpoint. Every step of a request reads the same owner, so a token is verified, validated and mapped by one provider, and the library logs a `WARN` per step that names the issuer, the owning registration id and the one it ignores.

The owner is the first registration in the order of the configuration, which puts the flat `oidc.*` block before the `providers.oidc.*` entries, and the provider entries in the order the configuration declares them.

The rule applies inside one scope. Each scope builds its own registrations, so an issuer that a scoped chain declares is owned within that chain alone, and the same issuer in another scope is unaffected.

Two app registrations of one IdP tenant therefore need one CSL provider entry, not two. Where they differ only in their signing keys, add the second key set to the owning entry with `additional-jwk-set-uris`; where they differ in their audiences, list each audience in the `audiences` of the owning entry. A difference in claim names or UserInfo endpoint cannot be expressed, because those are read per issuer.

#### Resource-server `JwtDecoder` selection

The library ships a single `JwtDecoder` bean that automatically selects the appropriate validation strategy based on the number of configured OIDC providers:

- **Single provider** (flat `oidc.*` block or single `providers.oidc.<id>` entry): a single-issuer `NimbusJwtDecoder` is built from the registration's JWK set URI. Behaviour is identical to prior releases — no configuration change required.
- **Multiple providers** (two or more entries across flat and providers shapes): an **issuer-aware** decoder is built. When a token arrives, the library reads its `iss` claim and routes key selection and validation to the matching registration. A token whose `iss` matches no configured provider fails with a `BadJwtException` whose message matches `"Unknown issuer '<iss>'. No matching client registration found."`. All provider registrations must have an `issuer-uri` configured; startup fails with a message listing any offending registration ids otherwise.

For the issuer-aware path, per-provider `audiences` and `additional-jwk-set-uris` are honoured independently — a token from provider A is validated against A's audience list and A's JWK set URIs only. This holds as long as each provider declares its own issuer; see [One registration per issuer](#one-registration-per-issuer).

A host-supplied `@Bean JwtDecoder` continues to take precedence via `@ConditionalOnMissingBean`. The library's default `JWSKeySelectorFactory`, `TokenValidatorFactory`, and `OidcAccessTokenDecoderFactory` beans are also overridable independently.

See [ADR-0006](../adr/0006-multi-idp-oidc-configuration.md) for the design rationale.

#### Multiple JWK Set URIs

When the IdP publishes signing keys across more than one JWK Set endpoint (typically during a key-rotation window or when an identity gateway federates multiple backends), set `additional-jwk-set-uris` alongside the primary `jwk-set-uri`:

```yaml
camunda:
  security:
    authentication:
      method: oidc
      oidc:
        issuer-uri: https://primary-idp.example.com/
        client-id: camunda
        client-secret: ${CLIENT_SECRET}
        redirect-uri: "{baseUrl}/login/oauth2/code/{registrationId}"
        jwk-set-uri: https://primary-idp.example.com/.well-known/jwks.json
        additional-jwk-set-uris:
          - https://secondary-idp.example.com/.well-known/jwks.json
          - https://legacy-idp.example.com/.well-known/jwks.json
```

`issuer-uri` is set alongside `jwk-set-uri` here because `ClientRegistration` construction requires either `issuer-uri` (for discovery of authorization/token endpoints) or all three of `authorization-uri`/`token-uri`/`jwk-set-uri` explicitly. The `additional-jwk-set-uris` wiring is independent of which path you choose to populate the registration; the only constraint is that the registration ends up with a primary `jwk-set-uri`, whether you set it explicitly or discovery resolves it from `issuer-uri`.

The default `JwtDecoder` queries the primary `jwk-set-uri` first, then each entry in `additional-jwk-set-uris` in declared order. The first source that resolves the token's `kid` wins. If a source is unreachable, the failure is logged at WARN and the next source is tried. A failing source does not break validation against the other sources. If no source has the key and a source could not be reached, the request answers `503`.

Two constraints to be aware of:

- **A resolvable `jwk-set-uri` is required.** Set `jwk-set-uri` explicitly, or set `issuer-uri` so OIDC discovery populates it. A provider that resolves neither fails with `OIDC Provider '<id>' is missing a valid 'jwk-set-uri'. Issuer URI: <issuer>` at the first token decode. The decoder is built on first use, so an identity provider that CSL cannot reach at startup does not stop the application context. A deployment with several providers resolves each of them at the first token of its issuer, so a provider that does not answer fails the tokens of its own issuer alone. This holds for the repository CSL builds and for a `LazyClientRegistrationRepository` the host application wires itself, because both name the providers of their routes. A `ClientRegistrationRepository` of any other type can hold registrations that no configuration describes, so the decoder reads such a repository as a whole, and one provider that does not answer fails every token.
- **`kid` collision precedence.** If two JWK Sets publish a key with the same `kid` (unlikely in practice), the primary `jwk-set-uri` wins because it is queried first. Reorder `additional-jwk-set-uris` to change precedence among the additional URIs.

This applies on both the bearer-token path and the interactive login flow. The login flow's access-token decode reaches these URIs through `OidcUserAuthenticationConverter`, which resolves them per registration id, see [Authentication converters](#authentication-converters). Before [#649](https://github.com/camunda/camunda-security-library/issues/649) that resolution was keyed by issuer URI, so a provider configured with explicit endpoints and no `issuer-uri` silently lost its additional key sets on login and fell back to ID-token claims.

See [ADR-0006](../adr/0006-multi-idp-oidc-configuration.md) for the design rationale, the choice of composite `JWKSource` over Spring's `JwtIssuerAuthenticationManagerResolver`, and the lazy failure model, [ADR-0025](../adr/0025-deferred-oidc-resolution.md) for the first-use resolution lifecycle, and [ADR-0030](../adr/0030-additional-jwk-set-uris-by-registration-id.md) for the login flow's per-registration keying.

#### Disabling the UserInfo fetch

By default Spring Security calls the IdP's UserInfo endpoint after token exchange and merges the returned claims into the `OidcUser`. Some IdPs do not implement `/userinfo`, and some hosts prefer to source claims only from the ID token. Set `user-info-enabled: false` on either the flat block or any provider entry to skip the fetch on that registration — the library nulls `userInfoUri` on the built `ClientRegistration`, so Spring Security has nothing to call.

The flag is per-provider. A multi-IdP deployment can fetch UserInfo from one IdP and skip it on another:

```yaml
camunda:
  security:
    authentication:
      method: oidc
      providers:
        oidc:
          keycloak:
            issuer-uri: https://keycloak.example.com/realms/camunda
            client-id: camunda-keycloak
            client-secret: ${KEYCLOAK_SECRET}
            # user-info-enabled defaults to true — Spring fetches UserInfo
          azure:
            issuer-uri: https://login.microsoftonline.com/<tenant-id>/v2.0
            client-id: camunda-azure
            client-secret: ${AZURE_SECRET}
            user-info-enabled: false   # skip the /userinfo call for Azure
```

A host-supplied `OidcUserService` bean, or a bean of the broader type `OAuth2UserService<OidcUserRequest, OidcUser>`, still takes precedence in both modes (see [ADR-0007](../adr/0007-oidc-user-info-enabled-toggle.md)). `user-info-enabled` only governs the library's default wiring.

A sibling property, `user-info-required`, defaults to `false`. It controls what happens when the fetch is attempted but the IdP rejects it. By default, a rejected fetch degrades login to ID-token-only claims (the same claim set `user-info-enabled: false` produces) and logs a WARN, instead of failing login outright. Set `user-info-required: true` on a provider that cannot tolerate missing UserInfo claims, for example one whose groups are only available via UserInfo, to keep the previous hard-failure behavior for that provider.

This property only affects the login-time and token-refresh UserInfo fetch performed by `FailSoftOidcUserService`. It has no effect on the request-time claims augmentation that `CachingOidcClaimsProvider` performs when validating bearer tokens on API requests: that path stays fail-open regardless of this flag, logging the failure and proceeding on the JWT's own claims. See [ADR-0028](../adr/0028-oidc-userinfo-fail-soft-login.md).

### Customizing the authorization request (`resource`, `additional-parameters`)

CSL ships a default `OAuth2AuthorizationRequestResolver` (`CamundaOidcAuthorizationRequestResolver`) from `OidcBeansConfiguration`. It wraps Spring Security's `DefaultOAuth2AuthorizationRequestResolver` per registration and injects two `OidcConfiguration` properties into the outgoing OAuth2 authorization request. Hosts that need different customizer logic register their own `OAuth2AuthorizationRequestResolver` bean; CSL backs off via `@ConditionalOnMissingBean`.

#### `resource` (RFC 8707)

When `resource` is set on a provider, every entry in the list is added as a `resource` query parameter on the IdP authorization URL. Use this when the IdP requires an explicit audience for the issued access token.

#### `authorize-request.additional-parameters`

Arbitrary key/value pairs that are appended verbatim to the authorization request. Useful for IdP-specific extensions such as `prompt`, `audience`, or vendor-specific switches. Values are passed through unchanged — the library does not interpret them.

#### `max_age` in SaaS

When `camunda.security.saas.organization-id` and `cluster-id` are set, CSL also adds the OIDC `max_age` parameter to every authorization request, set to `camunda.security.session.max-inactive-interval` in seconds. The IdP then shows its login page instead of silently re-authenticating a user whose last sign-in there is older than the session timeout. Outside SaaS nothing is added. To use a different value, set `max_age` under `authorize-request.additional-parameters`; it takes precedence. See [ADR-0031](../adr/0031-oidc-max-age-in-saas.md).

#### Worked example

Both knobs are valid on the flat block and on any `providers.oidc.<id>.*` entry:

```yaml
camunda:
  security:
    authentication:
      method: oidc
      oidc:
        issuer-uri: https://idp.example.com
        client-id: camunda
        client-secret: ${OIDC_SECRET}
        redirect-uri: "{baseUrl}/login/oauth2/code/{registrationId}"
        resource:
          - https://api.example.com
        authorize-request:
          additional-parameters:
            prompt: consent
            audience: https://api.example.com
      providers:
        oidc:
          partner:
            issuer-uri: https://partner.example.com
            client-id: camunda-partner
            client-secret: ${PARTNER_SECRET}
            redirect-uri: "{baseUrl}/login/oauth2/code/{registrationId}"
            resource:
              - https://partner-api.example.com
```

If you need behaviour the customizer does not cover (e.g. PKCE forcing, claims request, dynamic per-request parameters), register your own `OAuth2AuthorizationRequestResolver` bean — CSL's default will back off and the OIDC webapp chain will pick yours up automatically.

### OIDC groups claim extraction

If your IdP exposes group membership in an OIDC claim, configure `camunda.security.authentication.oidc.groupsClaim` to point at that claim.

- Plain claim names such as `groups` are accepted and are normalized to a JSONPath internally.
- JSONPath expressions such as `$.realm_access.roles` are also accepted.
- `OidcGroupsClaimValidator` validates the value during configuration binding and enforces the supported plain-claim and JSONPath-style formats, but does not guarantee full JSONPath syntax validation at bind time.
- `OidcGroupsExtractor` reads the configured claim from the OIDC claims map and returns the groups as a `List<String>`.

Example:

```yaml
camunda:
  security:
    authentication:
      oidc:
        groups-claim: groups
```

In this example, the library treats `groups` as the claim source for group mapping and extracts the claim contents as strings. A single string claim is returned as a one-element list, a list-valued claim is returned as a `List<String>`, and a missing claim yields an empty result. If the claim resolves to a non-string value, extraction fails fast with an `IllegalArgumentException` so the OIDC configuration can be corrected early.

### `camunda.security.csrf.*`

| Property | Type | Default | Effect |
|---|---|---|---|
| `enabled` | boolean | `true` | Toggles CSRF protection on the webapp chains. |
| `cookie-http-only` | boolean | `false` | When `false`, the CSRF cookie is readable by browser-side JavaScript so it can echo the token. Flip to `true` only for API-only hosts. |
| `ignored-path-patterns` | set&lt;string&gt; | empty | Ant-style patterns CSRF protection skips, in addition to the always-ignored unprotected paths and the logout endpoint. Under a non-root servlet path, patterns are relative to it (like `SecurityPathPort` paths). |

The CSRF cookie and the cookies that logout clears get their `SameSite` attribute from the standard Spring Boot property `server.servlet.session.cookie.same-site`. The default is `Lax`. When `server.servlet.session.cookie.secure` is set, it also sets their `Secure` flag. Otherwise, `Secure` follows the request scheme. The default session cookie uses the same properties. Scoped session cookies ignore both properties: they always use `Lax`, and their `Secure` flag follows the request scheme.

The login endpoint (`/login`, and its scoped `<basePath>/login` variants) always requires a valid CSRF token, even for a browser that holds no session yet — it cannot be exempted via `ignored-path-patterns`. Without this, a cross-site `POST /login` is otherwise indistinguishable from a legitimate one on a browser that already has an authenticated session, and silently replaces the victim's session with an attacker-controlled one (camunda/security-testing-findings#281). An anonymous `GET /login` still receives a CSRF token (via the same cookie/response-header mechanism used for authenticated requests) so a legitimate login can obtain one to submit back.

`SecurityPathPort#unprotectedPaths()` may cover `/login` (e.g. via `/**`). The unprotected chain then serves only GET/HEAD/OPTIONS/TRACE on `/login` and issues the CSRF token on `GET /login` (the chain only ever issues the token, and only on login-path requests; it never enforces CSRF); state-changing requests are passed on to the next chain: the API or webapp chain covering `/login` (which enforces CSRF), otherwise a deny chain, which rejects them with 404: the catch-all, or with it disabled `unclaimedLoginGuardSecurityFilterChain`, which matches exactly the requests the unprotected chain passes on. With `camunda.security.csrf.enabled=false` nothing is rerouted: the unprotected chain serves every method on `/login`. Caveats:

- Exact `/login` only: `/login/foo` under `/login/**` stays unprotected for all methods.
- With CSRF enabled, a pattern matching a scoped `<basePath>/login` fails startup.
- OIDC: `GET /login` never reaches `CamundaLoginPickerFilter`.
- With `catch-all-unhandled-paths-enabled=false`, a host chain that should serve state-changing `/login` must be ordered before `ORDER_UNHANDLED`, and must enforce CSRF on `/login` itself: CSL routes these requests but cannot check the claiming chain's CSRF configuration.

**Migrating from 1.1.0:**

- A host that moved `/login` into `unprotectedApiPaths()` can move it back.
- With `camunda.security.authentication.catch-all-unhandled-paths-enabled=false`, CSL now registers `unclaimedLoginGuardSecurityFilterChain` at `ORDER_UNHANDLED` (3). A host catch-all chain without a `securityMatcher` (matching any request) must be ordered after it; otherwise Spring Security fails startup with an `UnreachableFilterChainException` naming the guard chain.
- Under a non-root servlet path (a host `PathPatternRequestMatcher.Builder` with a `basePath`), all CSRF-exempt patterns (`unprotectedPaths()`, `unprotectedApiPaths()`, logout, `camunda.security.csrf.ignored-path-patterns`) are now resolved relative to the servlet path, like every chain's routing. Write `ignored-path-patterns` without the servlet path prefix: `/foo` exempts `<servlet-path>/foo`, while `<servlet-path>/foo` no longer matches.
- `SecurityFilterChainSupport.applyCsrfConfiguration(...)` no longer fails startup when an unprotected pattern overlaps the unscoped `/login`. A host that builds its own unprotected chain (instead of using `BaseSecurityConfiguration`'s) must exclude state-changing requests to `/login` from it, as `BaseSecurityConfiguration` does, otherwise they are served without CSRF.

See [ADR-0032](../adr/0032-scope-login-csrf-guard-to-state-changing-requests.md).

### `camunda.security.http-headers.*`

Each subkey configures one HTTP response header. Shapes:

| Subkey | Properties |
|---|---|
| `content-type-options` | `disabled: boolean` |
| `cache-control` | `disabled: boolean` |
| `hsts` | `disabled: boolean`, `max-age-in-seconds: long`, `include-sub-domains: boolean`, `preload: boolean` |
| `frame-options` | `disabled: boolean`, `mode: DENY \| SAMEORIGIN` |
| `content-security-policy` | `enabled: boolean`, `mode: SAAS \| SELF_MANAGED \| CUSTOM`, `policy-directives: string`, `report-only: boolean`, `additional-sources: map of directive to list of sources` |
| `referrer-policy` | typed enum value |
| `permissions-policy` | string |
| `cross-origin-opener-policy` | typed enum value |
| `cross-origin-embedder-policy` | typed enum value |
| `cross-origin-resource-policy` | typed enum value |

Defaults are the hardened production set (CSP locked down, HSTS at one year, COOP `SAME_ORIGIN_ALLOW_POPUPS`, etc.). Override only what you need.

### Content-Security-Policy

CSL sends a built-in Content-Security-Policy. To allow more origins, you do not replace the policy. You add sources to a directive with `additional-sources`. The key is the name of the directive. The value is a list of sources.

```yaml
camunda:
  security:
    http-headers:
      content-security-policy:
        additional-sources:
          connect-src:
            - https://api.example.com
          frame-src:
            - https://forms.example.com
```

In an environment variable, remove the hyphens and write the index at the end: `CAMUNDA_SECURITY_HTTPHEADERS_CONTENTSECURITYPOLICY_ADDITIONALSOURCES_CONNECTSRC_0=https://api.example.com`.

CSL merges the sources in this way:

- If the policy has the directive, CSL appends the sources and removes duplicates.
- If the policy does not have the directive, CSL adds it at the end. A browser stops the fallback for a directive that the policy has. So the new directive starts with the sources of the first fallback directive that the policy has, and your sources follow. For example, a new `style-src-elem` starts with the sources of `style-src`, or of `default-src` if the policy has no `style-src`. If that fallback is empty or only `'none'`, the new directive starts empty. If the policy has no fallback directive, the new directive holds only your sources.
- If the value of the directive is empty or only `'none'`, the sources replace it.
- If `policy-directives` holds more than one policy, separated by commas, CSL adds your sources to each policy, because the browser enforces every policy. The rules above apply in each policy, so a directive that is only `'none'` in a later policy is replaced by your sources.
- The merge applies in every `mode`, also in `CUSTOM`. In `CUSTOM` mode without `policy-directives`, CSL sends no policy.

The built-in policies have `default-src`, `child-src`, `frame-src` and `worker-src`. In a `CUSTOM` policy without these directives, a new directive can change more than your sources:

- A new directive without a fallback in the policy restricts its resource type, which the policy did not restrict before. In a list of policies, this also applies to a policy that does not have the directive.
- A new `child-src` becomes the fallback of a missing `worker-src`, in place of `script-src`.

A directive name that CSL does not know stops the start of the application. A source that is not valid also stops the start, also when the CSP is disabled. A source is not valid if it is blank or has `;` or `,`. It is also not valid if it has a character outside visible ASCII, for example a space, a tab or `ü`. Write a host name outside ASCII in its punycode form. For example, write `https://xn--bcher-kva.example` for `https://bücher.example`.

If the CSP is enabled, CSL checks each source that you supplied in a directive that has `-src` in its name. For `https:`, `http:`, `*`, `'unsafe-inline'` or `'unsafe-eval'`, CSL writes a WARN message at startup. CSL checks `additional-sources` and `policy-directives`. The message names the property. The check is best effort and covers only these sources. CSL does not check the built-in policies. CSL writes no WARN message when the CSP is disabled.

If `mode` is `CUSTOM` and `policy-directives` has no directives, CSL sends no policy. If `additional-sources` has a source in this case, CSL writes a WARN message that it ignores the sources.

Put the origins for a `<script src>` element in `script-src-elem`. In current browsers, an origin that is only in `script-src` has no effect when `script-src-elem` exists. See [ADR-0061](../adr/0061-hosts-add-sources-to-the-content-security-policy.md).

### Discovery endpoint

`BaseSecurityConfiguration` has a chain that serves the public client discovery document (ADR-0056). A public client, for example c8ctl, reads the document to find the issuer and the client ID for a login. The chain has the order `CamundaSecurityFilterChainConstants.ORDER_DISCOVERY` (-1). It sorts before all other CSL chains. For the other orders, see `ORDER_UNPROTECTED` (0), `ORDER_API` (1), `ORDER_WEBAPP` (2) and `ORDER_UNHANDLED` (3).

**Path and response**

- A `GET` or `HEAD` request to each path that ends with `/.well-known/camunda-auth` goes to the chain. The match is case-sensitive. A trailing slash does not match. Other methods do not match.
- The root path gives the document of the primary authentication configuration. The base path of a scope gives the document of that scope. Any other base path gets `404`. The chain writes the `404` itself, so the answer is the same when `catch-all-unhandled-paths-enabled=false`.
- The response is `200` with `Content-Type: application/json` and `Cache-Control: public, max-age=300`. A `HEAD` request gets the same headers and no body.
- The request needs no authentication. The chain ignores the `Authorization` header, so a request with an expired token also gets the document. The chain creates no session and does no CSRF check. The discovery filter runs before each filter that reads credentials, also one that the host adds with a `Customizer<HttpSecurity>` bean.
- With the method `basic`, or with no method, the `clients` array is empty.
- The document comes from the `camunda.security.authentication` properties and from the scopes. It does not come from an `OidcProviderConfigurationPort` that the host replaces. A host that replaces that port must keep both in line.
- A `basePath` (servlet path) on the `PathPatternRequestMatcher.Builder` of the host moves the endpoint, as it moves the other chains. The path is then `<context path><servlet path><base path>/.well-known/camunda-auth`.
- The chain applies the settings of the host as the unprotected chain does: each `HttpsRedirectCustomizer`, `camunda.security.http-headers.*` and each `SecurityHeadersCustomizer`. The only exception is the header `Cache-Control`: the filter sets it, and the `404` answer has `Cache-Control: no-store`. A filter that an `HttpsRedirectCustomizer` adds before `SecurityContextHolderFilter` runs before the discovery filter.
- CSL makes each document one time, at startup. A scope that a host adds later has no document until the next start. If the host does not import `ScopedSecurityChainConfiguration`, only the root has a document.

**What the host app must do**

- The host app adds no path and no configuration for the endpoint. It cannot replace the chain or turn it off.
- A host chain with an order lower than -1 must not catch the path `*/.well-known/camunda-auth`. A servlet filter, for example a request rewrite filter, must not catch or change this path.

**The advertised `scope`**

The document gives the `scope` of the login of the registration, from `scope` or from `authorize-request.additional-parameters`. Many IdPs issue a refresh token only when the scope has `offline_access`. If the client must refresh its token, add `offline_access` to the `scope` of the registration.

**Limitation**

Two registrations can have the same issuer. Then the first registration gives the audiences for both entries in the document. See [One registration per issuer](#one-registration-per-issuer).

## Required and supplied beans

### Required from the host

| Bean | Why |
|---|---|
| `SecurityPathPort` | The library has no way to know which paths are API vs webapp vs unprotected; the host declares this. |

### Supplied by the library (overridable)

Many library-supplied infrastructure beans intended to be overridden (including those listed below) have `@ConditionalOnMissingBean`. Define your own bean of the same type and the library's default backs off — **provided the CSL configuration class is loaded via `@ImportAutoConfiguration` (either the umbrella `CamundaSecurityAutoConfiguration` or the individual class).** A direct `@Import` parses CSL's `@Configuration` class before the host's own `@Bean` methods, so the CSL default registers first and either fails the host's override with `BeanDefinitionOverrideException` (named beans) or silently wins over it (unnamed beans of the same type). When you intend to override one of the beans below, replace the `@Import({…})` in the [Quickstart](#quickstart) with `@ImportAutoConfiguration({…})` for the relevant configuration classes — see [ADR-0003 §Fine-grained `@Import`](../adr/0003-no-spring-boot-auto-configuration.md#what-this-means-for-adopters).

| Bean | When | Override use case |
|---|---|---|
| `JwtDecoder` | `method=oidc` | Custom JWT validators (audience, issuer pinning), narrower or custom JWS algorithm sets, multi-issuer routing. Multi-JWKS for a single issuer is now built in — see [Multiple JWK Set URIs](#multiple-jwk-set-uris). |
| `ClientRegistrationRepository` | `method=oidc` | Multi-IdP support, dynamic client registration |
| `OAuth2AuthorizedClientRepository` | `method=oidc` | Custom session storage |
| `OAuth2AuthorizedClientManager` | `method=oidc` | Custom OAuth2 client provider chain |
| `AuthFailureHandler` (`JsonProblemDetailAuthFailureHandler` by default) | always | Host-specific problem-detail schema |

### Supplied by Spring Boot (no library involvement)

| Bean | Provided by |
|---|---|
| `ObjectMapper` | `JacksonAutoConfiguration` — consumed by the default `AuthFailureHandler` |

### Authentication converters

CSL ships two `CamundaAuthenticationConverter<Authentication>` implementations for OIDC resource-server chains, plus `OidcUserAuthenticationConverter` for the session-based `oauth2Login` chain. None is auto-wired — the host registers whichever one it needs as a bean.

| Converter | When to use |
|---|---|
| `OidcTokenAuthenticationConverter` | Standard OIDC deployments where memberships (roles, groups, tenants) are resolved from a database via `MembershipPort`. Reads `sub` or a client-id claim and delegates resolution to `LazyTokenClaimsConverter`. |
| `JwtGrantedAuthoritiesAuthenticationConverter` | Deployments where the JWT itself is the authoritative source of roles — for example, SaaS tokens where an upstream `JwtAuthenticationConverter` has already extracted role authorities from a fixed claim before CSL runs. No `MembershipPort` call is made. Only suitable for user tokens where the configured claim (`sub` by default) identifies the principal; M2M/client-credentials tokens must be handled separately. |
| `OidcUserAuthenticationConverter` | The session-based `oauth2Login` chain, where the `Authentication` is an `OAuth2AuthenticationToken` rather than a `JwtAuthenticationToken`. Decodes the stored access token so claims come from it rather than the ID token, and falls back to ID-token claims when the access token cannot be decoded. |

**Registering `OidcTokenAuthenticationConverter`.**

```java
@Bean
public CamundaAuthenticationConverter<Authentication> authenticationConverter(
    final LazyTokenClaimsConverter lazyTokenClaimsConverter,
    final OidcClaimsProvider claimsProvider,
    final ObjectProvider<TokenClaimsConvertersByIssuer> tokenClaimsConvertersByIssuer) {
  return new OidcTokenAuthenticationConverter(
      lazyTokenClaimsConverter, claimsProvider, tokenClaimsConvertersByIssuer.getIfAvailable());
}
```

CSL supplies `TokenClaimsConvertersByIssuer` as a bean (when `MembershipPort` and `LazyTokenClaimsConverter` are both present) so a multi-provider deployment resolves each bearer token's claims using the `usernameClaim`/`clientIdClaim` config of the provider that verified it, instead of always the primary provider's. It's optional — passing `null` (or omitting it via the two-argument constructor) keeps every token on the primary provider's claim config.

Every decoder CSL builds — the default `JwtDecoder` and the decoder of each scoped API chain — returns its tokens as a `VerifiedJwt`, which carries the principal claims of the provider whose registration verified the token, from that decoder's own scope. The converter uses those claims, so a scoped token is never mapped with the claim settings of a provider of another scope that declares the same issuer. A token from a `JwtDecoder` the host builds itself is looked up by its exact `iss` in the configured issuer-uris instead. A host that wraps CSL's decoder must return the `VerifiedJwt` it receives, not a rebuilt `Jwt`, or its tokens fall back to that lookup by issuer. See [ADR-0038](../adr/0038-verified-token-carries-its-provider-claims.md).

A named provider uses the claims of the flat block for each of `username-claim`, `client-id-claim` and `prefer-username-claim` that it does not set. A value that the provider sets wins, also when it is the default (for example `username-claim: sub`). A host that builds claim converters from providers itself must get the claims from `AuthenticationConfiguration#getPrincipalClaims(registrationId)`, or `#defaultPrincipalClaims()` for the flat block. Do not read the claims from the getters of a named provider. The getters give the defaults for a claim that the provider does not set. Only a host that pairs a provider with the default slot of another configuration calls `OidcPrincipalClaims.resolve(provider, defaultSlot)`. See [ADR-0034](../adr/0034-named-providers-inherit-principal-claims.md) and [ADR-0059](../adr/0059-hosts-read-principal-claims-from-the-authentication-configuration.md).

**Registering `OidcUserAuthenticationConverter`.** The login-flow counterpart: it converts the `OAuth2AuthenticationToken` of a browser session by decoding the stored access token, so authorization-relevant claims come from the access token rather than the ID token.

```java
@Bean
public CamundaAuthenticationConverter<Authentication> oidcUserAuthenticationConverter(
    final OAuth2AuthorizedClientRepository authorizedClientRepository,
    final OidcAccessTokenDecoderFactory accessTokenDecoderFactory,
    final LazyTokenClaimsConverter tokenClaimsConverter,
    final HttpServletRequest request,
    final AdditionalJwkSetUrisByRegistrationId additionalJwkSetUris) {
  return new OidcUserAuthenticationConverter(
      authorizedClientRepository,
      accessTokenDecoderFactory,
      tokenClaimsConverter,
      request,
      additionalJwkSetUris);
}
```

CSL supplies `AdditionalJwkSetUrisByRegistrationId` as a bean (`OidcBeansConfiguration`), built from every configured provider that declares `additional-jwk-set-uris`, with or without an `issuer-uri`, since the lookup is keyed by registration id. The converter finds the additional JWK Set URIs and `prefer-id-token-claims` of a login in this order:

1. The entry in the metadata of the login's registration (`ClientRegistrationMetadata`). `ScopedClientRegistrationFactory` writes it for every registration, also when it is empty or false, so scopes with the same registration id keep their own settings.
2. For a registration without the entry, for example one that a host builds itself: the lookup or the map from the constructor, by registration id. The four-argument constructor, or an empty lookup, decodes against the primary `jwk-set-uri` only.

A host that registers its own lookup must key it by registration id. A map with other keys finds nothing, and the converter falls back to ID-token claims without an error. See [ADR-0030](../adr/0030-additional-jwk-set-uris-by-registration-id.md) and [ADR-0033](../adr/0033-login-settings-carried-by-the-registration.md).

There is also a six-argument constructor taking `Map<String, Boolean> preferIdTokenClaimsByRegistrationId`, which short-circuits the access-token decode for the named registrations and uses the merged ID-token/UserInfo claims instead. For setups where the access token is signed by a key set Camunda cannot reach, or lacks claims Camunda needs.

**Registering `JwtGrantedAuthoritiesAuthenticationConverter`.** Pass the `usernameClaim` so this converter resolves the principal from the same claim `OidcTokenAuthenticationConverter` uses — but note the two are not equivalent: this converter only ever reads `usernameClaim` (it ignores `clientIdClaim` and `preferUsernameClaim`) and always resolves to `CamundaAuthentication.user`, never `clientId` — by design, it has no client-credentials/M2M support (see #475). A claim configured but absent, blank, or not a string fails the token rather than falling back to `sub`, matching `LazyTokenClaimsConverter`'s behavior for the same misconfiguration; only an unconfigured (default) claim falls back to `sub`.

The configured claim must be a stable, unique identifier, not a display name, and every part of the host that resolves identity from this principal (session storage, membership lookups, audit logs) has to key off that same claim. Changing it after the fact is a breaking change for any such consumer that still assumes `sub` — for example, Hub cannot move off `sub` today because its `AuthenticationEventListener` hardcodes `sub` while other Hub code paths read the CSL principal.

```java
@Bean
public CamundaAuthenticationConverter<Authentication> authenticationConverter(
    CamundaSecurityLibraryProperties properties) {
  return new JwtGrantedAuthoritiesAuthenticationConverter(
      properties.getAuthentication().getOidc().getUsernameClaim());
}
```

**Ordering when both are registered.** Both converters return `true` from `supports()` for `JwtAuthenticationToken`. `CamundaSpringAuthenticationDelegatingConverter` picks the first match in list order. Registering both in the same application context is a misconfiguration for almost all deployments — a deployment strategy should need only one. If you genuinely need both, use `@Primary` or `@Order` to make the selection explicit; wrong ordering silently applies the wrong authorization logic with no error or log entry.

## Extension hooks

Seven extension points let hosts contribute additional path-scoped API chains, customise specific OAuth2/OIDC concerns, supply a per-chain JWT authentication converter, enable CORS, add an HTTPS redirect, or contribute CSP/security-header behavior — all without replacing entire chains. Host-specific filter wiring beyond these hooks (authorization filters, matcher tweaks) will be addressed in a follow-up PR.

### `CamundaSecurityScopeProvider` — contribute path-scoped API chains

When a host needs to expose additional path-scoped API surfaces — each with its own isolated set of OIDC providers or a per-scope basic-auth authority — it implements `CamundaSecurityScopeProvider` and registers it as a bean. CSL builds one `SecurityFilterChain` per returned descriptor alongside its own chains; no action is required when no provider bean is present.

```java
public interface CamundaSecurityScopeProvider {
  List<ScopedSecurityDescriptor> get();
}
```

**The descriptor.** `ScopedSecurityDescriptor(String basePath, AuthenticationConfiguration authentication)` carries two fields:

- `basePath` — the scope's path prefix. CSL derives the chain's security matchers by prefixing each entry from `SecurityPathPort.apiPaths()` (and `SecurityPathPort.unprotectedApiPaths()`) with `basePath`. The API surface is host-defined: when the host's `apiPaths()` is `{"/v2/**"}`, a `basePath` of `/scopes/abc` produces a matcher of `/scopes/abc/v2/**`; a host with `apiPaths()={"/api/**"}` produces `/scopes/abc/api/**` instead. Keeping the descriptor surface-agnostic means that if a future surface type (e.g. a scope-specific webapp) is added, the same descriptor record is reused without changing the host contract.
- `authentication` — a (merged) `AuthenticationConfiguration` carrying only the OIDC providers or auth method for this scope. CSL builds a dedicated `JwtDecoder` from this configuration via `ScopedJwtDecoderFactory.buildIssuerAwareDecoder(AuthenticationConfiguration)`. The isolation is structural: a per-scope `TokenValidatorFactory` is built from the scope's own merged provider configuration, so both issuer and audience validation are enforced using the scope's values. Each scope also applies the clock skew and the extra validators of the host `TokenValidatorFactory` bean, so a host does not add these checks a second time. Concretely: a token whose `iss` claim matches none of the scope's providers fails with an informative `BadJwtException`; a token whose `aud` claim does not include any of the scope's configured audiences is also rejected, even when two scopes share the same issuer (shared-IdP / physical-tenant isolation). The auth method (OIDC resource-server or HTTP Basic) is selected from `authentication.getMethod()`.

**Declaring the provider bean.** The collector that enumerates descriptors runs during Spring's bean-definition registration phase, before the enclosing `@Configuration` class is constructed. It calls `getBean` on each `CamundaSecurityScopeProvider` at that point. If the provider is a non-static `@Bean` on a `@Configuration` class that uses inter-`@Bean` method references (CGLIB enhancement), Spring will instantiate the configuration class too early and log:

> "Cannot enhance @Configuration bean definition ... created too early"

The configuration class then loses CGLIB proxy behaviour silently — inter-`@Bean` calls will not route through the Spring container. To avoid this, declare the provider as one of:

- a **`static @Bean`** on the host `@Configuration` (preferred), or
- a `@Bean` on a **`@Configuration(proxyBeanMethods = false)`** class, or
- a **standalone `@Component`** or `@Service` bean without inter-bean method references.

**Example.**

```java
@Configuration
public class HostScopeConfiguration {

  // IMPORTANT: declare as static @Bean to avoid the "created too early" CGLIB warning.
  @Bean
  public static CamundaSecurityScopeProvider hostScopeProvider(final MyScopes myScopes) {
    return () ->
        myScopes.all().stream()
            .map(
                scope ->
                    new ScopedSecurityDescriptor(
                        "/scopes/" + scope.id(), scope.authenticationConfiguration()))
            .toList();
  }
}
```

How each scope's `AuthenticationConfiguration` is assembled (which providers it carries, per-provider overrides, the auth method) is entirely the host's concern — CSL only consumes the finished configuration.

**Per-scope auth method independence.** Each scope selects its own authentication method via the descriptor's `authentication.getMethod()`, independently of the cluster's global `camunda.security.authentication.method`. CSL provides the per-scope OIDC infrastructure (`ScopedJwtDecoderFactory`, `ScopedClientRegistrationFactory`, `OidcAccessTokenDecoderFactory`, `JWSKeySelectorFactory`) through the unconditional `ScopedOidcInfrastructureConfiguration` class, which is always active as a member of the `CamundaSecurityAutoConfiguration` umbrella. A host can therefore contribute an OIDC-scoped descriptor even when the cluster's global method is `basic` — no global OIDC configuration is required and no additional `@Import` is needed.

**Dev-mode note.** When `camunda.security.authentication.unprotected-api=true` is set globally, all contributed scoped chains are also built as permit-all — the descriptor's `authentication.method` is ignored in this mode. This matches the global chain behaviour in dev environments, but means per-scope security is not enforced when the flag is on. Don't set this flag in production or any environment where per-scope isolation is a requirement.

**Activation.** `ScopedSecurityChainConfiguration` is part of the `CamundaSecurityAutoConfiguration` umbrella — no additional `@Import` is needed when a host uses the umbrella. Hosts that `@Import` individual CSL configurations must add `ScopedSecurityChainConfiguration.class` to their `@Import` list. Each descriptor contributes both a scoped API chain and a scoped webapp chain. See [ADR-0013](../adr/0013-camunda-security-scope-provider-spi.md) for the design rationale.

### `OidcResourceServerCustomizer` — customise the OAuth2 resource-server DSL

The OIDC **API** chain (`OidcApiSecurityConfiguration`) routes through every `OidcResourceServerCustomizer` bean inside `oauth2ResourceServer(...)`. Use this for RFC 9728 protected-resource metadata, custom JWT validators, or swapping the bearer-token entry point.

> The OIDC **webapp** chain has no resource server — it authenticates users interactively via `oauth2Login` and serves them from the resulting session; JWT bearer tokens are validated only on the API chain. Consequently `OidcResourceServerCustomizer` beans apply to the API chain only and have no effect on webapp paths. A bearer token presented to a webapp path is not authenticated there; the chain's delegating entry point returns `401` for `Authorization`-bearing requests.

```java
@Bean
public OidcResourceServerCustomizer protectedResourceMetadata(...) {
  return oauth2 -> oauth2.protectedResourceMetadata(...);
}
```

### `JwtAuthenticationConverter` — per-chain JWT authority mapping

`ScopedApiSecurityChainBuilder.buildOidcApiChain(...)` and `buildScopedApiChain(...)` each have an overload that accepts a Spring Security `Converter<Jwt, Authentication>` (a.k.a. `JwtAuthenticationConverter`), applied only to that specific chain instance:

```java
@Bean
public SecurityFilterChain apiV1FilterChain(
    final HttpSecurity http,
    final ScopedApiSecurityChainBuilder builder,
    final JwtDecoder jwtDecoder,
    @Qualifier("apiV1") final Converter<Jwt, Authentication> apiV1Converter)
    throws Exception {
  return builder.buildOidcApiChain(
      http, List.of("/v1/**"), List.of(), jwtDecoder, apiV1Converter, null);
}
```

Use this when your application builds **multiple simultaneous OIDC API chains that need different authority-mapping logic** — for example, distinct chains per API version. This is a genuinely per-chain hook, not a globally-registered customizer: passing `null` (or, for the `buildScopedApiChain` overload, a supplier that returns `null`) preserves Spring Security's default `JwtAuthenticationConverter` behavior for that chain. See [ADR-0016](../adr/0016-cors-and-https-redirect-host-hooks.md) for why this is a method parameter rather than an `ObjectProvider`-discovered bean like `OidcResourceServerCustomizer` or `HttpsRedirectCustomizer` below.

> **Not the same as CSL's `CamundaAuthenticationConverter`.** The [Authentication converters](#authentication-converters) section above documents `OidcTokenAuthenticationConverter` and `JwtGrantedAuthoritiesAuthenticationConverter` — CSL's own higher-level contract that maps a Spring Security `Authentication` into a `CamundaAuthentication` (tenants, roles, memberships). This section is about the lower-level Spring Security seam that runs *before* that: the raw `Converter<Jwt, Authentication>` wired directly into `oauth2ResourceServer().jwt(...)`, which determines what kind of `Authentication`/`GrantedAuthority` set exists in the first place before CSL's own converter ever sees it. Most deployments only need CSL's `CamundaAuthenticationConverter` layer; this per-chain hook exists for the narrower case of a host running multiple API chains that must each map JWT claims to authorities differently before CSL's layer runs.

### `OidcTokenEndpointCustomizer` — customise the OAuth2 login token endpoint

Used most commonly to wire `private_key_jwt` client authentication. Implement the interface and register a bean; `OidcWebappSecurityConfiguration` picks it up via `ObjectProvider` if present.

```java
@Bean
public OidcTokenEndpointCustomizer privateKeyJwtCustomizer(MyJwkProvider jwks) {
  return tokenEndpoint -> {
    // configure the token response client with private_key_jwt assertions
  };
}
```

### `CorsConfigurationSource` — enable CORS

By default CSL disables CORS on every security filter chain. To enable it, register a `CorsConfigurationSource` bean:

```java
@Bean
public CorsConfigurationSource corsConfigurationSource() {
    CorsConfiguration config = new CorsConfiguration();
    config.addAllowedOriginPattern("https://*.example.com");
    config.addAllowedMethod("*");
    config.addAllowedHeader("*");
    config.setAllowCredentials(true);
    UrlBasedCorsConfigurationSource source = new UrlBasedCorsConfigurationSource();
    source.registerCorsConfiguration("/**", config);
    return source;
}
```

CSL picks up the bean automatically via `@ConditionalOnMissingBean` and applies it to all security filter chains, including the catch-all deny chain (so preflight `OPTIONS` requests for unmatched paths also receive CORS headers). When no bean is registered the previous behaviour (CORS disabled) is preserved.

> **Do not register mappings on `NoOpCorsConfigurationSource`.** If you inject the default `CorsConfigurationSource` bean and call `registerCorsConfiguration(...)` on it, the registrations are silently ignored because CSL keys off the marker type, not the registered mappings. Always register your own `CorsConfigurationSource` bean to enable CORS.

See [ADR-0016](../adr/0016-cors-and-https-redirect-host-hooks.md) for the design rationale.

### `HttpsRedirectCustomizer` — enforce HTTPS

To redirect HTTP requests to HTTPS, register an `HttpsRedirectCustomizer` bean:

```java
@Bean
public HttpsRedirectCustomizer httpsRedirectCustomizer() {
    return http -> http.addFilterBefore(
        new MyHttpsRedirectFilter(),
        org.springframework.security.web.context.SecurityContextHolderFilter.class);
}
```

The customizer receives full `HttpSecurity` access, so the redirect strategy, excluded paths, and response code are entirely host-controlled. CSL applies the customizer to every filter chain. When no bean is registered CSL leaves HTTP→HTTPS policy to the host's infrastructure layer (load balancer, ingress).

The anchor passed to `addFilterBefore` must exist in the target chain. `SecurityContextHolderFilter` is always present in CSL's chains and is the safe choice.

See [ADR-0016](../adr/0016-cors-and-https-redirect-host-hooks.md) for the design rationale.

### `SecurityHeadersCustomizer` — dynamic CSP, additional, or route-varying response headers

Register a `SecurityHeadersCustomizer` bean to contribute response-header behavior CSL's static, property-driven `camunda.security.http-headers.*` configuration cannot express — including a dynamic Content-Security-Policy (e.g. a fresh nonce on every response), headers CSL doesn't know about, or header application varied by route:

```java
@Bean
public SecurityHeadersCustomizer nonceBasedCsp() {
  return http -> http.headers(headers -> headers.addHeaderWriter(new MyNonceCspHeaderWriter()));
}
```

```java
@Bean
public SecurityHeadersCustomizer extraHeaders() {
  return http -> http.headers(headers -> headers.addHeaderWriter(
      (request, response) -> response.setHeader("X-My-Header", "value")));
}
```

CSL applies every registered customizer, in `@Order` order, to every content-serving filter chain (the same set `HttpsRedirectCustomizer` applies to, minus the catch-all deny-all chain, which serves no content). This coexists with `camunda.security.http-headers.*` (including `content-security-policy.*`) — your custom `HeaderWriter` is additive via `addHeaderWriter`, not a replacement for CSL's static configuration, unless your writer itself overwrites the header. If you register multiple customizers with distinct concerns (e.g. one for CSP, one for other headers), use `@Order` to control their relative sequencing. See [ADR-0016](../adr/0016-cors-and-https-redirect-host-hooks.md) for the design rationale.

### Other host beans the chains pick up automatically

- `LogoutSuccessHandler` — wired into the OIDC webapp chain for IdP-coordinated logout. The CSL ships a default (`CamundaOidcLogoutSuccessHandler`) via `OidcBeansConfiguration` when `authentication.method=oidc` and the host activates CSL through the `CamundaSecurityAutoConfiguration` umbrella; a host-registered bean replaces it. See [OIDC logout](#oidc-logout).
- `OidcUserService` — wired into the OIDC login flow to fetch UserInfo after token exchange. The CSL ships a default (`FailSoftOidcUserService`) via `ScopedWebappSecurityChainBuilderConfiguration` as a `@ConditionalOnMissingBean OidcUserService` when the host imports that configuration class directly, or via the `CamundaSecurityAutoConfiguration` umbrella (this bean is not gated on `authentication.method=oidc`); a host-registered bean takes precedence regardless of `user-info-required`. See [ADR-0028](../adr/0028-oidc-userinfo-fail-soft-login.md).

These are looked up via `ObjectProvider#ifAvailable`; a host bean of the matching type takes precedence, and CSL's own default applies otherwise.

## Web app authorization

The CSL's `WebAppAuthorizationCheckFilter` enforces per-web-app `ACCESS` permission on every authenticated webapp request. It runs immediately after Spring Security's `AuthorizationFilter` on the webapp chain. The filter is host-pluggable on two axes:

- **Which web app does the request belong to?** A single-web-app host returns a constant; a multi-web-app host derives from the URL path. Implement `WebAppProviderPort`.
- **What happens when access is denied?** The library default redirects to `<contextPath>/<webApp>/forbidden`. Override `WebAppAccessDeniedHandlerPort` to return JSON, forward, or anything else.

The actual permission decision delegates to the unified `AuthorizationCheckPort` (ADR-0014): the filter asks for `ACCESS` on the resolved web app as a `COMPONENT` resource and treats `Either.right(...)` as authorized. Hosts supply an `AuthorizationCheckPort` — either their own bean, or the ingredients for the library default (an `AuthorizationScopeRepositoryPort`, from which `AuthorizationConfiguration` builds `AuthorizationService`). Activation rationale lives in [ADR-0014](../adr/0014-unified-authz-framework-in-core.md).

### Activation

Add `WebAppAuthorizationFilterConfiguration` to your `@Import` list. The filter and its supporting beans are created only when all the required SPIs are present; otherwise the chain configuration's `addFilterAfterIfAvailable` call is a no-op.

```java
@Configuration
@Import({
    BaseSecurityConfiguration.class,
    OidcWebappSecurityConfiguration.class,
    OidcApiSecurityConfiguration.class,
    OidcBeansConfiguration.class,
    AuthFailureHandlerConfiguration.class,
    WebAppAuthorizationFilterConfiguration.class
})
public class HostSecurityConfiguration {}
```

### Opting out

If your host doesn't enforce per-web-app authorization (for example Hub, which has no resource→permission model that maps onto the `AuthorizationResourceType.COMPONENT` + `PermissionType.ACCESS` shape), simply omit `WebAppAuthorizationFilterConfiguration` from your `@Import` list. The chain configurations inject the filter via `ObjectProvider`; when the bean isn't there, `addFilterAfterIfAvailable(...)` is a no-op. Nothing else in the webapp chain changes.

There is no halfway state to worry about — the filter is either fully wired (you imported the configuration and registered the SPIs) or completely absent (you didn't). It's safe to add later when the host's authorization model is ready.

### Single-web-app host: constant `WebAppProviderPort`

A host that serves a single web app returns a constant id for every request:

```java
@Bean
public WebAppProviderPort singleWebAppProviderPort() {
  return request -> Optional.of("operate");
}
```

### Multi-web-app host: path-derived `WebAppProviderPort`

A host that routes `/operate/...`, `/tasklist/...`, etc. to different webapps derives the id from the first non-empty path segment:

```java
@Bean
public WebAppProviderPort pathDerivedWebAppProviderPort(final SecurityPathPort pathPort) {
  return request -> {
    final String uri = request.getRequestURI();
    final String contextPath = request.getContextPath();
    final String relative = uri.startsWith(contextPath) ? uri.substring(contextPath.length()) : uri;
    if (relative.isEmpty() || "/".equals(relative)) {
      return Optional.empty();
    }
    final int slash = relative.indexOf('/', 1);
    final String segment = slash > 0 ? relative.substring(1, slash) : relative.substring(1);
    return pathPort.webComponentNames().contains(segment) ? Optional.of(segment) : Optional.empty();
  };
}
```

`Optional.empty()` signals "this request doesn't belong to a web app" and the filter passes through without invoking the permission check. Filter requests for static assets, anonymous users, and `/forbidden` URLs are pre-filtered by the filter itself — the provider only has to handle the path-derivation question.

### Authorization data: `AuthorizationScopeRepositoryPort`

The webapp filter delegates the decision to an `AuthorizationCheckPort`. The simplest way to provide one is to register an `AuthorizationScopeRepositoryPort` (plus a `MembershipPort`): the library then builds an `AuthorizationChecker` and the default `AuthorizationService` (`AuthorizationCheckPort`) for you via `AuthorizationConfiguration`.

`AuthorizationScopeRepositoryPort` returns the scopes a set of pre-resolved owner IDs hold for a `(resourceType, permissionType)`; the library resolves the principal's owners (user/client, groups, roles, mapping rules) through `MembershipPort` before calling it. Back it with your authorization store:

```java
@Bean
public AuthorizationScopeRepositoryPort authorizationScopeRepository(final MyAuthzStore store) {
  return new MyAuthorizationScopeRepository(store);
}
```

See `SearchAuthorizationScopeRepository` in the `camunda/camunda` monorepo for a search-index-backed implementation. Hosts that need bespoke decision logic can instead register their own `AuthorizationCheckPort` bean directly — the library default backs off via `@ConditionalOnMissingBean(AuthorizationCheckPort.class)`.

### Custom `WebAppAccessDeniedHandlerPort` (optional)

The default `RedirectingWebAppAccessDeniedAdapter` calls `response.sendRedirect("<contextPath>/<webApp>/forbidden")`. To return a 403 JSON body instead:

```java
@Bean
public WebAppAccessDeniedHandlerPort jsonProblemDetailDeniedHandler(final ObjectMapper objectMapper) {
  return (request, response, webApp, authentication) -> {
    response.setStatus(HttpServletResponse.SC_FORBIDDEN);
    response.setContentType(MediaType.APPLICATION_PROBLEM_JSON_VALUE);
    objectMapper.writeValue(
        response.getWriter(),
        Map.of(
            "type", "about:blank",
            "title", "Forbidden",
            "status", 403,
            "detail", "No ACCESS permission for web app '" + webApp + "'",
            "instance", request.getRequestURI()));
  };
}
```

Registering any `WebAppAccessDeniedHandlerPort` bean disables the library default. The handler is invoked exactly once per denied request; the filter does not call `filterChain.doFilter(...)` afterwards.

### Per-scope authorization flag: `WebAppAuthorizationEnabledPort` (optional)

By default the filter skips the check for every request when `camunda.security.authorizations.enabled` is `false`. A host that serves several scopes with their own value of this flag (for example one per physical tenant) registers a `WebAppAuthorizationEnabledPort`. The filter then asks it on each request instead of reading the global flag:

```java
@Bean
public WebAppAuthorizationEnabledPort webAppAuthorizationEnabledPort(final MyScopeResolver scopes) {
  return request -> scopes.find(request).map(Scope::authorizationsEnabled).orElse(true);
}
```

The SPI only decides whether the filter asks the check port. The default `AuthorizationCheckPort` approves every request while the global flag is off, so a host with per-scope flags must also supply an `AuthorizationCheckPort` that applies each scope's flag and rejects unknown scopes. Return `true` for an unresolvable scope so that port decides. The filter asks the SPI only for authenticated requests to a resolved web app. If the SPI throws, the filter logs a warning and treats authorization as enabled.

### Required and supplied beans for web app authorization

| Bean | Default | When |
|---|---|---|
| `WebAppProviderPort` | None — host must register | Always required |
| `CamundaAuthenticationProvider` | None — host must register | Always required |
| `SecurityPathPort` | None — host must register | Always required (already present for any CSL chain) |
| `AuthorizationCheckPort` | `AuthorizationService` (gated on `AuthorizationChecker` + `@ConditionalOnMissingBean`) | The filter requires this bean — supply it either by registering an `AuthorizationScopeRepositoryPort` (default service materialises) or by registering a custom `AuthorizationCheckPort` directly |
| `AuthorizationScopeRepositoryPort` | None — host must register | Required when relying on the default `AuthorizationService`. Not needed if the host supplies its own `AuthorizationCheckPort` |
| `MembershipPort` | None — host must register | Required for the default `AuthorizationService` — the claims converter resolves principal owners through it |
| `WebAppAccessDeniedHandlerPort` | `RedirectingWebAppAccessDeniedAdapter` (gated on `WebAppProviderPort` + `@ConditionalOnMissingBean`) | Override for JSON 403, forwards, etc. |
| `WebAppAuthorizationEnabledPort` | None — the filter reads `camunda.security.authorizations.enabled` | Register when the flag differs per scope |

If any of the required beans is missing (and `AuthorizationCheckPort` not satisfied either way), the filter bean isn't created. The webapp chain still works — it just doesn't enforce the per-web-app `ACCESS` check. Adopt incrementally by registering the SPIs as you build out the host's authorization data layer.

Note: `MembershipPort` behaves differently from the rows above. Once an `AuthorizationScopeRepositoryPort` is registered (so `AuthorizationChecker` is built), `AuthorizationConfiguration` requires a `LazyTokenClaimsConverter` to construct `AuthorizationService` — and that converter is only created when `MembershipPort` is present. So a missing `MembershipPort` in that situation doesn't silently omit the filter; it fails Spring context startup with an unsatisfied dependency.

## Admin user setup

The CSL's `AdminUserCheckFilter` ensures an admin user has been provisioned before letting requests reach the rest of the application. If no admin user exists, the filter hands off to the host so the browser can be sent to a setup wizard (or whatever the host's response shape is). Once an admin user exists, the filter passes every request through. The filter is host-pluggable on two axes:

- **Has an admin user been provisioned?** Implement `AdminUserPresencePort.adminUserExists()`. Hosts answer from any combination of static configuration and live storage — the library has no opinion on the data layer.
- **What happens when no admin user exists?** The library default redirects to `<contextPath>/admin/setup`. Override `AdminUserMissingHandlerPort` to return JSON, forward, or anything else.

A third concern — which paths bypass the check entirely (typically the setup endpoint plus its static assets) — is declared on the existing `SecurityPathPort` via `adminFilterBypassPaths()`, alongside the host's other path declarations. Activation rationale lives in [ADR-0004](../adr/0004-admin-user-setup-spis.md).

### Activation

Add `AdminUserCheckFilterConfiguration` to your `@Import` list. The filter and its supporting beans are created only when the required SPIs are present; otherwise the chain configurations skip adding the filter:

```java
@Configuration
@Import({
    BaseSecurityConfiguration.class,
    OidcWebappSecurityConfiguration.class,
    OidcApiSecurityConfiguration.class,
    OidcBeansConfiguration.class,
    AuthFailureHandlerConfiguration.class,
    AdminUserCheckFilterConfiguration.class
})
public class HostSecurityConfiguration {}
```

### Opting out

If your host doesn't enforce admin-user setup (for example Hub, which doesn't model admins this way), simply omit `AdminUserCheckFilterConfiguration` from your `@Import` list. The chain configurations look up the filter via `ObjectProvider`; when the bean isn't there, the conditional addition is a no-op. Nothing else in the webapp chain changes.

There is no halfway state to worry about — the filter is either fully wired (you imported the configuration and registered the SPIs) or completely absent (you didn't). It's safe to add later when the host has an admin-presence concept in place.

### Static-config-only `AdminUserPresencePort`

A host that bootstraps admin presence from a `@Value`-injected boolean (or any other static configuration) can implement the port as a one-line lambda:

```java
@Bean
public AdminUserPresencePort staticAdminUserPresence(
    @Value("${myapp.admin-user.bootstrapped:false}") final boolean bootstrapped) {
  return () -> bootstrapped;
}
```

### Live-data `AdminUserPresencePort`

A host that consults its authorization storage to determine whether an admin user has been provisioned might combine a static-config check with a live-data lookup, mirroring the OC source behaviour:

```java
@Bean
public AdminUserPresencePort liveAdminUserPresence(
    final MyAuthzConfig authzConfig, final MyRoleService roleService) {
  return () -> {
    if (!authzConfig.bootstrappedAdminUsers().isEmpty()) {
      return true;
    }
    return roleService.hasMembers("admin", MemberType.USER);
  };
}
```

The library calls `adminUserExists()` once per request that isn't on a bypass path, so the implementation should either be cheap or cache its result. If the call throws, the filter logs at error and lets the request through — a transient secondary-storage outage must not block users.

### Bypass paths via `SecurityPathPort`

Override `adminFilterBypassPaths()` on your `SecurityPathPort` implementation to declare the setup endpoint plus any prefixes whose sub-paths the setup UI needs to load:

```java
@Override
public Set<String> adminFilterBypassPaths() {
  return Set.of("/admin/setup", "/admin/assets");
}
```

Each entry matches the request's path within the application (i.e. the URI with the servlet context path stripped) when the path equals the entry exactly or starts with `entry + "/"`. So `/admin/setup` matches `/admin/setup` (the setup endpoint itself) but not `/admin/setupbar`, and `/admin/assets` matches every sub-path under it.

### Custom `AdminUserMissingHandlerPort` (optional)

The default `RedirectingAdminUserMissingAdapter` calls `response.sendRedirect("<contextPath>/admin/setup")`. To return a JSON 503 instead:

```java
@Bean
public AdminUserMissingHandlerPort jsonProblemDetailMissingHandler(final ObjectMapper objectMapper) {
  return (request, response) -> {
    response.setStatus(HttpServletResponse.SC_SERVICE_UNAVAILABLE);
    response.setContentType(MediaType.APPLICATION_PROBLEM_JSON_VALUE);
    objectMapper.writeValue(
        response.getWriter(),
        Map.of(
            "type", "about:blank",
            "title", "Service Unavailable",
            "status", 503,
            "detail", "No admin user has been provisioned",
            "instance", request.getRequestURI()));
  };
}
```

Registering any `AdminUserMissingHandlerPort` bean disables the library default. The handler is invoked exactly once per request that fails the presence check; the filter does not call `filterChain.doFilter(...)` afterwards.

### Required and supplied beans for admin user setup

| Bean | Default | When |
|---|---|---|
| `AdminUserPresencePort` | None — host must register | Always required |
| `SecurityPathPort` | None — host must register | Always required (already present for any CSL chain). Override `adminFilterBypassPaths()` to declare the setup endpoint + asset prefixes |
| `AdminUserMissingHandlerPort` | `RedirectingAdminUserMissingAdapter` (gated on `AdminUserPresencePort` + `@ConditionalOnMissingBean`) | Override for JSON 503, forwards, alternative redirect targets, etc. |

If `AdminUserPresencePort` is absent, the filter bean isn't created. The webapp chain still works — it just doesn't enforce the admin-presence check. Adopt incrementally by registering the port once your host's authorization data layer is ready to answer.

### Filter ordering when both this and `WebAppAuthorizationCheckFilter` are active

When a host activates both `AdminUserCheckFilterConfiguration` and `WebAppAuthorizationFilterConfiguration`, the chain configurations anchor the webapp filter on the admin filter so the admin-presence redirect runs before any per-web-app permission check. The order is structurally guaranteed via `addFilterAfter(WebAppAuthorizationCheckFilter, AdminUserCheckFilter.class)` — not left to insertion-order tiebreakers — so an unprovisioned system always redirects to setup before a missing permission triggers a forbidden response.

## OIDC logout

When `authentication.method=oidc`, CSL builds a [`CamundaOidcLogoutSuccessHandler`](../../spring-boot-starter/src/main/java/io/camunda/security/spring/security/CamundaOidcLogoutSuccessHandler.java) for every OIDC webapp chain — the primary chain and each path-scoped chain — inside `ScopedWebappSecurityChainBuilder`. The handler extends Spring Security's `OidcClientInitiatedLogoutSuccessHandler` with two additions over plain RP-initiated logout. Rationale lives in [ADR-0009](../adr/0009-session-store-port-and-web-session-ownership.md).

**What ships by default**

1. **Post-logout redirect from the `Referer` header.** When the `Referer` on the logout request matches the current application's scheme, host, and effective port (default ports normalised), the URL is stored on the HTTP session under [`CamundaOidcLogoutSuccessHandler.POST_LOGOUT_REDIRECT_ATTRIBUTE`](../../spring-boot-starter/src/main/java/io/camunda/security/spring/security/CamundaOidcLogoutSuccessHandler.java) (string `"postLogoutRedirect"`). Cross-origin referers, host-confusion attempts (`https://app.example.com.evil.com/`, `https://app.example.com@evil.com/`), CR/LF-injection, and unparseable URLs are rejected. Hosts that render a post-logout page read the session attribute via the constant — not the literal string — to keep the contract stable.
2. **`login_hint` → `logout_hint` propagation.** When the OIDC user has a `login_hint` claim, it is appended as a `logout_hint` query parameter to the IdP's end-session URL. This lets providers that maintain multiple sessions per user terminate the correct one.

If the IdP's discovery document does not expose `end_session_endpoint`, the local session is still terminated and a human-readable explanation is stored on the session under `CamundaOidcLogoutSuccessHandler.REDIRECT_MESSAGE_ATTRIBUTE` so a post-logout page on the subsequent request can render it.

The handler is multi-IdP-aware — it looks up the `ClientRegistration` by the principal's `authorizedClientRegistrationId`.

**Activation and the post-logout route**

There is no `LogoutSuccessHandler` bean to register or override. CSL constructs one handler per OIDC webapp chain, each bound to that chain's own `ClientRegistrationRepository` and its own base-path prefix — a shared singleton cannot carry either, which is why the bean seam was removed.

The one host input is the post-logout landing route, declared on `SecurityPathPort`:

```java
@Override
public Optional<String> postLogoutRedirectPath() {
  return Optional.of("/post-logout");
}
```

CSL sends the IdP `{baseUrl}<basePath><route>` as the `post_logout_redirect_uri`, so a scoped chain resolves it under its own prefix. The route must start with `/`. The default is `Optional.empty()`, meaning no `post_logout_redirect_uri` is sent and the IdP applies its own default — never return `null`. Every per-scope redirect URI must be allow-listed at the IdP; multi-tenant deployments need a wildcard or pattern registration. See [ADR-0009](../adr/0009-session-store-port-and-web-session-ownership.md).

**What the route is: a default, not the final word.** Two configuration properties override it, and both are resolved **per OIDC client registration** — the flat `oidc.*` block and each `providers.oidc.<id>` entry get their own answer ([ADR-0026](../adr/0026-per-registration-post-logout-redirect-uri.md)). The precedence for one registration is:

| Configuration | What CSL sends |
|---|---|
| `post-logout-redirect-enabled: false` | nothing — the IdP applies its own post-logout default |
| `post-logout-redirect-uri` starting with `/` | `{baseUrl}` + the chain's base path + that path |
| `post-logout-redirect-uri` anything else | that value verbatim, as a URI template — **no base path** |
| neither set | `{baseUrl}` + the chain's base path + the host route above |

The verbatim form deliberately skips the base path. That is what it is for: an OP such as Auth0 matches `post_logout_redirect_uri` against its *Allowed Logout URLs* exactly and allows wildcards only in the subdomain position, so a per-cluster path prefix produces a URL no entry can ever match — and Auth0 then rejects the whole end-session request with `invalid_request` rather than logging the user out. Naming a registerable URL is how a deployment keeps the redirect instead of dropping it.

A template may use `{baseUrl}`, `{baseScheme}`, `{baseHost}`, `{basePort}`, `{basePath}` and `{registrationId}`, but must still resolve to an absolute URL — so it has to start with `{baseUrl}`, or carry an explicit scheme *and* a host position holding either `{baseHost}` or a literal hostname. `{basePath}/goodbye` is rejected even though `basePath` is supported, because it expands to a relative value; so is `https://{basePath}/goodbye`, which carries a scheme but expands to `https:///goodbye` with no host. Any other placeholder, an unbalanced brace, an absolute value with no host, a fragment (RP-Initiated Logout gives this parameter none), a value that is none of these forms, and CR/LF are all rejected at startup. Setting `post-logout-redirect-enabled: false` alongside a URI wins — no parameter is sent — and is logged at `WARN`.

Two IdPs in one deployment, behaving differently:

```yaml
camunda:
  security:
    authentication:
      method: oidc
      providers:
        oidc:
          keycloak:
            client-id: camunda-keycloak
            issuer-uri: https://keycloak.example.com/realms/camunda
            # nothing set: keeps the host route, {baseUrl}<basePath>/post-logout

          auth0:
            client-id: camunda-auth0
            issuer-uri: https://example.eu.auth0.com/
            # one Allowed Logout URLs entry covers every scope on this host
            post-logout-redirect-uri: "{baseUrl}/post-logout"
```

The map key is the registrationId — it is what the handler looks the resolved URL up under at logout, matched against the registration the user authenticated with, so these keys are not free-form labels. For a chain whose base path is `/physical-tenants/t1` on `https://camunda.example.com`, the two registrations send `https://camunda.example.com/physical-tenants/t1/post-logout` and `https://camunda.example.com/post-logout` respectively.

The `auth0` entry is the shape worth copying for a strict OP: `{baseUrl}` keeps the host dynamic but drops the scope prefix, so one registered entry matches every scope on that host, where a `/`-leading value would need one entry per scope. Quote the `{...}` form in YAML or it parses as a map. An absolute URL (`https://accounts.example.com/logged-out`) works the same way when the landing page lives off-host entirely.

The flat `camunda.security.authentication.oidc.*` block counts as one more registration here, keyed by its `registration-id` (default `oidc`), so a host can carry a flat block and per-provider entries with different post-logout behaviour on each. Two conditions apply, both from `ScopedClientRegistrationFactory#flatten`:

- The flat block only becomes a registration once its `client-id` is set. Setting `post-logout-redirect-uri` there on its own has no effect, because there is no registration for it to apply to.
- A `providers.oidc.<id>` entry **replaces** the flat block when the two share a registration id — the providers map is merged over it, whole entry at a time. With a `providers.oidc.oidc` entry present, the default-id flat block contributes nothing, and its post-logout settings are not merged in field by field.

Disabling the redirect still terminates the IdP session; the IdP renders its own logged-out page rather than returning the browser to the host, so the user is not sent back to the page they logged out from. This is orthogonal to `idp-logout-enabled`, which is intended to decide whether the IdP is contacted at all — note that flag is currently unwired and setting it changes no behaviour.

**Reading the post-logout redirect URL**

```java
import static io.camunda.security.spring.security.CamundaOidcLogoutSuccessHandler.POST_LOGOUT_REDIRECT_ATTRIBUTE;

@GetMapping("/logged-out")
public String loggedOut(final HttpSession session, final Model model) {
  final Object target = session.getAttribute(POST_LOGOUT_REDIRECT_ATTRIBUTE);
  model.addAttribute("returnTo", target instanceof String s ? s : "/");
  return "logged-out";
}
```

The CSL stores the attribute; rendering the post-logout page (or redirecting to the stored URL) remains a host concern.

**Overriding the default**

Register your own `LogoutSuccessHandler` bean. The CSL default backs off and the chain wires your bean instead:

```java
@Bean
LogoutSuccessHandler hostLogoutSuccessHandler(
    final ClientRegistrationRepository clientRegistrationRepository) {
  final var handler = new OidcClientInitiatedLogoutSuccessHandler(clientRegistrationRepository);
  handler.setPostLogoutRedirectUri("{baseUrl}/host-specific-logged-out");
  return handler;
}
```

Registering a custom `LogoutSuccessHandler` bean is the only override path — there is no opt-out flag.

## Failure response contract

`AuthFailureHandler` is an interface; the library's default implementation (`JsonProblemDetailAuthFailureHandler`) returns RFC 7807 problem-detail JSON for every authentication and authorization failure on every chain. Bodies look like:

```json
{
  "type": "about:blank",
  "title": "Unauthorized",
  "status": 401,
  "detail": "<exception message>",
  "instance": "/api/foo"
}
```

The 401 vs 403 split:

- 401 — no authentication present, or authentication failed.
- 403 — authentication present but insufficient permissions.

For OIDC API chains, bearer-token failures also pass through `LoggingAuthenticationFailureHandler`. It answers as follows:

- `503` with `Retry-After: 5` and the message `Identity provider is unavailable`, when the identity provider cannot be reached. The message names no URL or host. This applies when:
  - The provider of the issuer cannot be reached to resolve it: an I/O error or a server error. Other resolution failures answer `500`.
  - The JWK Set cannot be fetched: a connect or read timeout, an I/O error, an HTTP error status, or a wait for a cache refresh that ran out of time. A wrong `jwk-set-uri` is in this group, so it answers `503` until the configuration is fixed.
  - With additional JWK Set URIs, a source cannot be reached and no source has the key.
- `500` for other technical problems (`AuthenticationServiceException`), such as a JWK Set that is fetched but cannot be parsed. A retry does not fix an unparsable JWK Set.
- `401` for all other authentication failures.

The log shows:

- For an unreachable provider, one `WARN` each minute for each provider, with a stack trace.
- For an unreachable JWK Set endpoint, one `WARN` each minute for each endpoint, without a stack trace. It names the endpoint by scheme, host, port and path only. Check that endpoint first.
- For an unparsable JWK Set, the same rate-limited `WARN`, also when an additional JWK Set URI supplies the key. The handler logs the `500` at `DEBUG` only.
- For a failed background refresh of the cached keys, a separate `WARN` that names the endpoint.
- For other `500` cases, a `WARN` with a stack trace for each request.

To return a different problem-detail schema, register your own `AuthFailureHandler` bean. The library's default backs off automatically.

## CSRF, headers, sessions

When `camunda.security.csrf.enabled=true` (the default), every API and webapp chain applies cookie-backed CSRF protection through `CsrfProtectionRequestMatcher`. Allowed methods (GET/HEAD/TRACE/OPTIONS), unprotected paths, the logout endpoint, and any host-supplied `csrf.ignored-path-patterns` are exempt — but the login endpoint (`/login`, and its scoped `<basePath>/login` variants) is not: it requires a valid CSRF token unconditionally, even on a browser with no session yet, and this cannot be overridden by `ignored-path-patterns` or an overlapping unprotected path (camunda/security-testing-findings#281; see [CSRF protection: `camunda.security.csrf.*`](#camundasecuritycsrf) above for the full rationale). Browser clients receive the token on authenticated GETs, on any request to the login endpoint (including an anonymous `GET /login`, so a first-time login can obtain one to submit back), and on the login response — the cookie name and header are both `X-CSRF-TOKEN`. Set `cookie-http-only=true` for API-only hosts that read the token from the response header instead of the cookie.

HTTP response headers are configured by `HeaderConfiguration`. Defaults are the hardened production set: nosniff, cache-control, HSTS (1 year, no preload), X-Frame-Options `SAMEORIGIN`, the bundled CSP and permissions policy, `Referrer-Policy: STRICT_ORIGIN_WHEN_CROSS_ORIGIN`, COOP `SAME_ORIGIN_ALLOW_POPUPS`, COEP `UNSAFE_NONE`, CORP `SAME_SITE`. Override individual values under `camunda.security.http-headers.*`.

Session policy:

- API chains (OIDC and basic) — `SessionCreationPolicy.NEVER`. They never create a session and never issue a cookie, but they do **restore** one: the same `SessionRepositoryFilter` the matching webapp chain uses is installed before `SecurityContextHolderFilter`, so a browser that logged in on the webapp chain is authenticated on API paths without presenting a bearer token. A bearer-only request is unaffected and still creates nothing.
- Webapp chains — session-backed. The cookie is `camunda-session`; logout clears it along with `X-CSRF-TOKEN`.

### Access-token refresh on API chains

An OIDC API chain refreshes a session-authenticated caller's access token exactly as the webapp chain does: an `OAuth2RefreshTokenFilter` runs after `AuthorizationFilter`, renews an access token that has expired — or, for tokens whose lifetime exceeds two minutes, one that expires within the next 60 seconds; the skew is deliberately skipped for shorter-lived tokens, which would otherwise sit in a perpetual refresh loop — and writes the renewed authorized client back to the session. Host code that reads the stored access token — for example to re-verify a permission against the IdP — can therefore rely on it being current on every request, not only after a webapp request. See [ADR-0039](../adr/0039-refresh-access-tokens-on-api-chains.md).

What this means operationally:

- When the access token has expired **and cannot be renewed** — no refresh token was issued, or the IdP rejects the refresh — the caller is logged out and the request gets `401` with the chain's RFC 6750 bearer challenge, instead of being served with a stale token. Deployments whose IdP issues no refresh token (for example, no `offline_access` scope) will see API sessions end at the access token's lifetime. Request `offline_access` if you need the session to outlive the access token.
- When the refresh fails because the **IdP is unreachable or erroring**, the session is kept and the request gets `503` with a `Retry-After` header, so the client can retry once the IdP recovers. Previously such a request went through with the stale token, so this is visible to operators during an IdP outage.
- The forced logout invalidates the session and expires the session and CSRF cookies — the scope's own cookie names, under the scope's path, for a path-scoped chain.
- Bearer requests are untouched: the filter acts on an `OAuth2AuthenticationToken` and ignores the `JwtAuthenticationToken` a bearer request produces.
- **Unprotected API paths are exempt.** Anything in `unprotectedApiPaths()` is permit-all, so the refresh filter skips it: a browser whose session token has expired still gets an answer from a public endpoint rather than a `401` and a forced logout.
- HTTP Basic API chains hold no OAuth2 token and get no refresh filter. Neither do the permit-all chains built for `unprotected-api=true`.
- A bearer-only deployment (`camunda.security.authentication.webapp-enabled=false`) registers no `OAuth2AuthorizedClientRepository`/`OAuth2AuthorizedClientManager`, so its API chain is built without the filter — there is no session login and so no stored token to refresh.

## What this library deliberately does *not* provide

- **Multi-IdP routing.** `OidcWebappSecurityConfiguration` uses Spring Security's default authorization request resolver. Multi-IdP support is a follow-up PR.
- **`private_key_jwt` defaults.** Implement `OidcTokenEndpointCustomizer` if needed.
- **A user database, role mapping, or membership resolution.** Those belong to the authorization side of the CSL — see the policy-model documents.

## Migrating an existing host

A typical migration from a host-owned `WebSecurityConfig`:

1. Replace your `@Bean SecurityFilterChain` methods by deleting them. Add an `@Import` list for the library's configuration classes — pick the ones that match your auth method and API protection mode (see the [Quickstart](#quickstart) snippet). Per [ADR-0003](../adr/0003-no-spring-boot-auto-configuration.md) hosts opt in to each capability explicitly; nothing activates by simply adding the dependency.
2. Move whatever you previously hand-rolled into `OidcResourceServerCustomizer` / `OidcTokenEndpointCustomizer` beans where applicable. For per-web-app authorization, register a `WebAppProviderPort` and an `AuthorizationCheckPort` (or an `AuthorizationScopeRepositoryPort` + `MembershipPort` so the library builds the default) and `@Import(WebAppAuthorizationFilterConfiguration.class)` — see [Web app authorization](#web-app-authorization). For admin-user setup, register an `AdminUserPresencePort` and `@Import(AdminUserCheckFilterConfiguration.class)` — see [Admin user setup](#admin-user-setup).
3. Implement `SecurityPathPort` with the path patterns your previous chains used.
4. Bind your existing security config to `camunda.security.*` properties (or set them explicitly).
5. If you previously constructed `JwtDecoder` / `ClientRegistrationRepository` / `OAuth2AuthorizedClientRepository` / `OAuth2AuthorizedClientManager` by hand, either delete those beans (the library's defaults will activate) or leave them and the library's defaults back off via `@ConditionalOnMissingBean`.
6. Delete the old `WebSecurityConfig`.
7. Run your existing security integration tests — RFC 7807 response bodies, 401/403 split, CSRF cookie name, and CSP defaults should match the centralised behaviour. Update any tests that asserted host-specific quirks that aren't part of the new baseline.

If a behavioural difference between your old chain and the central one looks like a bug, file it against the CSL — the goal is that the central chain is strictly better than what each host had before.
