# ADR-0056: CSL serves the public client discovery endpoint from its own security chain

**DRI**: [Bojan Mudric](https://github.com/bmudric)

**Deciders**: [Bojan Mudric](https://github.com/bmudric)

**Status**: Accepted (3.1.0)

**Purpose**: Defines who owns the `/.well-known/camunda-auth` endpoint, how CSL serves it, which OIDC registrations it advertises, and how it writes the values.

**Audience**: CSL maintainers, and host engineers who embed CSL.

## Context

Public clients, for example c8ctl and Desktop Modeler, sign in a user with the authorization code flow and PKCE. A public client is an OAuth client that cannot keep a secret. To start the login, such a client needs the issuer of the identity provider (IdP). It also needs the client ID and the request parameters that give a token that the component accepts. Today the user enters these values on each machine.

Each component that uses CSL will publish these values in a discovery document. The client reads the document and starts the login with no local configuration. The PDP repository defines the JSON shape of the document in [ADR 0003](https://github.com/camunda/pdp-initiative-ea-identity--access-at-scale/blob/main/user-based-auth-for-camunda-envs/adr/0003-discovery-document-schema.md). This ADR does not repeat the shape. It records the decisions for the CSL code. The PDP repository records the same decisions in [decisions.md](https://github.com/camunda/pdp-initiative-ea-identity--access-at-scale/blob/main/user-based-auth-for-camunda-envs/decisions.md) (entry of 2026-12-09). The work is tracked in [#890](https://github.com/camunda/camunda-security-library/issues/890).

The code facts that this ADR depends on:

- A host app can give CSL path-scoped configurations through `CamundaSecurityScopeProvider` ([ADR-0013](0013-camunda-security-scope-provider-spi.md)). CSL reads the scopes one time at startup, in `ScopedSecurityChainRegistrar`. Each scope has a base path and its own authentication configuration. The core of CSL does not know what a scope means. A host app can map it to a physical tenant.
- `CamundaSecurityFilterChainConstants` defines the order constants: `ORDER_UNPROTECTED` is 0, `ORDER_API` is 1, `ORDER_WEBAPP` is 2, and `ORDER_UNHANDLED` is 3. `BaseSecurityConfiguration` uses only 0 and 3. Its chain at order 0 is the unprotected-paths chain. Its two chains at order 3 depend on the property `catch-all-unhandled-paths-enabled`. None of its chains has `@ConditionalOnMissingBean`.
- The API chains use the configuration of the first registration of an issuer for all tokens of that issuer. `IssuerOwnership` implements this ([ADR-0025](0025-deferred-oidc-resolution.md)).
- A host app that imports the CSL configurations one by one can leave out `ScopedSecurityChainConfiguration` ([ADR-0013](0013-camunda-security-scope-provider-spi.md)). Then the scopes bean of D8 does not exist.
- A validation failure of a registration block logs a warning and does not stop the startup ([ADR-0029](0029-warn-instead-of-block-on-provider-block-validation.md)).
- [ADR-0022](0022-camunda-branded-multi-idp-login-picker.md) already writes a response from a filter in a chain, not from a Spring MVC controller.

Which component owns the endpoint, and how does it make the document?

## Decision

- **D1: CSL owns the suffix `/.well-known/camunda-auth` on every path.** CSL serves the document at the root and at the base path of each scope. CSL answers 404 for all other base paths. The host app cannot change the endpoint, replace it, or turn it off. The host app adds no path and no configuration for it.
- **D2: A CSL security chain serves the endpoint.** The order of the chain will be `ORDER_DISCOVERY = -1`, a new constant in `CamundaSecurityFilterChainConstants`. The chain sorts before all other CSL chains. The chain will be in `BaseSecurityConfiguration`, so each host app that uses CSL gets it with no change. Like the other chains of that class, it will have no `@ConditionalOnMissingBean`, so a host app cannot replace it. It will have no property to turn it off.
- **D3: The chain matches only `GET` and `HEAD`.** It will match each path that ends in `/.well-known/camunda-auth`. The match is case-sensitive and has no trailing slash. The chain will have no authentication filter, no session, and no CSRF check. It will ignore the `Authorization` header. A filter in the chain will write the response. A filter fits better than a controller because the chain has no host-owned request mapping to depend on (see ADR-0022).
- **D4: CSL advertises a registration only if it passes these rules.** [#938](https://github.com/camunda/camunda-security-library/issues/938) adds the rules. The registration must have the new property `advertise: true`. Its client type must be `public` or `hybrid` ([ADR-0042](0042-oidc-client-type-and-client-authentication-method-none.md)). CSL must use it: `withoutUnusableRegistrations` keeps it, so it has a registration ID and its client type does not contradict its other properties. A problem that the validation only reports with a warning does not remove a registration ([ADR-0029](0029-warn-instead-of-block-on-provider-block-validation.md)). The registration must have a `client-id`. It must have an `issuer-uri` that is an absolute URI with a host and with no user information, no query and no fragment, as OpenID Connect Discovery 1.0 requires for an issuer. The endpoint has no authentication, so a user name or a password in the URI must not go into the document. The warning does not show the value of the URI. CSL does not require `https`, so a local IdP with `http` stays possible. The rules check the `resource` values that the login of the host app sends: the property `resource` if it is not empty, otherwise the key `resource` of `authorize-request.additional-parameters`. Each value must be an absolute URI with no fragment (RFC 8707). A `resource` value of the map that CSL cannot convert is also a reason not to advertise. A value under another key of the map that CSL cannot convert does not stop the advertising. CSL leaves out only that key (D5). Thus each advertised entry passes the schema of the document. CSL logs one warning for each registration with `advertise: true` that it does not advertise. The warning names the registration and all the reasons. A registration that CSL uses but does not advertise stays usable for the login and for the token check. CSL does not advertise a registration that has endpoints set one by one and no `issuer-uri`.
- **D5: The document comes from the configuration only.** [#939](https://github.com/camunda/camunda-security-library/issues/939) adds the code that makes the document. The rules are these. ADR 0003 of the PDP repository defines the members.
  - The key `scope` of `authorize-request.additional-parameters` replaces the property `scope`.
  - The property `resource` replaces the key `resource` of the map.
  - All other keys of the map go into the document as they are, with no filter. This includes keys that the client owns, for example `prompt`.
  - `clients` is empty when the authentication method is not `oidc`.
  - CSL leaves out an optional member that has no value. The document has no `null` values.
  - CSL does not call the IdP.
  - The document does not contain `max_age`. The login of the host app adds `max_age` from its own setting for the webapp session. This value does not apply to a client such as c8ctl. An operator who wants to advertise `max_age` puts it in `authorize-request.additional-parameters`.
  - CSL converts each value of the map to a form that the client understands:
    - A string stays as it is.
    - A number or a boolean becomes a string.
    - A list or an array becomes an array of strings.
    - A list or an array under the key `scope` becomes one string. A space separates the values.
    - CSL leaves out any other value, for example a map. CSL logs a warning that names the registration and the key, not the value.
- **D6: The format that the client understands has priority.** The client understands a format by RFC or by common practice. For example, RFC 8707 defines `resource` as repeated parameters, and RFC 6749 defines `scope` as a string with values that a space separates. When this format and the format of Spring Security differ, the document uses the client format.
- **D7: Two registrations with the same issuer get the audiences of the first registration.** The API chains use the first registration of an issuer for all tokens of that issuer ([ADR-0025](0025-deferred-oidc-resolution.md)). Two issuer URIs that differ only by a trailing slash are one issuer, as in `IssuerUris` and `IssuerOwnership`. The first registration is the first registration in the order of the configuration that `withoutUnusableRegistrations` keeps. The API chains apply the same filter before they select the owner of an issuer. CSL selects this registration before it applies the rules of D4. The document gives the audiences of the first registration in `accepted_audiences` of each advertised entry of that issuer. The first registration can be a registration that CSL does not advertise. This makes item 8 of PDP ADR 0003 more exact: the first registration of the issuer, advertised or not, sets the audiences. CSL logs one warning that names both registrations if the configured audiences differ.
- **D8: The set of scopes does not change after startup.** The discovery chain depends on this. [#940](https://github.com/camunda/camunda-security-library/issues/940) will register the scopes that `ScopedSecurityChainRegistrar` read as one immutable bean. The discovery chain must also work when this bean does not exist. Then only the root has a document. [ADR-0013](0013-camunda-security-scope-provider-spi.md) stays unchanged. #940 will add the rule to the Javadoc of `CamundaSecurityScopeProvider`. This ADR also states the rule.

### Why

- **CSL owns the suffix.** The Orchestration Cluster routes a physical tenant path to a handler only for some path roots, and `/.well-known` is not one of them. A host mapping cannot serve the document at the base path of each scope. If CSL owns the whole suffix, the answer is the same in each host app. An unknown base path gets 404 from CSL, not from the host.
- **Order -1.** A chain with a lower order catches a request first. The discovery chain must sort before the unprotected chain and before the API and webapp chains. Otherwise a catch-all chain can claim the path and ask for a login.
- **A filter, not a controller.** The chain needs no host mapping. The filter writes a status, two headers, and a body. This is the same pattern as the login picker.
- **No switch.** A switch can hide the endpoint from a client. The endpoint is additive and read-only, and `advertise` is `false` by default. An existing deployment serves an empty `clients` array.
- **Client format first.** The client sends the values to the IdP. A format that the IdP does not accept breaks the login. The client ignores a Spring-specific format.
- **First registration wins.** The client uses the audiences to check the token after the login. The API chain uses the audiences of the first registration. A different value in the document gives a wrong result.
- **Warn, not block.** An invalid registration must not stop a deployment that works today (ADR-0029).

## Consequences

- Each host app that uses CSL serves `/.well-known/camunda-auth` with no code change. An existing deployment serves `{"version": 1, "clients": []}` until an operator sets `advertise: true` on a registration.
- A host app cannot use the path `*/.well-known/camunda-auth` for another purpose. A host chain with an order lower than -1, or a servlet filter, must not catch this path. [#941](https://github.com/camunda/camunda-security-library/issues/941) adds this to the adopter guide.
- The path of the document stays at the base path of each scope. A request rewrite filter, for example the default-tenant rewrite in [#213](https://github.com/camunda/camunda-security-library/issues/213), must not change the discovery path.
- The document is a public contract. A change that breaks clients needs a decision in the PDP repository and a new `version`.
- The keys of `authorize-request.additional-parameters` of an advertised registration are public. The login of the host app already puts them in the authorization URL.
- Two registrations with the same issuer cannot advertise different audiences. Both can exist, for example a `confidential` registration for the login of the host app and an advertised `public` registration for c8ctl. The audiences of the first registration apply to all tokens of the issuer. An operator puts each audience that the issuer needs into the `audiences` of the first registration.
- A host that changes its scopes after startup gets no new document for the new scopes until the next start.
- The chain has no CORS headers. No browser app reads the document.

## Alternatives Considered

- **A Spring MVC controller in each host app.** Rejected. Each host app must map the path, and the host routing of a physical tenant does not reach `/.well-known`.
- **A property that turns the endpoint off.** Rejected. It adds a state that a client cannot predict. The endpoint is additive and read-only.
- **`@ConditionalOnMissingBean` on the chain.** Rejected. Then a host app can replace the endpoint and change the contract.
- **Let the host app give the document.** Rejected. Each host app writes the same logic, and the documents can differ.
- **Change ADR-0013 to state that scopes are fixed.** Rejected. ADR-0013 is a decided record. This ADR adds the statement.
- **Filter the keys of the request parameters in CSL.** Rejected. The client decides which keys it sends. CSL adds no new property for the parameters.

## Source

- Issue: [#936](https://github.com/camunda/camunda-security-library/issues/936). Epic: [#890](https://github.com/camunda/camunda-security-library/issues/890).
- Schema: [ADR 0003 of the PDP repository](https://github.com/camunda/pdp-initiative-ea-identity--access-at-scale/blob/main/user-based-auth-for-camunda-envs/adr/0003-discovery-document-schema.md).
- Decisions: [decisions.md of the PDP repository](https://github.com/camunda/pdp-initiative-ea-identity--access-at-scale/blob/main/user-based-auth-for-camunda-envs/decisions.md), entry of 2026-12-09.
