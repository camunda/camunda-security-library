# ADR-0056: CSL serves the public client discovery endpoint from its own security chain

**DRI**: [Bojan Mudric](https://github.com/bmudric)

**Deciders**: [Bojan Mudric](https://github.com/bmudric)

**Status**: Accepted (3.1.0)

**Purpose**: Defines who owns the `/.well-known/camunda-auth` endpoint, how CSL serves it, which OIDC registrations it advertises, and how it writes the values.

**Audience**: CSL maintainers, and host engineers who embed CSL.

## Context

Public clients, for example c8ctl and Desktop Modeler, sign in a user with the authorization code flow and PKCE. A public client is an OAuth client that cannot keep a secret. To start the login, such a client needs the issuer of the identity provider (IdP). It also needs the client ID and the request parameters that give a token that the component accepts. Today the user enters these values on each machine.

Each component that uses CSL will publish these values in a discovery document. The client reads the document and starts the login with no local configuration. The PDP repository defines the JSON shape of the document in [ADR 0003](https://github.com/camunda/pdp-initiative-ea-identity--access-at-scale/blob/main/user-based-auth-for-camunda-envs/adr/0003-discovery-document-schema.md). This ADR does not repeat the shape. It records the decisions for the CSL code. The PDP repository records the same decisions in [decisions.md](https://github.com/camunda/pdp-initiative-ea-identity--access-at-scale/blob/main/user-based-auth-for-camunda-envs/decisions.md) (entry of 2026-12-09). The work is tracked in [#890](https://github.com/camunda/camunda-security-library/issues/890). Its sub-issues give the rules for the implementation.

The decisions depend on these facts:

- A host app can give CSL path-scoped configurations through `CamundaSecurityScopeProvider` ([ADR-0013](0013-camunda-security-scope-provider-spi.md)). Each scope has a base path and its own authentication configuration. CSL reads the scopes one time at startup. A host app that imports the CSL configurations one by one can leave out the scoped chains.
- The chains of `BaseSecurityConfiguration` have no `@ConditionalOnMissingBean`. The lowest order of a CSL chain is 0.
- The API chains use the configuration of the first registration of an issuer for all tokens of that issuer ([ADR-0025](0025-deferred-oidc-resolution.md)).
- A validation failure of a registration logs a warning and does not stop the startup ([ADR-0029](0029-warn-instead-of-block-on-provider-block-validation.md)).

Which component owns the endpoint, and how does it make the document?

## Decision

- **D1: CSL owns the suffix `/.well-known/camunda-auth` on every path.** CSL serves the document at the root and at the base path of each scope. CSL answers 404 for all other base paths. The host app cannot change the endpoint, replace it, or turn it off. The host app adds no path and no configuration for it.
- **D2: A CSL security chain serves the endpoint.** The chain is in `BaseSecurityConfiguration`, with the order `ORDER_DISCOVERY = -1`. Thus it sorts before all other CSL chains. Like the other chains of that class, it has no `@ConditionalOnMissingBean` and no property to turn it off.
- **D3: The endpoint is public and read-only.** The chain matches only `GET` and `HEAD`. It has no authentication, no session, and no CSRF check. A filter in the chain writes the response, not a Spring MVC controller, as for the login picker ([ADR-0022](0022-camunda-branded-multi-idp-login-picker.md)). [#941](https://github.com/camunda/camunda-security-library/issues/941) gives the matcher and the response.
- **D4: An operator selects each advertised registration.** CSL advertises a registration only if it has the new property `advertise: true` and the client type `public` or `hybrid` ([ADR-0042](0042-oidc-client-type-and-client-authentication-method-none.md)). CSL must use the registration: the validation keeps it as usable. A registration that only checks the tokens of external clients is also possible (ADR-0042). Each advertised entry must pass the schema of the document. Its issuer must be a valid issuer identifier of OpenID Connect Discovery 1.0, but `http` stays possible for a local IdP. The endpoint has no authentication, so no secret goes into the document, for example user information in a URI. If a registration with `advertise: true` breaks a rule, CSL does not advertise it and logs a warning. The registration stays usable for the login and for the token check. [#938](https://github.com/camunda/camunda-security-library/issues/938) gives the rules.
- **D5: The document comes from the configuration only.** CSL does not call the IdP. The document gives the request parameters of the registration, with the same precedence as the login of the host app. A value that the login adds from another setting, for example `max_age`, is not in the document. CSL does not filter the keys of the request parameters, because the client decides which keys it sends. [#939](https://github.com/camunda/camunda-security-library/issues/939) gives the mapping.
- **D6: The format that the client understands has priority.** The client understands a format by RFC or by common practice. For example, RFC 8707 defines `resource` as repeated parameters, and RFC 6749 defines `scope` as a string with values that a space separates. When this format and the format of Spring Security differ, the document uses the client format. #939 gives the conversion for each value type.
- **D7: In one authentication configuration, one issuer has one set of audiences.** The root and each scope have their own authentication configuration and their own document. In each configuration, the first usable registration of an issuer sets `accepted_audiences` for each advertised entry of that issuer. This registration can be a registration that CSL does not advertise. This makes item 8 of PDP ADR 0003 more exact.
- **D8: The set of scopes does not change after startup.** The discovery chain depends on this. [#940](https://github.com/camunda/camunda-security-library/issues/940) gives the scopes to the chain and adds the rule to the Javadoc of `CamundaSecurityScopeProvider`. If the host app leaves out the scoped chains, only the root has a document.

### Why

- **CSL owns the suffix.** The Orchestration Cluster routes a physical tenant path to a handler only for some path roots, and `/.well-known` is not one of them. A host mapping cannot serve the document at the base path of each scope. If CSL owns the whole suffix, the answer is the same in each host app.
- **Order -1.** A chain with a lower order catches a request first. If the discovery chain sorts after a catch-all chain, that chain can claim the path and ask for a login.
- **A filter, not a controller.** The chain needs no host mapping.
- **No switch.** A switch can hide the endpoint from a client. The endpoint is additive and read-only, and `advertise` is `false` by default.
- **Public data only.** Anyone can read the document. The login of the host app already puts the request parameters in its authorization URL.
- **Client format first.** The client sends the values to the IdP. A format that the IdP does not accept breaks the login.
- **First registration wins.** The client uses the audiences to check the token after the login. In one configuration, the API chain checks all tokens of an issuer with the audiences of the first registration. A different value in the document gives a wrong result.
- **Warn, not block.** An invalid registration must not stop a deployment that works today (ADR-0029).

## Consequences

- Each host app that uses CSL serves `/.well-known/camunda-auth` with no code change. An existing deployment serves `{"version": 1, "clients": []}` until an operator sets `advertise: true` on a registration.
- A host app cannot use the path `*/.well-known/camunda-auth` for another purpose. A host chain with an order lower than -1, or a servlet filter, must not catch this path.
- A request rewrite filter, for example the default-tenant rewrite in [#213](https://github.com/camunda/camunda-security-library/issues/213), must not change the discovery path.
- The document is a public contract. A change that breaks clients needs a decision in the PDP repository and a new `version`.
- In one authentication configuration, two registrations with the same issuer cannot advertise different audiences. An operator puts each audience that the issuer needs into the `audiences` of the first registration. Two scopes can share an issuer and use different audiences.
- A host that changes its scopes after startup gets no new document for the new scopes until the next start.
- The chain has no CORS headers. No browser app reads the document.

## Alternatives Considered

- **A Spring MVC controller in each host app.** Rejected. Each host app must map the path, and the host routing of a physical tenant does not reach `/.well-known`.
- **A property that turns the endpoint off.** Rejected. It adds a state that a client cannot predict.
- **`@ConditionalOnMissingBean` on the chain.** Rejected. Then a host app can replace the endpoint and change the contract.
- **Let the host app give the document.** Rejected. Each host app writes the same logic, and the documents can differ.
- **Change ADR-0013 to state that scopes are fixed.** Rejected. ADR-0013 is a decided record. This ADR adds the statement.
- **Filter the keys of the request parameters in CSL.** Rejected. The client decides which keys it sends.

## Source

- Issue: [#936](https://github.com/camunda/camunda-security-library/issues/936). Epic: [#890](https://github.com/camunda/camunda-security-library/issues/890).
- Schema: [ADR 0003 of the PDP repository](https://github.com/camunda/pdp-initiative-ea-identity--access-at-scale/blob/main/user-based-auth-for-camunda-envs/adr/0003-discovery-document-schema.md).
- Decisions: [decisions.md of the PDP repository](https://github.com/camunda/pdp-initiative-ea-identity--access-at-scale/blob/main/user-based-auth-for-camunda-envs/decisions.md), entry of 2026-12-09.
