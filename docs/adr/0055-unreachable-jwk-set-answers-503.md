# ADR-0055: An unreachable JWK Set answers 503 and is reported once per endpoint

**DRI**: Ana Vinogradova (ana-vinogradova-camunda)

**Deciders**: Ana Vinogradova (ana-vinogradova-camunda), Ben Sheppard (Ben-Sheppard)

**Status**: Accepted (1.5.0)

**Purpose**: Defines the HTTP answer and the log output when CSL cannot fetch the JWK Set of an identity provider. Partly supersedes ADR-0006.

**Audience**: CSL maintainers, and host engineers who run CSL or override its JWKS classes.

## Context

CSL verifies a bearer token with a key from the JWK Set of its identity provider. `JWSKeySelectorFactory` builds one Nimbus source for each JWK Set URI ([ADR-0046](0046-resilient-jwks-refresh-and-timeouts.md)). With additional URIs, `CompositeJWKSource` asks each source in order ([ADR-0006](0006-multi-idp-oidc-configuration.md)).

A failed fetch answered 500, so a client could not tell an outage from a defect. The composite logged a WARN with a stack trace for each failed source on each request. The exception message can quote the URL with its user-info.

## Decision

- **D1: An unreachable JWK Set answers 503.** A fetch failure is a `JWKSetUnavailableException` that is not a `JWKSetParseException`: a timeout, an I/O error, an HTTP error status, or a cache-refresh wait that ran out. The bearer failure handler answers 503 with `Retry-After: 5` and the message `Identity provider is unavailable`.
- **D2: An unparsable JWK Set stays 500.** A retry reads the same answer.
- **D3: One WARN each minute for each JWK Set URI and kind of failure.** A fetch failure and a parse failure each have their own limit. The factory wraps each source in `JwksFailureLoggingSource`, also when a host overrides `createJWKSource`. The WARN names the redacted endpoint and the exception types, without a stack trace.
- **D4: The composite and the handler log at DEBUG.** D3 already reports the failure.
- **D5: A retrieval failure wins in the composite.** If no source has the key and a source cannot be reached, the answer is 503, whatever the order of the URIs. If every source answered without the key, the answer is 401.

### Why

- **503 also for a 4xx.** Nimbus gives the status only in the message text, and a 429 is worth a retry. A wrong `jwk-set-uri` answers 503 until it is fixed, and the WARN names it.
- **`Retry-After: 5`.** A hint only, because a failure is not cached. `OAuth2RefreshTokenFilter` sends the same value ([ADR-0039](0039-refresh-access-tokens-on-api-chains.md)).
- **A retrieval failure first.** A valid token whose key is on the unreachable source gets 503, not 401, which can log the user out.

## Supersedes

Partly supersedes ADR-0006: point 2 of `CompositeJWKSource.get` (a WARN for each failed source) is replaced by D4, and point 5 (rethrow the last failure) by D5. All other decisions of ADR-0006 stay in force.

## Consequences

- A client can tell an outage (503) from a defect (500), and it retries.
- One WARN each minute names the failed endpoint, also when another source supplies the key.
- A wrong `jwk-set-uri` answers 503 until the configuration is fixed.
- Two URIs that differ only in the query or user-info get two WARN lines that read the same.
- A host that builds its own Nimbus JWK source gets these failures at DEBUG only.
- The rate limiter can let one extra WARN through for a key at the end of an interval.

## Alternatives Considered

- **Keep 500 for a 4xx.** Rejected. It needs the message text, and a 429 must stay retryable.
- **401 when at least one source answered.** Rejected. A valid token gets 401 during a partial outage.
- **The HTTP status in the WARN.** Rejected. It needs message text in the log.
