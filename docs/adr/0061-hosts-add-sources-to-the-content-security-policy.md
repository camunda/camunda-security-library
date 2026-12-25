# ADR-0061: Hosts add sources to the Content-Security-Policy

**DRI**: Patrick Wunderlich (p-wunderlich)

**Deciders**: Nicolas Pepin-Perreault (npepinpe), Patrick Wunderlich (p-wunderlich)

**Status**: Accepted (3.2.0)

**Purpose**: Defines how a host adds origins to the Content-Security-Policy (CSP) that CSL sends. A later breaking change makes the built-in policies strict. That change has its own ADR.

**Audience**: CSL maintainers, and host engineers who run a web application behind CSL.

## Context

A security assessment found that the built-in policies are too permissive. They contain the bare source `https:` in `connect-src`, `frame-src`, `script-src` and `style-src`. They also contain `cdn.jsdelivr.net` in `script-src-elem`. The source `https:` allows content from any HTTPS origin. A script that an attacker injects can then send data to any HTTPS origin.

Hub turns the CSL policy off. The Orchestration Cluster (OC) is the only host that sends it. OC needs some of these origins. The C3 header and the SaaS notifications call console APIs on `*.camunda.io` and `*.ultrawombat.com`. Tasklist forms with a form-js iFrame field need `frame-src https:`. A host cannot add an origin without a full replacement of the policy (`mode=CUSTOM`). Thus a host must copy the built-in policy and keep it up to date.

OC sets most properties with environment variables (Helm and SaaS). A property key that is free text does not work well in an environment variable.

## Decision

**D1. Hosts add the origins that they need.** The property `camunda.security.http-headers.content-security-policy.additional-sources.<directive>` holds a list of sources. CSL adds them to the policy of the active mode. This change adds the property only. The built-in policies do not change in this change. A later breaking change makes them strict. That change has its own ADR. A host can then add its origins before the strict defaults apply.

**D2. The directive key is an enum.** `CspDirective` lists the supported directives. Spring maps `connect-src` (YAML), `CONNECT_SRC` and `connectsrc` (environment variable) to one constant. A key that is not in the enum stops the start of the host. A typo does not become a directive that the browser ignores.

**D3. The merge rules.** CSL applies these rules in every mode:

- If the policy has the directive, CSL appends the sources and removes duplicates. If the value of the directive is empty or only `'none'`, the added sources replace it.
- If the policy does not have the directive, CSL adds it at the end. A browser stops the fallback for a directive that the policy has. So the new directive starts with the sources of the first fallback directive that the policy has, and the added sources follow.
- `CspDirective` holds the fallback chains of CSP level 3. For example, `style-src-elem` falls back to `style-src` and then to `default-src`. Each constant comes after its fallbacks, so a new directive also gets the sources that the host adds to its fallback.
- If that fallback is empty or only `'none'`, the new directive starts empty. If the policy has no fallback directive, the new directive holds only the added sources. Thus a host can add `frame-ancestors`, `base-uri` or `form-action`, which have no fallback.
- If `policy-directives` holds more than one policy, separated by commas, CSL adds the sources to each policy, because the browser enforces every policy. A directive that is only `'none'` in a later policy is replaced by the added sources.
- With no additions, CSL sends the policy unchanged.

The built-in policies have `default-src`, `child-src`, `frame-src` and `worker-src`. In a `CUSTOM` policy without these directives, a new directive can change more than the added sources:

- A new directive without a fallback in the policy restricts its resource type, which the policy did not restrict before. In a list of policies, this also applies to a policy that does not have the directive.
- A new `child-src` becomes the fallback of a missing `worker-src`, in place of `script-src`.

A source is not valid if it is blank, has a character outside visible ASCII, or has `;` or `,`. Such a source can add a directive or break the header. A host name outside ASCII must use its punycode form. CSL checks the sources at startup, also when the CSP is disabled. CSL checks them again each time it resolves the policy, so a value that a host sets after the binding is also checked.

**D4. CSL warns about permissive host sources.** CSL writes a WARN message at startup in these cases:

- A host source is `https:`, `http:`, `*`, `'unsafe-inline'` or `'unsafe-eval'` in a directive that has `-src` in its name, for example `script-src-elem`. CSL checks `additional-sources` and `policy-directives`. Each message names the property that holds the source.
- `mode` is `CUSTOM`, `policy-directives` has no directives, and `additional-sources` has a source. CSL then sends no policy and ignores the sources.

CSL does not check the built-in policies, and it does not check a source that it copies from a fallback directive. CSL writes no WARN message when the CSP is disabled. The check is best effort and covers only the listed tokens. A host can keep a permissive source, but the host must do it on purpose.

## Consequences

- A host adds an origin with one property and does not copy the built-in policy.
- A host that sets an origin in `script-src` must know that `script-src-elem` has priority for `<script src>` in current browsers.
- OC must add its console origins and the `frame-src` origin for form-js before the strict defaults apply. This is a task for the later breaking change.
- A directive that is not in `CspDirective` needs a code change in CSL.

## Alternatives considered

- **Replace the whole policy with `mode=CUSTOM`.** Rejected. Each host must copy the built-in policy and keep it up to date.
- **String keys for the directive.** Rejected. A key in an environment variable cannot hold hyphens, and a typo stays hidden (D2).
- **Keep the permissive defaults.** Rejected for the later breaking change, which has its own ADR.

## Source

- A security assessment finding about permissive CSP defaults
