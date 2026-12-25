/*
 * Copyright Camunda Services GmbH and/or licensed to Camunda Services GmbH under
 * one or more contributor license agreements. See the NOTICE file distributed
 * with this work for additional information regarding copyright ownership.
 * Licensed under the Camunda License 1.0. You may not use this file
 * except in compliance with the Camunda License 1.0.
 */
package io.camunda.security.api.model.config.headers;

import java.util.ArrayList;
import java.util.EnumMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Pattern;
import org.jspecify.annotations.Nullable;

/**
 * Configures Content Security Policy (CSP) to prevent XSS and other content injection attacks.
 *
 * <p>The library ships two built-in default policies — {@link #DEFAULT_SAAS_SECURITY_POLICY} and
 * {@link #DEFAULT_SM_SECURITY_POLICY}. The active default is selected by {@link #getMode()}: hosts
 * deployed in SaaS environments set {@code mode = SAAS}; self-managed deployments use the default
 * {@code SELF_MANAGED}. To supply a custom policy, set {@code mode = CUSTOM} and populate {@link
 * #setPolicyDirectives(String)}.
 *
 * <p>To add origins to the active policy, set {@link #setAdditionalSources(Map)}. The key is a
 * {@link CspDirective}. The value is the list of sources to add to that directive. This works in
 * every mode, and the host does not need to copy the built-in policy. The library appends each
 * source to the directive. If the policy does not have the directive, the library adds it at the
 * end and starts it with the sources of its first fallback directive that the policy has (see
 * {@link CspDirective#fallbacks()}), so the browser keeps the fallback. Each source must be
 * non-blank, must hold only visible ASCII characters and must not contain {@code ;} or {@code ,}.
 * For example, {@code
 * camunda.security.http-headers.content-security-policy.additional-sources.connect-src[0]=https://api.example.com}.
 *
 * @see <a
 *     href="https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy">MDN:
 *     Content-Security-Policy</a>
 */
public class ContentSecurityPolicyConfig {

  public static final String DEFAULT_SAAS_SECURITY_POLICY =
      "default-src 'self'; "
          + "base-uri 'self'; "
          + "script-src 'self' https: osano.com *.osano.com *.appcues.com *.chargebee.com *.mixpanel.com ajax.cloudflare.com static.cloudflareinsights.com; "
          + "script-src-elem 'self' cdn.jsdelivr.net *.mixpanel.com osano.com *.osano.com *.appcues.com appcues.com cloudflareinsights.com; "
          + "connect-src 'self' https: cdn.jsdelivr.net *.appcues.net wss://api.appcues.net *.osano.com *.mixpanel.com; "
          + "style-src 'self' 'unsafe-inline' https: cdn.jsdelivr.net *.appcues.com *.osano.com *.mixpanel.com *.googleapis.com *.chargebee.com; "
          + "img-src * data: 'self' blob:; "
          + "form-action 'self'; "
          + "frame-ancestors 'self'; "
          + "frame-src 'self' https: *.osano.com *.mixpanel.com *.chargebee.com blob:; "
          + "object-src 'self' blob:; "
          + "font-src 'self' data: fonts.camunda.io cdn.jsdelivr.net fonts.gstatic.com; "
          + "worker-src 'self' *.osano.com *.mixpanel.com blob:; "
          + "child-src; "
          + "script-src-attr 'none'";

  public static final String DEFAULT_SM_SECURITY_POLICY =
      "default-src 'self'; "
          + "base-uri 'self'; "
          + "script-src 'self' https: *.chargebee.com *.mixpanel.com ajax.cloudflare.com static.cloudflareinsights.com; "
          + "script-src-elem 'self' cdn.jsdelivr.net ; "
          + "connect-src 'self' https: *.mixpanel.com cloudflareinsights.com *.appcues.net wss://api.appcues.net cdn.jsdelivr.net; "
          + "style-src 'self' https: 'unsafe-inline' cdn.jsdelivr.net *.googleapis.com *.chargebee.com; "
          + "img-src data: 'self' blob:; "
          + "form-action 'self'; "
          + "frame-ancestors 'self'; "
          + "frame-src 'self' https: *.chargebee.com blob: ; "
          + "object-src 'self' blob:; "
          + "font-src 'self' data: fonts.camunda.io cdn.jsdelivr.net; "
          + "worker-src 'self' blob:; "
          + "child-src; "
          + "script-src-attr 'none'";

  // CSP source expressions are ASCII. A host name outside ASCII must use its punycode form.
  private static final Pattern INVALID_SOURCE = Pattern.compile("[^\\x21-\\x7E]|[;,]");

  private static final Set<String> PERMISSIVE_SOURCES =
      Set.of("https:", "http:", "*", "'unsafe-inline'", "'unsafe-eval'");

  /** Selects which built-in default policy applies, or whether a custom policy is in effect. */
  public enum Mode {
    /** Use {@link #DEFAULT_SAAS_SECURITY_POLICY}. */
    SAAS,
    /** Use {@link #DEFAULT_SM_SECURITY_POLICY}. */
    SELF_MANAGED,
    /** Use the value of {@link #getPolicyDirectives()} verbatim. */
    CUSTOM
  }

  /** Default: true (enabled). */
  private boolean enabled = true;

  /** Default: SELF_MANAGED. Hosts in SaaS deployments set this to SAAS. */
  private Mode mode = Mode.SELF_MANAGED;

  /** Used when {@link #getMode()} is {@link Mode#CUSTOM}. */
  private @Nullable String policyDirectives;

  /** Default: false. When true, uses Content-Security-Policy-Report-Only. */
  private boolean reportOnly = false;

  /** Sources that the library adds to the resolved policy, by directive. Default: none. */
  private Map<CspDirective, List<String>> additionalSources = new EnumMap<>(CspDirective.class);

  public boolean isEnabled() {
    return enabled;
  }

  public void setEnabled(final boolean enabled) {
    this.enabled = enabled;
  }

  public boolean isDisabled() {
    return !enabled;
  }

  public Mode getMode() {
    return mode;
  }

  public void setMode(final Mode mode) {
    this.mode = mode;
  }

  public @Nullable String getPolicyDirectives() {
    return policyDirectives;
  }

  public void setPolicyDirectives(final String policyDirectives) {
    this.policyDirectives = policyDirectives;
  }

  public boolean isReportOnly() {
    return reportOnly;
  }

  public void setReportOnly(final boolean reportOnly) {
    this.reportOnly = reportOnly;
  }

  public Map<CspDirective, List<String>> getAdditionalSources() {
    return additionalSources;
  }

  /**
   * Replaces the additional sources with a copy of the argument. Later changes to the argument do
   * not change this config.
   *
   * @throws IllegalArgumentException if the map, a list or a source is null
   */
  public void setAdditionalSources(final Map<CspDirective, List<String>> additionalSources) {
    if (additionalSources == null) {
      throw new IllegalArgumentException("additional-sources must not be null");
    }
    final Map<CspDirective, List<String>> copy = new EnumMap<>(CspDirective.class);
    additionalSources.forEach(
        (directive, sources) -> {
          final String property = "additional-sources." + directive.directiveName();
          if (sources == null) {
            throw new IllegalArgumentException(property + " must not be null");
          }
          if (sources.stream().anyMatch(Objects::isNull)) {
            throw new IllegalArgumentException(property + " must not contain a null source");
          }
          copy.put(directive, List.copyOf(sources));
        });
    this.additionalSources = copy;
  }

  /**
   * Checks that each additional source is non-blank, holds only visible ASCII characters and has no
   * {@code ;} or {@code ,}. Such a value can add a directive or break the header. {@link
   * #resolvePolicy()} calls this method, so each header write is checked, also after a change
   * through {@link #getAdditionalSources()}.
   *
   * @throws IllegalArgumentException if a source is not valid. The message names {@code
   *     additional-sources.<directive>} and the value.
   */
  public void validateAdditionalSources() {
    additionalSources.forEach(
        (directive, sources) ->
            sources.forEach(
                source -> {
                  if (source.isBlank() || INVALID_SOURCE.matcher(source).find()) {
                    throw new IllegalArgumentException(
                        "additional-sources."
                            + directive.directiveName()
                            + ": '"
                            + source
                            + "' is not valid. A source must not be blank, must hold only visible"
                            + " ASCII characters and must not contain ';' or ','.");
                  }
                }));
  }

  /**
   * Resolves the policy string this config represents. An explicitly-set {@link
   * #getPolicyDirectives()} always wins; otherwise the built-in default for {@link #getMode()} is
   * returned. When {@code mode == CUSTOM} and no directives are set the result is {@code null}.
   * Otherwise, the result includes the {@link #getAdditionalSources()}, in every mode.
   *
   * @throws IllegalArgumentException if an additional source is not valid (see {@link
   *     #validateAdditionalSources()})
   */
  public @Nullable String resolvePolicy() {
    validateAdditionalSources();
    final String base = resolveBasePolicy();
    if (base == null) {
      return null;
    }
    return ContentSecurityPolicyMerger.merge(base, additionalSources);
  }

  private @Nullable String resolveBasePolicy() {
    if (policyDirectives != null && !policyDirectives.isBlank()) {
      return policyDirectives;
    }
    return switch (mode) {
      case SAAS -> DEFAULT_SAAS_SECURITY_POLICY;
      case SELF_MANAGED -> DEFAULT_SM_SECURITY_POLICY;
      case CUSTOM -> null;
    };
  }

  /**
   * Returns the sources that the host supplied and that weaken the policy. A source weakens the
   * policy if it is {@code https:}, {@code http:}, {@code *}, {@code 'unsafe-inline'} or {@code
   * 'unsafe-eval'}, in a directive that has {@code -src} in its name. The method checks {@link
   * #getAdditionalSources()} and the directives in {@link #getPolicyDirectives()}. It does not
   * check the built-in default policies. It does not check a source that the library copies from a
   * fallback directive.
   *
   * <p>The check is best effort. It covers only the listed tokens. It does not cover, for example,
   * {@code data:} in a script source, {@code 'unsafe-hashes'} or {@code 'wasm-unsafe-eval'}.
   */
  public List<PermissiveSource> hostSuppliedPermissiveSources() {
    final Set<PermissiveSource> result = new LinkedHashSet<>();
    if (policyDirectives != null && !policyDirectives.isBlank()) {
      for (final String policy : ContentSecurityPolicyMerger.splitPolicies(policyDirectives)) {
        ContentSecurityPolicyMerger.parse(policy)
            .forEach(
                (directive, sources) ->
                    collectPermissive("policy-directives", directive, sources, result));
      }
    }
    additionalSources.forEach(
        (directive, sources) ->
            collectPermissive("additional-sources", directive.directiveName(), sources, result));
    return new ArrayList<>(result);
  }

  private static void collectPermissive(
      final String property,
      final String directive,
      final List<String> sources,
      final Set<PermissiveSource> result) {
    if (!directive.toLowerCase(Locale.ROOT).contains("-src")) {
      return;
    }
    for (final String source : sources) {
      if (PERMISSIVE_SOURCES.contains(source.toLowerCase(Locale.ROOT))) {
        result.add(new PermissiveSource(property, directive, source));
      }
    }
  }

  /**
   * A source that the host supplied and that weakens the policy.
   *
   * @param property the property that holds the source: {@code additional-sources} or {@code
   *     policy-directives}
   * @param directive the name of the directive in the header, for example {@code script-src}
   * @param source the permissive source, for example {@code https:}
   */
  public record PermissiveSource(String property, String directive, String source) {}
}
