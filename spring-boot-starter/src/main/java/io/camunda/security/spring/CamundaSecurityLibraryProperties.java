/*
 * Copyright Camunda Services GmbH and/or licensed to Camunda Services GmbH under
 * one or more contributor license agreements. See the NOTICE file distributed
 * with this work for additional information regarding copyright ownership.
 * Licensed under the Camunda License 1.0. You may not use this file
 * except in compliance with the Camunda License 1.0.
 */
package io.camunda.security.spring;

import io.camunda.security.api.model.config.*;
import io.camunda.security.api.model.config.client.OutboundClientConfiguration;
import io.camunda.security.api.model.config.headers.HeaderConfiguration;
import io.camunda.security.api.model.config.initialization.InitializationConfiguration;
import io.camunda.security.api.model.config.oidc.OidcConfiguration;
import io.camunda.security.spring.oidc.ScopedClientRegistrationFactory;
import jakarta.annotation.PostConstruct;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Binds {@code camunda.security.*} configuration values for the CSL filter chains.
 *
 * <p>The legacy name in OC was SecurityConfiguration
 */
@ConfigurationProperties(prefix = "camunda.security")
public class CamundaSecurityLibraryProperties {

  /** 1 or more alphanumeric characters, '_', '@', '.', '+', '-' or '~'. */
  public static final String DEFAULT_ID_REGEX = "^[a-zA-Z0-9_~@.+-]+$";

  public static final Pattern DEFAULT_EXTERNAL_ID_PATTERN = Pattern.compile(".*", Pattern.DOTALL);

  /**
   * Heuristic floor for {@code camunda.security.session.max-inactive-interval} when {@code
   * camunda.security.session.heartbeat.enabled=true} (ADR-0020). CSL has no visibility into the
   * heartbeat cadence a host's frontend actually uses — that value lives entirely in client-side
   * JS, not in any CSL config — so this is not a precise cross-check, just a floor below which a
   * heartbeat-only activity source is very unlikely to keep up with realistic cadences (commonly on
   * the order of 30-90 seconds). Below it, the session tends to expire on or before the first
   * heartbeat after creation regardless of user activity: only the heartbeat call itself extends
   * activity in this mode, and it cannot arrive before its own cadence elapses.
   */
  static final Duration MIN_RECOMMENDED_HEARTBEAT_INTERVAL = Duration.ofMinutes(2);

  private static final String CSP_PROPERTY =
      "camunda.security.http-headers.content-security-policy.";
  private static final Logger LOG = LoggerFactory.getLogger(CamundaSecurityLibraryProperties.class);

  private AuthenticationConfiguration authentication = new AuthenticationConfiguration();
  private AuthorizationsConfiguration authorizations = new AuthorizationsConfiguration();
  private InitializationConfiguration initialization = new InitializationConfiguration();
  private MultiTenancyConfiguration multiTenancy = new MultiTenancyConfiguration();
  private CsrfConfiguration csrf = new CsrfConfiguration();
  private HeaderConfiguration httpHeaders = new HeaderConfiguration();
  private SaasConfiguration saas = new SaasConfiguration();
  private SessionConfiguration session = new SessionConfiguration();
  private Map<String, OutboundClientConfiguration> client = new LinkedHashMap<>();

  /**
   * The ID validation pattern is configurable with the intention to:
   *
   * <ul>
   *   <li>allow customers to use even more strict validation
   *   <li>be able to react quickly if there was any ReDoS vulnerability within the default pattern
   * </ul>
   */
  private String idValidationPattern = DEFAULT_ID_REGEX;

  private @Nullable Pattern compiledIdValidationPattern;

  public AuthenticationConfiguration getAuthentication() {
    return authentication;
  }

  public void setAuthentication(final AuthenticationConfiguration authentication) {
    this.authentication = authentication;
  }

  public AuthorizationsConfiguration getAuthorizations() {
    return authorizations;
  }

  public void setAuthorizations(final AuthorizationsConfiguration authorizations) {
    this.authorizations = authorizations;
  }

  public InitializationConfiguration getInitialization() {
    return initialization;
  }

  public void setInitialization(final InitializationConfiguration initialization) {
    this.initialization = initialization;
  }

  public MultiTenancyConfiguration getMultiTenancy() {
    return multiTenancy;
  }

  public void setMultiTenancy(final MultiTenancyConfiguration multiTenancy) {
    this.multiTenancy = multiTenancy;
  }

  /** Named outbound clients, bound from {@code camunda.security.client.<name>}. */
  public Map<String, OutboundClientConfiguration> getClient() {
    return client;
  }

  public void setClient(final Map<String, OutboundClientConfiguration> client) {
    this.client = client != null ? client : new LinkedHashMap<>();
  }

  public boolean isApiProtected() {
    return authentication == null || !authentication.isUnprotectedApi();
  }

  public SaasConfiguration getSaas() {
    return saas;
  }

  public void setSaas(final SaasConfiguration saas) {
    this.saas = saas;
  }

  public HeaderConfiguration getHttpHeaders() {
    return httpHeaders;
  }

  public void setHttpHeaders(final HeaderConfiguration httpHeaders) {
    this.httpHeaders = httpHeaders;
  }

  public CsrfConfiguration getCsrf() {
    return csrf;
  }

  public void setCsrf(final CsrfConfiguration csrf) {
    this.csrf = csrf;
  }

  public SessionConfiguration getSession() {
    return session;
  }

  public void setSession(final SessionConfiguration session) {
    this.session = session;
  }

  /**
   * The OIDC {@code max_age} to send on authorization requests: the session idle timeout when
   * running in SaaS, {@code null} (send none) otherwise. See ADR-0031.
   */
  public @Nullable Duration oidcAuthorizeMaxAge() {
    return saas.isConfigured() ? session.getMaxInactiveInterval() : null;
  }

  public String getIdValidationPattern() {
    return idValidationPattern;
  }

  public void setIdValidationPattern(final String idValidationPattern) {
    if (idValidationPattern == null || idValidationPattern.isBlank()) {
      throw new IllegalArgumentException(
          "camunda.security.id-validation-pattern must not be null or blank");
    }
    this.idValidationPattern = idValidationPattern;
    compiledIdValidationPattern = null;
  }

  public Pattern getCompiledIdValidationPattern() {
    final var compiled = compiledIdValidationPattern;
    return compiled != null ? compiled : validateIdValidationPattern();
  }

  public Pattern getCompiledGroupIdValidationPattern() {
    final var oidcConfiguration = getAuthentication().getOidc();
    if (oidcConfiguration != null && oidcConfiguration.isGroupsClaimConfigured()) {
      return DEFAULT_EXTERNAL_ID_PATTERN;
    }
    return getCompiledIdValidationPattern();
  }

  @PostConstruct
  void validate() {
    validateIdValidationPattern();
    warnIfHeartbeatIntervalLooksMisconfigured();
    validateContentSecurityPolicy();

    if (authentication == null) {
      return;
    }

    validateOidcConfiguration(authentication.getOidc());

    final var providers = authentication.getProviders();
    if (providers != null && providers.getOidc() != null) {
      providers.getOidc().values().forEach(this::validateOidcConfiguration);
    }
  }

  /**
   * Warns (does not fail startup — a host may have deliberate reasons, and CSL can't be certain
   * without knowing the frontend's actual cadence) when {@code
   * camunda.security.session.heartbeat.enabled=true} is paired with a {@code max-inactive-interval}
   * shorter than {@link #MIN_RECOMMENDED_HEARTBEAT_INTERVAL}. See ADR-0020.
   */
  private void warnIfHeartbeatIntervalLooksMisconfigured() {
    if (session == null) {
      return;
    }
    final var heartbeat = session.getHeartbeat();
    final var interval = session.getMaxInactiveInterval();
    if (heartbeat != null
        && heartbeat.isEnabled()
        && interval != null
        && interval.compareTo(MIN_RECOMMENDED_HEARTBEAT_INTERVAL) < 0) {
      LOG.warn(
          "camunda.security.session.max-inactive-interval is set to {} with"
              + " camunda.security.session.heartbeat.enabled=true. Only the heartbeat call itself"
              + " extends a session's activity in this mode, so an interval shorter than a"
              + " realistic heartbeat cadence (commonly 30-90s) means the session will expire on"
              + " or before the first heartbeat after creation, regardless of user activity — the"
              + " feature will appear broken rather than degraded. Set max-inactive-interval"
              + " comfortably larger than your frontend's actual heartbeat interval, not just"
              + " above zero.",
          interval);
    }
  }

  /**
   * Fails startup for an additional CSP source that is blank, has a character that is not visible
   * ASCII, or has a {@code ;} or a {@code ,}. The check also runs when the CSP is disabled. If the
   * CSP is enabled, the method warns for each source that the host supplied and that weakens the
   * policy. It also warns if the policy ignores the additional sources. See ADR-0061.
   */
  private void validateContentSecurityPolicy() {
    if (httpHeaders == null || httpHeaders.getContentSecurityPolicy() == null) {
      return;
    }
    final var csp = httpHeaders.getContentSecurityPolicy();
    try {
      csp.validateAdditionalSources();
    } catch (final IllegalArgumentException e) {
      throw new IllegalStateException("Invalid value for " + CSP_PROPERTY + e.getMessage(), e);
    }
    if (!csp.isEnabled()) {
      return;
    }
    final boolean hasAdditions =
        csp.getAdditionalSources().values().stream().anyMatch(sources -> !sources.isEmpty());
    final String policy = csp.resolvePolicy();
    // a policy of only commas holds no policy, so the merger has nothing to add the sources to
    if (hasAdditions && (policy == null || policy.replace(",", "").isBlank())) {
      LOG.warn(
          "The Content-Security-Policy ignores {}additional-sources, because the policy has no"
              + " directives. Set {}policy-directives, or use another mode than CUSTOM.",
          CSP_PROPERTY,
          CSP_PROPERTY);
    }
    csp.hostSuppliedPermissiveSources()
        .forEach(
            entry ->
                LOG.warn(
                    "The Content-Security-Policy has the permissive source '{} {}', which the host"
                        + " supplied in {}{}. It allows content from many origins or weakens"
                        + " script and style checks. Replace it with the exact origins that the"
                        + " application needs.",
                    entry.directive(),
                    entry.source(),
                    CSP_PROPERTY,
                    entry.property()));
  }

  private Pattern validateIdValidationPattern() {
    if (idValidationPattern == null) {
      throw new IllegalStateException("camunda.security.id-validation-pattern must not be null");
    }

    try {
      final var compiled = Pattern.compile(idValidationPattern);
      compiledIdValidationPattern = compiled;
      return compiled;
    } catch (final PatternSyntaxException exception) {
      throw new IllegalStateException(
          "Invalid regex for camunda.security.id-validation-pattern: " + idValidationPattern,
          exception);
    }
  }

  private void validateOidcConfiguration(final OidcConfiguration oidcConfiguration) {
    if (oidcConfiguration == null) {
      return;
    }
    // This runs in @PostConstruct, where a throw stops the start of the application. A block whose
    // client type contradicts its other properties is one CSL drops, and no check of such a block
    // may stop a deployment whose other blocks are valid. The validation pass of
    // ScopedClientRegistrationFactory warns about the block later, and makes no further check on
    // it either (ADR-0042, ADR-0029).
    if (!ScopedClientRegistrationFactory.isUsable(oidcConfiguration)) {
      return;
    }
    oidcConfiguration.validate();
  }
}
