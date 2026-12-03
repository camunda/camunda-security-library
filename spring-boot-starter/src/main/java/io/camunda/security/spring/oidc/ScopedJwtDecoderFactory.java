/*
 * Copyright Camunda Services GmbH and/or licensed to Camunda Services GmbH under
 * one or more contributor license agreements. See the NOTICE file distributed
 * with this work for additional information regarding copyright ownership.
 * Licensed under the Camunda License 1.0. You may not use this file
 * except in compliance with the Camunda License 1.0.
 */
package io.camunda.security.spring.oidc;

import io.camunda.security.api.model.config.AuthenticationConfiguration;
import io.camunda.security.api.model.config.oidc.OidcConfiguration;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Function;
import org.jspecify.annotations.Nullable;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.util.StringUtils;

/**
 * Entry point for building a {@link JwtDecoder} from an {@link AuthenticationConfiguration}. Turns
 * the configuration into {@link
 * org.springframework.security.oauth2.client.registration.ClientRegistration} instances via {@link
 * ScopedClientRegistrationFactory} and selects the appropriate decoder strategy (single-issuer or
 * issuer-aware) via {@link OidcAccessTokenDecoderFactory}.
 *
 * <p>Intended for per-scope security chain construction: any component that needs to decode tokens
 * for an arbitrary authentication scope can call {@link
 * #buildIssuerAwareDecoder(AuthenticationConfiguration)} without duplicating the
 * single-vs-issuer-aware selection logic.
 */
public final class ScopedJwtDecoderFactory {

  private final ScopedClientRegistrationFactory clientRegistrationFactory;
  private final OidcAccessTokenDecoderFactory decoderFactory;
  private final TokenValidatorFactory hostValidatorFactory;

  /**
   * Builds decoders that check the timestamps with the default clock skew and apply no host
   * validators.
   *
   * @deprecated the decoders skip the checks of the host {@link TokenValidatorFactory}, for example
   *     the SaaS organization and cluster checks. Use {@link
   *     #ScopedJwtDecoderFactory(ScopedClientRegistrationFactory, OidcAccessTokenDecoderFactory,
   *     TokenValidatorFactory)}.
   */
  @Deprecated(since = "1.4.0")
  public ScopedJwtDecoderFactory(
      final ScopedClientRegistrationFactory clientRegistrationFactory,
      final OidcAccessTokenDecoderFactory decoderFactory) {
    this(
        clientRegistrationFactory,
        decoderFactory,
        new TokenValidatorFactory(Map.of(), OidcConfiguration.DEFAULT_CLOCK_SKEW, List.of()));
  }

  /**
   * @param hostValidatorFactory the factory of the host; each decoder takes its clock skew and its
   *     extra validators (for example the SaaS organization and cluster checks), but not its
   *     providers
   */
  public ScopedJwtDecoderFactory(
      final ScopedClientRegistrationFactory clientRegistrationFactory,
      final OidcAccessTokenDecoderFactory decoderFactory,
      final TokenValidatorFactory hostValidatorFactory) {
    this.clientRegistrationFactory = clientRegistrationFactory;
    this.decoderFactory = decoderFactory;
    this.hostValidatorFactory =
        Objects.requireNonNull(hostValidatorFactory, "hostValidatorFactory");
  }

  /**
   * Builds a {@link JwtDecoder} from the given {@link AuthenticationConfiguration}. Automatically
   * selects a single-issuer decoder when the configuration contains exactly one provider, or an
   * issuer-aware decoder when it contains multiple providers.
   *
   * <p>A scope-specific {@link TokenValidatorFactory} is built from the scope's merged provider map
   * so that audience and issuer-claim validation are performed against the scope's own provider
   * configuration. This ensures that scopes sharing the same issuer but declaring different
   * audiences each validate tokens against their own audience list rather than a global
   * singleton's. The clock skew and the extra validators come from the host factory, as on the
   * global decoder.
   *
   * <p>The decoder that this method returns resolves the OIDC discovery document of a provider at
   * the first token of the issuer of that provider, and not here. This method runs while the
   * application builds the security chain, and an identity provider it cannot reach must not stop
   * the application context. A provider that does not answer later fails the tokens of its own
   * issuer, and leaves the other providers of the scope untouched. A provider block that looks
   * wrong is logged rather than stopping the application, except where Spring's own client
   * registration model, or the issuer-aware decoder's routing requirement, cannot be satisfied at
   * all.
   *
   * @param authentication the authentication configuration describing the OIDC provider(s)
   * @return a {@link JwtDecoder} ready to verify tokens from the configured providers
   * @throws IllegalStateException if the configuration contains no providers at all
   * @throws IllegalArgumentException if the scope configures several providers and any of them sets
   *     no issuer-uri, which the issuer-aware decoder requires
   */
  public JwtDecoder buildIssuerAwareDecoder(final AuthenticationConfiguration authentication) {
    return buildIssuerAwareDecoder(authentication, null);
  }

  /**
   * As {@link #buildIssuerAwareDecoder(AuthenticationConfiguration)}. A failure log of the decoder
   * also names the scope the decoder belongs to.
   *
   * @param scopeDescription the name a log message gives to the scope (for example {@code
   *     basePath=/physical-tenants/t1}), or {@code null} for the unscoped text
   */
  public JwtDecoder buildIssuerAwareDecoder(
      final AuthenticationConfiguration authentication, final @Nullable String scopeDescription) {
    final var providers = clientRegistrationFactory.flatten(authentication);
    if (providers.isEmpty()) {
      throw new IllegalStateException(
          "Scope OIDC chain requires at least one OIDC provider, but the scope's"
              + " AuthenticationConfiguration declares none. Ensure the descriptor's"
              + " AuthenticationConfiguration carries an oidc client (oidc.client-id with issuer-uri"
              + " or explicit endpoints) or one or more providers.oidc.<id> entries.");
    }
    clientRegistrationFactory.validateWithoutLoginRoutes(providers);
    decoderFactory.validateProvidersHaveIssuer(providers);
    return new DeferredJwtDecoder(
        () ->
            DeferredOidcResolution.resolve(
                decoderSubject(providers, scopeDescription),
                () -> {
                  final var validatorFactory = hostValidatorFactory.withProviders(providers);
                  // Resolved once per registration and shared with the tagging below, which reads
                  // the UserInfo endpoint of the registration that verified a token.
                  final Map<String, ClientRegistration> resolved = new ConcurrentHashMap<>();
                  final Function<String, ClientRegistration> resolveByRegistrationId =
                      registrationId ->
                          resolveOnce(resolved, providers, registrationId, scopeDescription);
                  // The claims and UserInfo use come from this scope's providers: a provider of
                  // another scope can declare the same issuer with other settings.
                  return VerifiedJwtDecoder.withClaimsAndUserInfo(
                      decoderFactory.selectAccessTokenDecoder(
                          providers, resolveByRegistrationId, validatorFactory),
                      OidcAccessTokenDecoderFactory.registrationIdByIssuer(providers),
                      providers,
                      authentication.getOidc(),
                      resolveByRegistrationId);
                }));
  }

  /**
   * Resolves a registration at most once when it succeeds. Not under a lock, as {@code
   * LazyClientRegistrationRepository} does it: a lock would hold another caller for the whole
   * discovery timeout of an unreachable provider. The first result wins.
   */
  private @Nullable ClientRegistration resolveOnce(
      final Map<String, ClientRegistration> resolved,
      final Map<String, OidcConfiguration> providers,
      final String registrationId,
      final @Nullable String scopeDescription) {
    final var cached = resolved.get(registrationId);
    if (cached != null) {
      return cached;
    }
    final var registration = resolve(providers, registrationId, scopeDescription);
    if (registration == null) {
      return null;
    }
    final var winner = resolved.putIfAbsent(registrationId, registration);
    return winner != null ? winner : registration;
  }

  /**
   * Resolves the registration of one provider of the scope. The decoder asks for the provider of
   * the issuer a token carries, so a provider that does not answer fails the tokens of its own
   * issuer, and the report names that provider and the scope.
   */
  private ClientRegistration resolve(
      final Map<String, OidcConfiguration> providers,
      final String registrationId,
      final @Nullable String scopeDescription) {
    final var config = Objects.requireNonNull(providers.get(registrationId));
    // buildAll, not createWithoutLoginRoutes: the whole map was already validated once above,
    // before this decoder started resolving registrations. Repeating that validation on every
    // retry of a registration that keeps failing to build would re-log the same WARN on every
    // request.
    return DeferredOidcResolution.resolve(
        registrationSubject(registrationId, config, scopeDescription),
        () ->
            clientRegistrationFactory
                .buildAll(
                    Map.of(registrationId, config),
                    null,
                    ScopedClientRegistrationFactory.LoginRouteChecks.SKIPPED)
                .getFirst());
  }

  private static String registrationSubject(
      final String registrationId,
      final OidcConfiguration config,
      final @Nullable String scopeDescription) {
    return "OIDC client registration "
        + DeferredOidcResolution.describeProvider(registrationId, config)
        + (StringUtils.hasText(scopeDescription) ? " for " + scopeDescription : "");
  }

  private static String decoderSubject(
      final Map<String, OidcConfiguration> providers, final @Nullable String scopeDescription) {
    return "the OIDC access-token decoder"
        + (StringUtils.hasText(scopeDescription) ? " for " + scopeDescription : "")
        + " with provider(s) "
        + DeferredOidcResolution.describeProviders(providers);
  }
}
