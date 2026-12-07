/*
 * Copyright Camunda Services GmbH and/or licensed to Camunda Services GmbH under
 * one or more contributor license agreements. See the NOTICE file distributed
 * with this work for additional information regarding copyright ownership.
 * Licensed under the Camunda License 1.0. You may not use this file
 * except in compliance with the Camunda License 1.0.
 */
package io.camunda.security.spring.oidc;

import static com.nimbusds.jose.JOSEObjectType.JWT;

import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.KeySourceException;
import com.nimbusds.jose.jwk.source.JWKSetParseException;
import com.nimbusds.jose.jwk.source.JWKSetUnavailableException;
import com.nimbusds.jose.proc.DefaultJOSEObjectTypeVerifier;
import com.nimbusds.jose.proc.JOSEObjectTypeVerifier;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jwt.proc.ConfigurableJWTProcessor;
import com.nimbusds.jwt.proc.DefaultJWTProcessor;
import com.nimbusds.jwt.proc.JWTProcessor;
import io.camunda.security.api.model.config.oidc.OidcConfiguration;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.stream.Collectors;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.slf4j.helpers.NOPLogger;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.jwt.BadJwtException;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtException;
import org.springframework.security.oauth2.jwt.JwtTypeValidator;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.util.StringUtils;

/**
 * Factory for creating {@link JwtDecoder} instances tailored for decoding access tokens issued by
 * OpenID Connect (OIDC) Identity Providers.
 *
 * <p>This factory supports both single-issuer and multi-issuer (issuer-aware) setups, and enforces
 * proper configuration of issuer URIs and JWK Set URIs.
 */
public class OidcAccessTokenDecoderFactory {

  // We explicitly support the "at+jwt" JWT 'typ' header defined in
  // https://datatracker.ietf.org/doc/html/rfc9068#name-header
  static final JOSEObjectType AT_JWT = new JOSEObjectType("at+jwt");
  private static final Logger LOG = LoggerFactory.getLogger(OidcAccessTokenDecoderFactory.class);
  private static final String ERROR_MISSING_ISSUER =
      "The following OIDC Providers are missing 'issuerUri': %s";
  private static final String ERROR_NO_PROVIDER =
      "ClientRegistrationRepository is empty. At least one OIDC provider must be configured."
          + " Set camunda.security.authentication.oidc.* (flat) or one or more"
          + " camunda.security.authentication.providers.oidc.<id>.* entries.";

  /**
   * The failure for a deployment that configured providers and had every one of them rejected. The
   * operator must correct a property, and not add configuration, so this message cannot be the one
   * above. See ADR-0042.
   */
  private static final String ERROR_EVERY_PROVIDER_REJECTED =
      "Every configured OIDC provider was rejected: %s. CSL does not use a provider block whose"
          + " client type contradicts its other properties. Correct the property that the startup"
          + " warning names for each provider above.";

  private static final String ERROR_MISSING_JWK =
      "OIDC Provider '%s' is missing a valid 'jwk-set-uri'. Issuer URI: %s";
  private final JWSKeySelectorFactory jwsKeySelectorFactory;
  private final TokenValidatorFactory tokenValidatorFactory;

  public OidcAccessTokenDecoderFactory(
      final JWSKeySelectorFactory jwsKeySelectorFactory,
      final TokenValidatorFactory tokenValidatorFactory) {
    this.jwsKeySelectorFactory = jwsKeySelectorFactory;
    this.tokenValidatorFactory = tokenValidatorFactory;
  }

  /**
   * Creates a {@link JwtDecoder} that supports multiple OIDC Providers by resolving issuer-specific
   * keys and validation logic at runtime.
   *
   * @param clientRegistrations the list of client registrations to support
   * @return a {@link JwtDecoder} capable of handling multiple issuers
   * @throws IllegalArgumentException if any registration is missing an issuer URI
   */
  public JwtDecoder createIssuerAwareAccessTokenDecoder(
      final List<ClientRegistration> clientRegistrations) {
    return createIssuerAwareAccessTokenDecoder(clientRegistrations, Collections.emptyMap());
  }

  /**
   * Creates a {@link JwtDecoder} that supports multiple OIDC Providers by resolving issuer-specific
   * keys and validation logic at runtime, with support for additional JWK Set URIs per issuer.
   *
   * <p>Uses the injected singleton {@link TokenValidatorFactory}. Callers that need validators
   * built from a specific provider map should use {@link #createIssuerAwareAccessTokenDecoder(List,
   * Map, TokenValidatorFactory)} instead.
   *
   * @param clientRegistrations the list of client registrations to support
   * @param additionalJwkSetUrisByIssuer a map of issuer URI to additional JWK Set URIs
   * @return a {@link JwtDecoder} capable of handling multiple issuers with multi-JWKS support
   * @throws IllegalArgumentException if any registration is missing an issuer URI
   */
  public JwtDecoder createIssuerAwareAccessTokenDecoder(
      final List<ClientRegistration> clientRegistrations,
      final Map<String, List<String>> additionalJwkSetUrisByIssuer) {
    return createIssuerAwareAccessTokenDecoder(
        clientRegistrations, additionalJwkSetUrisByIssuer, tokenValidatorFactory);
  }

  /**
   * Creates a {@link JwtDecoder} that supports multiple OIDC Providers by resolving issuer-specific
   * keys and validation logic at runtime, with support for additional JWK Set URIs per issuer,
   * using the supplied {@link TokenValidatorFactory} for building token validators.
   *
   * @param clientRegistrations the list of client registrations to support
   * @param additionalJwkSetUrisByIssuer a map of issuer URI to additional JWK Set URIs
   * @param validatorFactory the {@link TokenValidatorFactory} to use for building token validators
   * @return a {@link JwtDecoder} capable of handling multiple issuers with multi-JWKS support
   * @throws IllegalArgumentException if any registration is missing an issuer URI
   */
  public JwtDecoder createIssuerAwareAccessTokenDecoder(
      final List<ClientRegistration> clientRegistrations,
      final Map<String, List<String>> additionalJwkSetUrisByIssuer,
      final TokenValidatorFactory validatorFactory) {
    LOG.debug(
        "Creating an Issuer Aware JwtDecoder for multiple OIDC Providers: {}",
        clientRegistrations.size());
    validateClientRegistrationsHaveIssuer(clientRegistrations);
    final var jwtProcessor =
        createIssuerAwareJwtProcessor(clientRegistrations, additionalJwkSetUrisByIssuer);
    final var jwtValidator = createIssuerAwareJwtValidator(clientRegistrations, validatorFactory);
    return wrapKeySourceFailuresAsBadJwt(createNimbusJwtDecoder(jwtProcessor, jwtValidator));
  }

  /**
   * Creates a {@link JwtDecoder} for several OIDC providers, which takes the registration of an
   * issuer from {@code issuerRegistrations} at the first token of that issuer.
   *
   * <p>The decoder itself resolves nothing, so a provider that does not answer fails the tokens of
   * its own issuer only. This is why {@link #validateProvidersHaveIssuer(Map)} checks the issuer
   * requirement on the configuration, and not on resolved registrations.
   *
   * @param issuerRegistrations the accepted issuers and the registrations behind them
   * @param additionalJwkSetUrisByIssuer additional JWK Set URIs per issuer URI
   * @param validatorFactory builds the token validators
   * @return a decoder for several issuers
   */
  public JwtDecoder createIssuerAwareAccessTokenDecoder(
      final IssuerRegistrations issuerRegistrations,
      final Map<String, List<String>> additionalJwkSetUrisByIssuer,
      final TokenValidatorFactory validatorFactory) {
    LOG.debug(
        "Creating an Issuer Aware JwtDecoder for the OIDC issuers: {}",
        issuerRegistrations.issuers());
    final var jwtProcessor =
        createIssuerAwareJwtProcessor(issuerRegistrations, additionalJwkSetUrisByIssuer);
    final var jwtValidator = createIssuerAwareJwtValidator(issuerRegistrations, validatorFactory);
    return wrapKeySourceFailuresAsBadJwt(createNimbusJwtDecoder(jwtProcessor, jwtValidator));
  }

  /**
   * Selects a single-issuer or an issuer-aware {@link JwtDecoder} on the provider configuration,
   * and resolves the registration of a provider at the first token that needs it.
   *
   * <p>Unlike {@link #selectAccessTokenDecoder(List, Map, TokenValidatorFactory)}, this method
   * takes no resolved registrations. An unreachable identity provider therefore fails the tokens of
   * its own issuer only. A deployment of one provider resolves it here, because a single-issuer
   * decoder needs its JWK Set URI; the caller defers that step through {@link DeferredJwtDecoder}.
   *
   * @param providersById the provider configuration keyed by registrationId, in the order of the
   *     configuration, which gives an issuer of two providers to the first of them
   * @param resolveByRegistrationId gives the registration of a registrationId
   * @return a decoder for the given configuration
   * @throws IllegalStateException if {@code providersById} is empty, or the resolution of a
   *     configured provider gives no registration
   * @throws IllegalArgumentException if several providers are configured and one of them sets no
   *     issuer-uri, see {@link #validateProvidersHaveIssuer(Map)}
   */
  public JwtDecoder selectAccessTokenDecoder(
      final Map<String, OidcConfiguration> providersById,
      final Function<String, ClientRegistration> resolveByRegistrationId) {
    return selectAccessTokenDecoder(providersById, resolveByRegistrationId, tokenValidatorFactory);
  }

  /**
   * As {@link #selectAccessTokenDecoder(Map, Function)}, with the {@link TokenValidatorFactory} the
   * caller supplies, so that a per-scope factory validates audience and issuer claim against the
   * configuration of its own scope.
   */
  public JwtDecoder selectAccessTokenDecoder(
      final Map<String, OidcConfiguration> providersById,
      final Function<String, ClientRegistration> resolveByRegistrationId,
      final TokenValidatorFactory validatorFactory) {
    // Filtered once, at the top: every decision below — whether any provider remains, whether to
    // take the single- or multi-provider path, the issuer requirement, and the decoder itself —
    // must agree on the same view. Deciding size()/isEmpty() on the raw map let an entry already
    // ignored elsewhere still flip a real provider from the single- to the issuer-aware path,
    // where it has no issuer to route by and every one of its tokens is refused.
    final var providers =
        ScopedClientRegistrationFactory.withoutUnusableRegistrations(providersById);
    if (providers.isEmpty()) {
      throw new IllegalStateException(noUsableProviderMessage(providersById));
    }
    validateProvidersHaveIssuer(providers);
    if (providers.size() == 1) {
      final var registrationId = providers.keySet().iterator().next();
      final var config = Objects.requireNonNull(providers.get(registrationId));
      final var registration =
          requireRegistration(registrationId, resolveByRegistrationId.apply(registrationId));
      return createAccessTokenDecoder(
          registration, config.getAdditionalJwkSetUris(), validatorFactory);
    }
    return createIssuerAwareAccessTokenDecoder(
        IssuerRegistrations.ofConfiguration(providers, resolveByRegistrationId),
        buildAdditionalJwkSetUrisByIssuer(providers),
        validatorFactory);
  }

  /**
   * Makes the issuer requirement of {@link #createIssuerAwareAccessTokenDecoder} on the provider
   * configuration, and not on resolved registrations. A caller that resolves its registrations on
   * first use can therefore reject a deployment that configures several providers and sets no
   * issuer-uri for one of them. The failure then occurs at the configuration, and not at the first
   * token decode.
   *
   * @throws IllegalArgumentException if the configuration holds more than one provider and one of
   *     them sets no issuer-uri
   */
  public void validateProvidersHaveIssuer(final Map<String, OidcConfiguration> providersById) {
    // A blank/null registrationId is warn-only elsewhere, not rejected — such an entry must not
    // count towards the multi-provider check below, or it can trip a hard failure that names no
    // provider at all for an entry the decoder has already decided to ignore.
    final var withoutBlankIds =
        ScopedClientRegistrationFactory.withoutUnusableRegistrations(providersById);
    if (withoutBlankIds.size() < 2) {
      return;
    }
    final var invalidProviders =
        withoutBlankIds.entrySet().stream()
            .filter(provider -> !StringUtils.hasText(provider.getValue().getIssuerUri()))
            .map(Map.Entry::getKey)
            .toList();
    if (!invalidProviders.isEmpty()) {
      throw new IllegalArgumentException(
          ERROR_MISSING_ISSUER.formatted(String.join(", ", invalidProviders)));
    }
  }

  /**
   * Validates that all provided {@link ClientRegistration} entries have a configured issuer URI.
   *
   * @param clientRegistrations the list of client registrations to validate
   * @throws IllegalArgumentException if any registration is missing a valid issuer URI
   */
  protected void validateClientRegistrationsHaveIssuer(
      final List<ClientRegistration> clientRegistrations) {
    final var invalidProviders =
        clientRegistrations.stream()
            .filter(
                r -> {
                  final var issuerUri = r.getProviderDetails().getIssuerUri();
                  return issuerUri == null || issuerUri.isBlank();
                })
            .map(ClientRegistration::getRegistrationId)
            .toList();

    if (!invalidProviders.isEmpty()) {
      throw new IllegalArgumentException(
          ERROR_MISSING_ISSUER.formatted(String.join(", ", invalidProviders)));
    }
  }

  /**
   * Creates a {@link JwtDecoder} for a single OIDC Identity Provider.
   *
   * @param clientRegistration the client registration to use
   * @return a {@link JwtDecoder} for that client
   * @throws IllegalArgumentException if the registration is missing a JWK Set URI
   */
  public JwtDecoder createAccessTokenDecoder(final ClientRegistration clientRegistration) {
    return createAccessTokenDecoder(clientRegistration, null);
  }

  /**
   * Creates a {@link JwtDecoder} for a single OIDC Identity Provider with optional additional JWK
   * Set URIs.
   *
   * <p>Uses the injected singleton {@link TokenValidatorFactory}. Callers that need validators
   * built from a specific provider map should use {@link
   * #createAccessTokenDecoder(ClientRegistration, List, TokenValidatorFactory)} instead.
   *
   * @param clientRegistration the client registration to use
   * @param additionalJwkSetUris additional JWK Set URIs for key resolution
   * @return a {@link JwtDecoder} for that client
   * @throws IllegalArgumentException if the registration is missing a JWK Set URI
   */
  public JwtDecoder createAccessTokenDecoder(
      final ClientRegistration clientRegistration,
      final @Nullable List<String> additionalJwkSetUris) {
    return createAccessTokenDecoder(
        clientRegistration, additionalJwkSetUris, tokenValidatorFactory);
  }

  /**
   * Creates a {@link JwtDecoder} for a single OIDC Identity Provider with optional additional JWK
   * Set URIs, using the supplied {@link TokenValidatorFactory} for building the token validator.
   *
   * @param clientRegistration the client registration to use
   * @param additionalJwkSetUris additional JWK Set URIs for key resolution
   * @param validatorFactory the {@link TokenValidatorFactory} to use for building the token
   *     validator
   * @return a {@link JwtDecoder} for that client
   * @throws IllegalArgumentException if the registration is missing a JWK Set URI
   */
  public JwtDecoder createAccessTokenDecoder(
      final ClientRegistration clientRegistration,
      final @Nullable List<String> additionalJwkSetUris,
      final TokenValidatorFactory validatorFactory) {
    LOG.debug("Creating JwtDecoder for OIDC Provider {}", clientRegistration.getRegistrationId());
    LOG.debug("Additional JWK Set URIs: {}", additionalJwkSetUris);
    final var jwtProcessor = createJwtProcessor(clientRegistration, additionalJwkSetUris);
    final var jwtValidator = createJwtValidator(clientRegistration, validatorFactory);
    return wrapKeySourceFailuresAsBadJwt(createNimbusJwtDecoder(jwtProcessor, jwtValidator));
  }

  /**
   * Selects between a single-issuer and an issuer-aware multi-issuer {@link JwtDecoder} based on
   * the number of registrations — the single authoritative place for this decision.
   *
   * <p>Delegates to {@link #createAccessTokenDecoder(ClientRegistration, List)} for a single
   * registration, and to {@link #createIssuerAwareAccessTokenDecoder(List, Map)} for multiple
   * registrations. Per-provider {@code additional-jwk-set-uris} are forwarded in both cases.
   *
   * <p>Uses the injected singleton {@link TokenValidatorFactory} for building token validators.
   * Callers that need validators built from a specific provider map (e.g. a per-scope factory)
   * should use {@link #selectAccessTokenDecoder(List, Map, TokenValidatorFactory)} instead.
   *
   * @param registrations the list of client registrations; must not be empty
   * @param providersById the provider configuration map keyed by registrationId, used to resolve
   *     per-provider {@code additional-jwk-set-uris}
   * @return a {@link JwtDecoder} appropriate for the given registrations
   * @throws IllegalStateException if {@code registrations} is empty
   */
  public JwtDecoder selectAccessTokenDecoder(
      final List<ClientRegistration> registrations,
      final Map<String, OidcConfiguration> providersById) {
    return selectAccessTokenDecoder(registrations, providersById, tokenValidatorFactory);
  }

  /**
   * Selects between a single-issuer and an issuer-aware multi-issuer {@link JwtDecoder} based on
   * the number of registrations, using the supplied {@link TokenValidatorFactory} for building
   * token validators.
   *
   * <p>This overload allows callers to provide a scope-specific {@link TokenValidatorFactory} so
   * that audience and issuer-claim validation are performed against the scope's own provider
   * configuration rather than a global singleton. The global path (via {@link
   * #selectAccessTokenDecoder(List, Map)}) delegates here with the singleton factory.
   *
   * @param registrations the list of client registrations; must not be empty
   * @param providersById the provider configuration map keyed by registrationId, used to resolve
   *     per-provider {@code additional-jwk-set-uris}
   * @param validatorFactory the {@link TokenValidatorFactory} to use for building token validators
   * @return a {@link JwtDecoder} appropriate for the given registrations
   * @throws IllegalStateException if {@code registrations} is empty
   */
  public JwtDecoder selectAccessTokenDecoder(
      final List<ClientRegistration> registrations,
      final Map<String, OidcConfiguration> providersById,
      final TokenValidatorFactory validatorFactory) {
    if (registrations.isEmpty()) {
      throw new IllegalStateException(ERROR_NO_PROVIDER);
    }
    if (registrations.size() == 1) {
      final var reg = registrations.get(0);
      final var config = providersById.get(reg.getRegistrationId());
      final var additional = config != null ? config.getAdditionalJwkSetUris() : null;
      return createAccessTokenDecoder(reg, additional, validatorFactory);
    }
    return createIssuerAwareAccessTokenDecoder(
        registrations,
        buildAdditionalJwkSetUrisByIssuer(registrations, providersById),
        validatorFactory);
  }

  /**
   * Wraps a {@link JwtDecoder} so failures caused by {@link BadJwtKeySourceException} are mapped
   * from the generic {@link JwtException} that {@link NimbusJwtDecoder} produces to a {@link
   * BadJwtException}.
   *
   * <p>Why this matters: Spring Security's {@code JwtAuthenticationProvider} only translates {@link
   * BadJwtException} (and its {@code InvalidBearerTokenException} sibling) into the {@code
   * invalid_token} response. A plain {@link JwtException} becomes {@code
   * AuthenticationServiceException} and surfaces as HTTP 500. {@link IssuerAwareJWSKeySelector}
   * throws {@link BadJwtKeySourceException} for token-level faults (unknown or missing {@code iss}
   * claim) — semantically those are bad tokens and the resource server should answer with HTTP 401
   * {@code invalid_token}.
   *
   * <p>The wrap deliberately matches only the {@link BadJwtKeySourceException} marker, not the
   * generic {@link KeySourceException} base type. Plain {@link KeySourceException} is reused by
   * other parts of the stack (e.g. {@link CompositeJWKSource} for JWKS retrieval failures, Nimbus's
   * {@code RemoteJWKSet} for I/O errors); those are infrastructure faults and should keep their
   * {@link JwtException} mapping, so a fault of the stack is never disguised as a 401.
   *
   * <p>A failure caused by {@link UnresolvedProviderKeySourceException} is the exception to that:
   * the issuer's provider could not be reached to resolve its registration, so the wrap reports it
   * as {@link IdentityProviderUnavailableException} and the chain answers that the provider is
   * unavailable. So is a failure to fetch the JWK Set ({@link JWKSetUnavailableException}, other
   * than a {@link JWKSetParseException}): the provider is the reason, and a client may retry. That
   * includes an HTTP error status from the JWK Set endpoint, which Nimbus reports as an I/O error.
   * An outage is therefore never a 401, and not a 500 either.
   *
   * <p>{@link NimbusJwtDecoder} catches {@link KeySourceException} (a {@code JOSEException}) and
   * rewraps it as a {@link JwtException} rather than a {@link BadJwtException}; this wrap restores
   * the correct response code at the boundary every adopter of CSL consumes, without disguising
   * outages as authentication failures.
   */
  static JwtDecoder wrapKeySourceFailuresAsBadJwt(final JwtDecoder delegate) {
    return token -> {
      try {
        return delegate.decode(token);
      } catch (final BadJwtException ex) {
        throw ex;
      } catch (final JwtException ex) {
        if (ex.getCause() instanceof BadJwtKeySourceException) {
          throw new BadJwtException(Objects.toString(ex.getMessage(), ""), ex.getCause());
        }
        if (ex.getCause() instanceof final UnresolvedProviderKeySourceException unresolved) {
          throw new IdentityProviderUnavailableException(
              Objects.toString(unresolved.getMessage(), ""), unresolved);
        }
        final var retrieval = jwksRetrievalFailureOf(ex.getCause());
        if (retrieval != null) {
          throw new IdentityProviderUnavailableException(
              "The JWK Set of the identity provider cannot be retrieved", retrieval);
        }
        throw ex;
      }
    };
  }

  /**
   * The cause itself if Nimbus could not fetch the JWK Set (timeout, I/O error, or an HTTP error
   * status), otherwise {@code null}. A wrong {@code jwk-set-uri} (404) or a rejected request (401,
   * 403) is answered as unavailable too, and a 429 is worth retrying. Nimbus gives no typed status
   * to tell them apart. An unparsable set is not one, because a retry reads the same answer.
   */
  private static @Nullable JWKSetUnavailableException jwksRetrievalFailureOf(
      final @Nullable Throwable cause) {
    return cause instanceof final JWKSetUnavailableException unavailable
            && !(cause instanceof JWKSetParseException)
        ? unavailable
        : null;
  }

  /**
   * Extracts the JWK Set URI from the given client registration.
   *
   * @param clientRegistration the client registration
   * @return the JWK Set URI
   * @throws IllegalArgumentException if the URI is missing or blank
   */
  protected String getJWKSetUri(final ClientRegistration clientRegistration) {
    final var providerDetails = clientRegistration.getProviderDetails();
    final var jwkSetUri = providerDetails.getJwkSetUri();
    if (jwkSetUri == null || jwkSetUri.isBlank()) {
      throw new IllegalArgumentException(
          ERROR_MISSING_JWK.formatted(
              clientRegistration.getRegistrationId(), providerDetails.getIssuerUri()));
    }
    return jwkSetUri;
  }

  /**
   * Creates a {@link NimbusJwtDecoder} using the given processor and validator.
   *
   * @param jwtProcessor the JWT processor
   * @param tokenValidator the token validator
   * @return a configured {@link NimbusJwtDecoder}
   */
  protected NimbusJwtDecoder createNimbusJwtDecoder(
      final JWTProcessor<SecurityContext> jwtProcessor,
      final OAuth2TokenValidator<Jwt> tokenValidator) {
    final var decoder = new NimbusJwtDecoder(jwtProcessor);
    // Two-layer typ enforcement (defense-in-depth):
    // 1. createJOSEObjectTypeVerifier() — Nimbus-level, runs before JWK lookup; primary gate.
    // 2. JwtTypeValidator below — Spring-level, runs after signature verification; ensures the
    //    same allowlist (JWT, at+jwt, absent) is enforced even if the Nimbus verifier is ever
    //    swapped or subclassed. Both layers must not diverge — keep their allowlists in sync.
    final JwtTypeValidator jwtTypeValidator =
        new JwtTypeValidator(List.of(JOSEObjectType.JWT.getType(), AT_JWT.getType()));
    jwtTypeValidator.setAllowEmpty(true);
    decoder.setJwtValidator(new DelegatingOAuth2TokenValidator<>(jwtTypeValidator, tokenValidator));
    return decoder;
  }

  /**
   * Creates a {@link ConfigurableJWTProcessor} that is aware of multiple issuers.
   *
   * @param clientRegistrations the list of client registrations
   * @return a configured JWT processor
   */
  protected ConfigurableJWTProcessor<SecurityContext> createIssuerAwareJwtProcessor(
      final List<ClientRegistration> clientRegistrations) {
    return createIssuerAwareJwtProcessor(clientRegistrations, Collections.emptyMap());
  }

  /**
   * Creates a {@link ConfigurableJWTProcessor} that is aware of multiple issuers and supports
   * additional JWK Set URIs per issuer.
   *
   * @param clientRegistrations the list of client registrations
   * @param additionalJwkSetUrisByIssuer a map of issuer URI to additional JWK Set URIs
   * @return a configured JWT processor
   */
  protected ConfigurableJWTProcessor<SecurityContext> createIssuerAwareJwtProcessor(
      final List<ClientRegistration> clientRegistrations,
      final Map<String, List<String>> additionalJwkSetUrisByIssuer) {
    return createIssuerAwareJwtProcessor(
        IssuerRegistrations.ofResolved(clientRegistrations), additionalJwkSetUrisByIssuer);
  }

  /**
   * Creates a {@link ConfigurableJWTProcessor} that takes the keys of an issuer from {@code
   * issuerRegistrations}, with additional JWK Set URIs per issuer.
   */
  protected ConfigurableJWTProcessor<SecurityContext> createIssuerAwareJwtProcessor(
      final IssuerRegistrations issuerRegistrations,
      final Map<String, List<String>> additionalJwkSetUrisByIssuer) {
    final var jwsKeySelector =
        new IssuerAwareJWSKeySelector(
            issuerRegistrations, jwsKeySelectorFactory, additionalJwkSetUrisByIssuer);
    return createAndCustomizeJwtProcessor(
        processor -> processor.setJWTClaimsSetAwareJWSKeySelector(jwsKeySelector));
  }

  /**
   * Creates a {@link ConfigurableJWTProcessor} for a single issuer using its JWK Set URI.
   *
   * @param clientRegistration the client registration
   * @return a configured JWT processor
   */
  protected ConfigurableJWTProcessor<SecurityContext> createJwtProcessor(
      final ClientRegistration clientRegistration) {
    return createJwtProcessor(clientRegistration, null);
  }

  /**
   * Creates a {@link ConfigurableJWTProcessor} for a single issuer with optional additional JWK Set
   * URIs.
   *
   * @param clientRegistration the client registration
   * @param additionalJwkSetUris additional JWK Set URIs for key resolution
   * @return a configured JWT processor
   */
  protected ConfigurableJWTProcessor<SecurityContext> createJwtProcessor(
      final ClientRegistration clientRegistration,
      final @Nullable List<String> additionalJwkSetUris) {
    final var jwkSetUri = getJWKSetUri(clientRegistration);
    final var jwsKeySelector =
        jwsKeySelectorFactory.createJWSKeySelector(jwkSetUri, additionalJwkSetUris);
    return createAndCustomizeJwtProcessor(processor -> processor.setJWSKeySelector(jwsKeySelector));
  }

  /**
   * Creates and customizes a {@link ConfigurableJWTProcessor} with a standard JOSE header type
   * verifier.
   *
   * @param customizer a lambda for applying processor-specific customization
   * @return a configured JWT processor
   */
  protected ConfigurableJWTProcessor<SecurityContext> createAndCustomizeJwtProcessor(
      final Consumer<ConfigurableJWTProcessor<SecurityContext>> customizer) {
    final var jwtProcessor = new DefaultJWTProcessor<>();
    final var jwsTypeVerifier = createJOSEObjectTypeVerifier();
    jwtProcessor.setJWSTypeVerifier(jwsTypeVerifier);
    customizer.accept(jwtProcessor);
    return jwtProcessor;
  }

  /**
   * Creates a {@link Jwt} validator that supports multiple issuers, using the injected singleton
   * {@link TokenValidatorFactory}.
   *
   * @param clientRegistrations the list of client registrations
   * @return a token validator aware of multiple issuers
   */
  protected OAuth2TokenValidator<Jwt> createIssuerAwareJwtValidator(
      final List<ClientRegistration> clientRegistrations) {
    return createIssuerAwareJwtValidator(clientRegistrations, tokenValidatorFactory);
  }

  /**
   * Creates a {@link Jwt} validator that supports multiple issuers, using the supplied {@link
   * TokenValidatorFactory}.
   *
   * @param clientRegistrations the list of client registrations
   * @param validatorFactory the {@link TokenValidatorFactory} to use
   * @return a token validator aware of multiple issuers
   */
  protected OAuth2TokenValidator<Jwt> createIssuerAwareJwtValidator(
      final List<ClientRegistration> clientRegistrations,
      final TokenValidatorFactory validatorFactory) {
    return new IssuerAwareTokenValidator(clientRegistrations, validatorFactory);
  }

  /**
   * Creates a {@link Jwt} validator that takes the registration of an issuer from {@code
   * issuerRegistrations}.
   */
  protected OAuth2TokenValidator<Jwt> createIssuerAwareJwtValidator(
      final IssuerRegistrations issuerRegistrations, final TokenValidatorFactory validatorFactory) {
    return new IssuerAwareTokenValidator(issuerRegistrations, validatorFactory);
  }

  /**
   * Creates a token validator for a single OIDC Identity Provider, using the injected singleton
   * {@link TokenValidatorFactory}.
   *
   * @param clientRegistration the client registration
   * @return a token validator for the issuer
   */
  protected OAuth2TokenValidator<Jwt> createJwtValidator(
      final ClientRegistration clientRegistration) {
    return createJwtValidator(clientRegistration, tokenValidatorFactory);
  }

  /**
   * Creates a token validator for a single OIDC Identity Provider, using the supplied {@link
   * TokenValidatorFactory}.
   *
   * @param clientRegistration the client registration
   * @param validatorFactory the {@link TokenValidatorFactory} to use
   * @return a token validator for the issuer
   */
  protected OAuth2TokenValidator<Jwt> createJwtValidator(
      final ClientRegistration clientRegistration, final TokenValidatorFactory validatorFactory) {
    return validatorFactory.createTokenValidator(clientRegistration);
  }

  /**
   * Creates a {@link JOSEObjectTypeVerifier} that accepts standard JWT types.
   *
   * @return a JOSE object type verifier
   */
  protected JOSEObjectTypeVerifier<SecurityContext> createJOSEObjectTypeVerifier() {
    return new DefaultJOSEObjectTypeVerifier<>(JWT, AT_JWT, null);
  }

  /**
   * The additional JWK Set URIs per issuer URI, from the provider configuration alone, for a
   * decoder that resolves its registrations at the first token of an issuer.
   */
  private static Map<String, List<String>> buildAdditionalJwkSetUrisByIssuer(
      final Map<String, OidcConfiguration> providers) {
    // Only the owner of an issuer contributes URIs, so a token cannot reach the keys of a provider
    // whose registration does not verify it.
    final Map<String, List<String>> urisByIssuer = new LinkedHashMap<>();
    IssuerOwnership.registrationIdByIssuer(providers, LOG, "the additional JWK Set URIs")
        .forEach(
            (issuerUri, registrationId) -> {
              final var additionalUris =
                  Objects.requireNonNull(providers.get(registrationId)).getAdditionalJwkSetUris();
              if (additionalUris != null
                  && additionalUris.stream().anyMatch(StringUtils::hasText)) {
                urisByIssuer.put(issuerUri, additionalUris);
              }
            });
    return urisByIssuer;
  }

  /**
   * Names why no provider remains. A deployment that configured none must add configuration. A
   * deployment whose every provider was dropped must correct a property instead, so the message
   * lists those providers and points at the startup warning for each one.
   *
   * <p>The registrationIds come from the configuration, so each one is escaped before it reaches
   * the message.
   */
  private static String noUsableProviderMessage(
      final Map<String, OidcConfiguration> providersById) {
    // Addressable but filtered out means the client-type check dropped it: the blank-id filter is
    // the only other reason, and an entry it removes was never addressable to begin with.
    final var addressable =
        ScopedClientRegistrationFactory.withoutBlankRegistrationIds(providersById);
    if (addressable.isEmpty()) {
      return ERROR_NO_PROVIDER;
    }
    final var rejected =
        addressable.keySet().stream()
            .map(ScopedClientRegistrationFactory::sanitizeForLog)
            .collect(Collectors.joining(", "));
    return ERROR_EVERY_PROVIDER_REJECTED.formatted(rejected);
  }

  private static ClientRegistration requireRegistration(
      final String registrationId, final @Nullable ClientRegistration registration) {
    if (registration == null) {
      throw new IllegalStateException(
          "No client registration for the configured OIDC provider '%s'."
              .formatted(registrationId));
    }
    return registration;
  }

  /**
   * Builds a map of issuer URI to additional JWK Set URIs from the given registrations and provider
   * configuration. Only the registration that owns an issuer contributes its {@code
   * additional-jwk-set-uris}, and only when the list holds a URI.
   *
   * <p>The owner is read before the URIs, so a second registration of an issuer adds no key set to
   * the registration that verifies the tokens of that issuer. Reading the URIs first would let a
   * token signed by the keys of the losing registration verify against the owner.
   *
   * @param registrations the list of client registrations
   * @param providers the provider configuration map keyed by registrationId
   * @return a map of issuer URI to additional JWK Set URIs; empty if none configured
   */
  private static Map<String, List<String>> buildAdditionalJwkSetUrisByIssuer(
      final List<ClientRegistration> registrations,
      final Map<String, OidcConfiguration> providers) {
    final Map<String, List<String>> urisByIssuer = new LinkedHashMap<>();
    IssuerOwnership.byIssuer(registrations, LOG, "the additional JWK Set URIs")
        .forEach(
            (issuerUri, owner) -> {
              final var config = providers.get(owner.getRegistrationId());
              if (config == null || config.getAdditionalJwkSetUris() == null) {
                return;
              }
              final var additionalUris = config.getAdditionalJwkSetUris();
              if (additionalUris.stream().anyMatch(StringUtils::hasText)) {
                urisByIssuer.put(issuerUri, additionalUris);
              }
            });
    return urisByIssuer;
  }

  /**
   * The registrationId that {@link #selectAccessTokenDecoder(Map, Function, TokenValidatorFactory)}
   * routes the tokens of each issuer to: the only provider, or the owner of the issuer, with the
   * trailing slash tolerated as {@link IssuerRegistrations#ofConfiguration} tolerates it. Needs no
   * network access. Computed from the same configuration rather than read from the decoder, so a
   * host that overrides the selection keeps its own decoder.
   */
  static Function<String, String> registrationIdByIssuer(
      final Map<String, OidcConfiguration> providersById) {
    final var providers =
        ScopedClientRegistrationFactory.withoutUnusableRegistrations(providersById);
    if (providers.size() == 1) {
      final var only = providers.keySet().iterator().next();
      return issuer -> only;
    }
    // Quiet: the decoder's own routing already logs the duplicate-issuer warning.
    final var owners =
        IssuerOwnership.registrationIdByIssuer(providers, NOPLogger.NOP_LOGGER, "the claims");
    return issuer -> IssuerUris.lookup(owners, issuer);
  }

  /**
   * As {@link #registrationIdByIssuer(Map)}, for {@link #selectAccessTokenDecoder(List, Map,
   * TokenValidatorFactory)}: the only registration, or the first registration of each issuer, as
   * {@link IssuerRegistrations#ofResolved} routes it.
   */
  static Function<String, String> registrationIdByIssuer(
      final List<ClientRegistration> registrations) {
    if (registrations.size() == 1) {
      final var only = registrations.getFirst().getRegistrationId();
      return issuer -> only;
    }
    final Map<String, String> owners = new LinkedHashMap<>();
    registrations.forEach(
        registration -> {
          final var issuerUri = registration.getProviderDetails().getIssuerUri();
          if (StringUtils.hasText(issuerUri)) {
            owners.putIfAbsent(issuerUri, registration.getRegistrationId());
          }
        });
    return issuer -> issuer != null ? owners.get(issuer) : null;
  }
}
