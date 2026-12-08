/*
 * Copyright Camunda Services GmbH and/or licensed to Camunda Services GmbH under
 * one or more contributor license agreements. See the NOTICE file distributed
 * with this work for additional information regarding copyright ownership.
 * Licensed under the Camunda License 1.0. You may not use this file
 * except in compliance with the Camunda License 1.0.
 */
package io.camunda.security.spring.oidc;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowable;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.nimbusds.jose.KeySourceException;
import com.nimbusds.jose.jwk.source.JWKSetParseException;
import com.nimbusds.jose.jwk.source.JWKSetRetrievalException;
import com.nimbusds.jose.jwk.source.JWKSetUnavailableException;
import io.camunda.security.api.model.config.oidc.OidcConfiguration;
import java.io.IOException;
import java.net.SocketTimeoutException;
import java.text.ParseException;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.slf4j.LoggerFactory;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.jwt.BadJwtException;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtException;

@ExtendWith(MockitoExtension.class)
class OidcAccessTokenDecoderFactoryTest {

  @Mock private JWSKeySelectorFactory jwsKeySelectorFactory;
  @Mock private TokenValidatorFactory tokenValidatorFactory;

  @Test
  void wrapMapsBadJwtKeySourceCausedJwtExceptionToBadJwtException() {
    // The delegate behaves like NimbusJwtDecoder when IssuerAwareJWSKeySelector throws
    // BadJwtKeySourceException for a token-level fault (unknown / missing iss): it catches the
    // KeySourceException (a JOSEException) and rewraps it as a generic JwtException — which
    // Spring Security would treat as a 500 service error rather than a 401 invalid_token.
    final var keySourceCause = new BadJwtKeySourceException("Unknown issuer 'https://nope'");
    final JwtDecoder delegate =
        token -> {
          throw new JwtException(
              "An error occurred while attempting to decode the Jwt: "
                  + keySourceCause.getMessage(),
              keySourceCause);
        };

    final var wrapped = OidcAccessTokenDecoderFactory.wrapKeySourceFailuresAsBadJwt(delegate);

    assertThatThrownBy(() -> wrapped.decode("any-token"))
        .isInstanceOf(BadJwtException.class)
        .hasCause(keySourceCause);
  }

  @Test
  void wrapPropagatesGenericKeySourceCausedJwtExceptionUnchanged() {
    // A plain KeySourceException — e.g. from CompositeJWKSource on JWKS fetch failure, or
    // Nimbus's RemoteJWKSet on network/IO errors — represents an infrastructure fault, NOT a
    // bad token. Mapping it to BadJwtException would surface IdP outages as misleading 401s
    // and hide the real problem from operators. Must stay a generic JwtException → 500.
    final var infrastructureCause =
        new KeySourceException("Couldn't retrieve JWK set", new IOException("connect timeout"));
    final var original =
        new JwtException(
            "An error occurred while attempting to decode the Jwt: "
                + infrastructureCause.getMessage(),
            infrastructureCause);
    final JwtDecoder delegate =
        token -> {
          throw original;
        };

    final var wrapped = OidcAccessTokenDecoderFactory.wrapKeySourceFailuresAsBadJwt(delegate);

    assertThatThrownBy(() -> wrapped.decode("any-token")).isSameAs(original);
  }

  @Test
  void wrapPropagatesBadJwtExceptionUnchanged() {
    // A BadJwtException from the delegate must pass through as-is — it's already the right
    // type for Spring Security's invalid_token mapping.
    final var original = new BadJwtException("malformed");
    final JwtDecoder delegate =
        token -> {
          throw original;
        };

    final var wrapped = OidcAccessTokenDecoderFactory.wrapKeySourceFailuresAsBadJwt(delegate);

    assertThatThrownBy(() -> wrapped.decode("any-token")).isSameAs(original);
  }

  @Test
  void wrapPropagatesNonKeySourceJwtExceptionUnchanged() {
    // A JwtException with some other cause is *not* an authentication / bad-token problem and
    // should keep its semantic — e.g. a parser error or any other non-KeySourceException flow.
    final var cause = new RuntimeException("unexpected");
    final var original = new JwtException("Some other failure", cause);
    final JwtDecoder delegate =
        token -> {
          throw original;
        };

    final var wrapped = OidcAccessTokenDecoderFactory.wrapKeySourceFailuresAsBadJwt(delegate);

    assertThatThrownBy(() -> wrapped.decode("any-token")).isSameAs(original);
  }

  @ParameterizedTest
  @MethodSource("jwksRetrievalFailures")
  void shouldMapJwksRetrievalFailuresToIdentityProviderUnavailable(final KeySourceException cause) {
    // given a delegate that fails like NimbusJwtDecoder when the JWK Set cannot be fetched, with a
    // message that quotes the endpoint with credentials
    final var original = new JwtException("decode failed: " + cause.getMessage(), cause);
    final JwtDecoder delegate =
        token -> {
          throw original;
        };
    final var wrapped = OidcAccessTokenDecoderFactory.wrapKeySourceFailuresAsBadJwt(delegate);

    // when the token is decoded
    final var failure = catchThrowable(() -> wrapped.decode("any-token"));

    // then the failure is an unavailable identity provider, and its message does not repeat the
    // text of the cause
    assertThat(failure)
        .isInstanceOf(IdentityProviderUnavailableException.class)
        .hasCause(cause)
        .message()
        .doesNotContain("s3cret");
  }

  static Stream<KeySourceException> jwksRetrievalFailures() {
    return Stream.of(
        new JWKSetRetrievalException(
            "GET https://user:s3cret@idp.example.com/jwks failed",
            new SocketTimeoutException("Read timed out")),
        new JWKSetUnavailableException(
            "Timeout while waiting for cache refresh (https://user:s3cret@idp.example.com/jwks)"));
  }

  @Test
  void shouldKeepAnUnparsableJwkSetAsAServerError() {
    // given the endpoint answered, but not with a JWK Set. Retrying does not help, so the answer
    // stays a server error rather than a retryable 503
    final var original =
        new JwtException(
            "decode failed",
            new JWKSetParseException("Unable to parse JWK Set", new ParseException("bad", 0)));
    final JwtDecoder delegate =
        token -> {
          throw original;
        };

    final var wrapped = OidcAccessTokenDecoderFactory.wrapKeySourceFailuresAsBadJwt(delegate);

    // when the token is decoded
    final var failure = catchThrowable(() -> wrapped.decode("any-token"));

    // then the original failure is rethrown unchanged
    assertThat(failure).isSameAs(original);
  }

  @Test
  void wrapPassesThroughSuccessfulDecode() {
    final var expected =
        Jwt.withTokenValue("tok")
            .header("alg", "RS256")
            .issuedAt(Instant.now())
            .expiresAt(Instant.now().plusSeconds(60))
            .claims(c -> c.put("sub", "alice"))
            .build();
    final JwtDecoder delegate = token -> expected;

    final var wrapped = OidcAccessTokenDecoderFactory.wrapKeySourceFailuresAsBadJwt(delegate);

    assertThat(wrapped.decode("any-token")).isSameAs(expected);
  }

  @Test
  void wrapHandlesIndirectBadJwtKeySourceCauseOnlyAtImmediateLevel() {
    // The NimbusJwtDecoder behaviour we observe in practice always puts the
    // BadJwtKeySourceException as the *immediate* cause of the JwtException. Anything deeper
    // is a different failure shape we don't want to misclassify, so the wrap only inspects
    // ex.getCause().
    final var deepCause = new BadJwtKeySourceException("buried");
    final var middle = new RuntimeException("intermediate", deepCause);
    final var jwtException = new JwtException("decode failed", middle);
    final JwtDecoder delegate =
        token -> {
          throw jwtException;
        };

    final var wrapped = OidcAccessTokenDecoderFactory.wrapKeySourceFailuresAsBadJwt(delegate);

    assertThatThrownBy(() -> wrapped.decode("any-token")).isSameAs(jwtException);
  }

  @Test
  void shouldTakeTheAdditionalJwkSetUrisOfTheFirstRegistrationOfASharedIssuerAndWarn() {
    // given two registrations of one issuer, and additional key sets on each of them
    final var issuer = "https://shared-issuer";
    final var registrations =
        List.of(
            registration("owner", issuer, "https://owner/jwks"),
            registration("loser", issuer, "https://loser/jwks"));
    final var providers =
        Map.of(
            "owner", providerConfiguration(issuer, "https://owner/extra-jwks"),
            "loser", providerConfiguration(issuer, "https://loser/extra-jwks"));
    final var factory =
        new OidcAccessTokenDecoderFactory(jwsKeySelectorFactory, tokenValidatorFactory);
    final var appender = attachAppender();

    try {
      // when
      assertThat(factory.selectAccessTokenDecoder(registrations, providers)).isNotNull();

      // then the operator reads that the key sets of the second registration verify no token of
      // that issuer, which would otherwise let it sign tokens the decoder accepts
      assertThat(appender.list)
          .anySatisfy(
              event -> {
                assertThat(event.getLevel()).isEqualTo(Level.WARN);
                assertThat(event.getFormattedMessage())
                    .contains(issuer)
                    .contains("'owner' wins")
                    .contains("ignore the additional JWK Set URIs of 'loser'");
              });
    } finally {
      detachAppender(appender);
    }
  }

  @Test
  void shouldNotThrowOnANullRegistrationIdAmongMultipleProviders() {
    // given a provider map with a blank/null registrationId — warn-only, not rejected — alongside
    // two valid ones (so the filtered view still has more than one provider and takes the
    // issuer-aware path), selecting the decoder must not let the null key reach
    // IssuerRegistrations.ofConfiguration's Map.copyOf and abort
    final var providers = new LinkedHashMap<String, OidcConfiguration>();
    final var providerA = new OidcConfiguration();
    providerA.setIssuerUri("https://idp-a.example");
    final var providerB = new OidcConfiguration();
    providerB.setIssuerUri("https://idp-b.example");
    providers.put(null, new OidcConfiguration());
    providers.put("a", providerA);
    providers.put("b", providerB);
    final var factory =
        new OidcAccessTokenDecoderFactory(jwsKeySelectorFactory, tokenValidatorFactory);

    assertThatCode(() -> factory.selectAccessTokenDecoder(providers, registrationId -> null))
        .doesNotThrowAnyException();
  }

  @Test
  void shouldNotCountABlankRegistrationIdTowardsTheIssuerRequirement() {
    // given one real provider with an issuer-uri and a blank-registrationId leftover with none —
    // the blank entry must not count towards the multi-provider issuer requirement, or a
    // single-provider deployment aborts startup naming no provider at all
    final var providers = new LinkedHashMap<String, OidcConfiguration>();
    final var real = new OidcConfiguration();
    real.setIssuerUri("https://idp-a.example");
    providers.put("a", real);
    providers.put(null, new OidcConfiguration());
    final var factory =
        new OidcAccessTokenDecoderFactory(jwsKeySelectorFactory, tokenValidatorFactory);

    assertThatCode(() -> factory.validateProvidersHaveIssuer(providers)).doesNotThrowAnyException();
  }

  @Test
  void shouldTakeTheSingleProviderPathWhenOnlyOneRealProviderRemainsAfterFiltering() {
    // given one real provider with no issuer-uri (valid for a single-provider deployment) plus a
    // blank-registrationId leftover — the leftover must not flip provider "a" from the single- to
    // the issuer-aware path, where it has no issuer to route by and every one of its tokens would
    // be refused at runtime (see PR #682 review)
    final var providers = new LinkedHashMap<String, OidcConfiguration>();
    providers.put("a", new OidcConfiguration());
    providers.put(null, new OidcConfiguration());
    final var factory =
        new OidcAccessTokenDecoderFactory(jwsKeySelectorFactory, tokenValidatorFactory);
    final var resolved = registration("a", "https://idp-a.example", "https://idp-a.example/jwks");

    assertThat(factory.selectAccessTokenDecoder(providers, registrationId -> resolved)).isNotNull();
  }

  @Test
  void shouldUseTheSameFilteredProviderViewForJwkSetUrisAsForIssuerRegistrations() {
    // given a blank-registrationId provider and two valid ones sharing an issuer, the blank one
    // first — before this fix, buildAdditionalJwkSetUrisByIssuer read the unfiltered map and could
    // pick the blank provider as issuer owner while IssuerRegistrations picked "b", letting "b"'s
    // tokens be checked against the blank provider's additional JWK Set URIs
    final var issuer = "https://shared.example";
    final var providers = new LinkedHashMap<String, OidcConfiguration>();
    providers.put(null, providerConfiguration(issuer, "https://blank/extra-jwks"));
    providers.put("b", providerConfiguration(issuer, "https://b/extra-jwks"));
    providers.put("c", providerConfiguration(issuer, "https://c/extra-jwks"));
    final var factory =
        new OidcAccessTokenDecoderFactory(jwsKeySelectorFactory, tokenValidatorFactory);
    final var appender = attachAppender();

    try {
      factory.selectAccessTokenDecoder(providers, registrationId -> null);

      // then the duplicate-issuer warning names "b" as the owner and "c" as the loser — the blank
      // provider never entered ownership resolution to begin with, agreeing with the filtered view
      // IssuerRegistrations uses
      assertThat(appender.list)
          .anySatisfy(
              event ->
                  assertThat(event.getFormattedMessage())
                      .contains("ignore the additional JWK Set URIs")
                      .contains("'b' wins")
                      .contains("'c'"))
          .noneSatisfy(event -> assertThat(event.getFormattedMessage()).contains("null"));
    } finally {
      detachAppender(appender);
    }
  }

  /** The owner of a token is the registration the issuer-aware decoder routes it to. */
  @Test
  void shouldNameTheFirstRegistrationOfAnIssuerAsTheOwnerOfItsTokens() {
    // given
    final var owners =
        OidcAccessTokenDecoderFactory.registrationIdByIssuer(
            List.of(
                registration("first", "https://idp.example.com", "https://idp.example.com/a"),
                registration("second", "https://idp.example.com", "https://idp.example.com/b"),
                registration("other", "https://other.example.com", "https://other/jwks")));

    // when / then
    assertThat(owners.apply("https://idp.example.com")).isEqualTo("first");
    assertThat(owners.apply("https://other.example.com")).isEqualTo("other");
    assertThat(owners.apply("https://unknown.example.com")).isNull();
    assertThat(owners.apply(null)).isNull();
  }

  /** By configuration, the owner follows the routing, which tolerates the trailing slash. */
  @Test
  void shouldNameTheOwnerOfATokenAsTheConfigurationRoutesIt() {
    // given
    final Map<String, OidcConfiguration> providers = new LinkedHashMap<>();
    providers.put(
        "a", OidcConfiguration.builder().issuerUri("https://idp.example.com/realm/").build());
    providers.put("b", OidcConfiguration.builder().issuerUri("https://other.example.com").build());

    // when
    final var owners = OidcAccessTokenDecoderFactory.registrationIdByIssuer(providers);

    // then
    assertThat(owners.apply("https://idp.example.com/realm")).isEqualTo("a");
    assertThat(owners.apply("https://other.example.com")).isEqualTo("b");
  }

  /** A single registration has a decoder of its own: it owns every token that decoder accepts. */
  @Test
  void shouldNameTheSingleRegistrationAsTheOwnerOfEveryToken() {
    // given
    final var owners =
        OidcAccessTokenDecoderFactory.registrationIdByIssuer(
            List.of(registration("only", "https://idp.example.com", "https://idp/jwks")));

    // when / then
    assertThat(owners.apply("https://idp.example.com")).isEqualTo("only");
  }

  // ---------------------------------------------------------------------------
  // a rejected client type reaches no part of the decoder (ADR-0042)
  // ---------------------------------------------------------------------------

  @Test
  void shouldNotLetARejectedClientTypeOwnItsIssuer() {
    // given a dropped provider declaring an issuer of its own, beside two valid providers
    final var providers = new LinkedHashMap<String, OidcConfiguration>();
    providers.put("rejected", contradictoryPublicClient("https://rejected.example"));
    providers.put("a", providerWithIssuer("https://idp-a.example"));
    providers.put("b", providerWithIssuer("https://idp-b.example"));

    // when
    final var owners = OidcAccessTokenDecoderFactory.registrationIdByIssuer(providers);

    // then its issuer routes to nothing, so no token of it is claimed by any registration
    assertThat(owners.apply("https://rejected.example")).isNull();
    assertThat(owners.apply("https://idp-a.example")).isEqualTo("a");
    assertThat(owners.apply("https://idp-b.example")).isEqualTo("b");
  }

  @Test
  void shouldTakeTheSingleProviderPathWhenTheOnlyOtherProviderIsRejected() {
    // given one real provider with no issuer-uri (valid for a single-provider deployment) plus a
    // dropped one — the dropped entry must not flip provider "a" from the single- to the
    // issuer-aware path, where it has no issuer to route by and every one of its tokens would be
    // refused at runtime
    final var providers = new LinkedHashMap<String, OidcConfiguration>();
    providers.put("a", new OidcConfiguration());
    providers.put("rejected", contradictoryPublicClient("https://rejected.example"));
    final var factory =
        new OidcAccessTokenDecoderFactory(jwsKeySelectorFactory, tokenValidatorFactory);
    final var resolved = registration("a", "https://idp-a.example", "https://idp-a.example/jwks");

    assertThat(factory.selectAccessTokenDecoder(providers, registrationId -> resolved)).isNotNull();
  }

  @Test
  void shouldNotCountARejectedClientTypeTowardsTheIssuerRequirement() {
    // given one real provider with an issuer-uri and a dropped one with none — the dropped entry
    // must not count towards the multi-provider issuer requirement, or a single-provider
    // deployment aborts for a provider the decoder has already decided to ignore
    final var providers = new LinkedHashMap<String, OidcConfiguration>();
    providers.put("a", providerWithIssuer("https://idp-a.example"));
    providers.put("rejected", contradictoryPublicClient(null));
    final var factory =
        new OidcAccessTokenDecoderFactory(jwsKeySelectorFactory, tokenValidatorFactory);

    assertThatCode(() -> factory.validateProvidersHaveIssuer(providers)).doesNotThrowAnyException();
  }

  /**
   * The decoder is built at the first token decode (ADR-0025), so a deployment whose every provider
   * is dropped starts and then refuses to verify any token, rather than verifying tokens against a
   * configuration CSL has rejected. The message names the dropped providers and points at the
   * property to correct. Telling this operator to configure a provider would be wrong advice,
   * because they configured one.
   */
  @Test
  void shouldRefuseToBuildADecoderWhenEveryProviderIsRejected() {
    final Map<String, OidcConfiguration> providers =
        Map.of("rejected", contradictoryPublicClient("https://rejected.example"));
    final var factory =
        new OidcAccessTokenDecoderFactory(jwsKeySelectorFactory, tokenValidatorFactory);
    // Resolvable on purpose: without the filter this call would take the single-provider path and
    // return a decoder, so the failure below can only come from the empty filtered map.
    final var resolved =
        registration("rejected", "https://rejected.example", "https://rejected.example/jwks");

    assertThatThrownBy(
            () -> factory.selectAccessTokenDecoder(providers, registrationId -> resolved))
        .isInstanceOf(IllegalStateException.class)
        .hasMessageContaining("Every configured OIDC provider was rejected: rejected")
        .hasMessageContaining("Correct the property")
        .hasMessageNotContaining("must be configured")
        .hasMessageNotContaining("No client registration");
  }

  /** A deployment that configured nothing still gets the message that tells it to configure. */
  @Test
  void shouldAskForAProviderWhenNoneIsConfiguredAtAll() {
    final var factory =
        new OidcAccessTokenDecoderFactory(jwsKeySelectorFactory, tokenValidatorFactory);

    assertThatThrownBy(() -> factory.selectAccessTokenDecoder(Map.of(), registrationId -> null))
        .isInstanceOf(IllegalStateException.class)
        .hasMessageContaining("At least one OIDC provider must be configured")
        .hasMessageNotContaining("was rejected");
  }

  /** A blank registrationId was never addressable, so it is not reported as a rejected provider. */
  @Test
  void shouldAskForAProviderWhenOnlyABlankRegistrationIdIsConfigured() {
    final Map<String, OidcConfiguration> providers = Map.of("", new OidcConfiguration());
    final var factory =
        new OidcAccessTokenDecoderFactory(jwsKeySelectorFactory, tokenValidatorFactory);

    assertThatThrownBy(() -> factory.selectAccessTokenDecoder(providers, registrationId -> null))
        .isInstanceOf(IllegalStateException.class)
        .hasMessageContaining("At least one OIDC provider must be configured")
        .hasMessageNotContaining("was rejected");
  }

  /** A provider block CSL drops: a public client holds no client secret (ADR-0042). */
  private static OidcConfiguration contradictoryPublicClient(final String issuerUri) {
    final var configuration = new OidcConfiguration();
    configuration.setType("public");
    configuration.setClientSecret("s3cret");
    configuration.setIssuerUri(issuerUri);
    return configuration;
  }

  private static OidcConfiguration providerWithIssuer(final String issuerUri) {
    final var configuration = new OidcConfiguration();
    configuration.setIssuerUri(issuerUri);
    return configuration;
  }

  private static ClientRegistration registration(
      final String registrationId, final String issuerUri, final String jwkSetUri) {
    return ClientRegistration.withRegistrationId(registrationId)
        .clientId("client-" + registrationId)
        .authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS)
        .tokenUri(issuerUri + "/token")
        .jwkSetUri(jwkSetUri)
        .issuerUri(issuerUri)
        .build();
  }

  private static OidcConfiguration providerConfiguration(
      final String issuerUri, final String additionalJwkSetUri) {
    final var configuration = new OidcConfiguration();
    configuration.setIssuerUri(issuerUri);
    configuration.setAdditionalJwkSetUris(List.of(additionalJwkSetUri));
    return configuration;
  }

  private static ListAppender<ILoggingEvent> attachAppender() {
    final var logger = (Logger) LoggerFactory.getLogger(OidcAccessTokenDecoderFactory.class);
    final ListAppender<ILoggingEvent> appender = new ListAppender<>();
    appender.start();
    logger.addAppender(appender);
    return appender;
  }

  private static void detachAppender(final ListAppender<ILoggingEvent> appender) {
    ((Logger) LoggerFactory.getLogger(OidcAccessTokenDecoderFactory.class))
        .detachAppender(appender);
  }
}
