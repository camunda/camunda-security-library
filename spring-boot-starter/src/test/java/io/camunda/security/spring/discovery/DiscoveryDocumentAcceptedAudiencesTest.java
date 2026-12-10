/*
 * Copyright Camunda Services GmbH and/or licensed to Camunda Services GmbH under
 * one or more contributor license agreements. See the NOTICE file distributed
 * with this work for additional information regarding copyright ownership.
 * Licensed under the Camunda License 1.0. You may not use this file
 * except in compliance with the Camunda License 1.0.
 */
package io.camunda.security.spring.discovery;

import static org.assertj.core.api.Assertions.assertThat;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.camunda.security.api.model.config.AuthenticationConfiguration;
import io.camunda.security.api.model.config.AuthenticationMethod;
import io.camunda.security.api.model.config.oidc.OidcConfiguration;
import io.camunda.security.spring.oidc.JWSKeySelectorFactory;
import io.camunda.security.spring.oidc.OidcAccessTokenDecoderFactory;
import io.camunda.security.spring.oidc.OidcTestServer;
import io.camunda.security.spring.oidc.ScopedClientRegistrationFactory;
import io.camunda.security.spring.oidc.TokenValidatorFactory;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.UnaryOperator;
import java.util.stream.StreamSupport;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtException;

/**
 * The {@code accepted_audiences} of the document must be the audiences that the API chain applies.
 * The test selects the decoder of the API chain with {@link OidcAccessTokenDecoderFactory}, and
 * sends it tokens that the test server signs. The identity provider is a local test server.
 */
class DiscoveryDocumentAcceptedAudiencesTest {

  private static final List<String> CANDIDATES = List.of("api", "other", "third", "unrelated");

  private final ScopedClientRegistrationFactory factory = new ScopedClientRegistrationFactory();
  private OidcTestServer idp;

  @BeforeEach
  void startIdentityProvider() throws Exception {
    idp = OidcTestServer.startRsa("kid");
  }

  @AfterEach
  void stopIdentityProvider() {
    idp.close();
  }

  @Test
  void shouldGiveTheAudiencesThatTheApiChainAppliesForAnIssuerThatTwoRegistrationsShare() {
    final var providers = new LinkedHashMap<String, OidcConfiguration>();
    providers.put("login", confidential(idp.issuerUri(), Set.of("api")));
    providers.put("cli", publicClient("cli", idp.issuerUri(), Set.of("other")));
    // the trailing slash twin is the same issuer, so it is not a third owner
    providers.put("modeler", publicClient("modeler", idp.issuerUri() + "/", Set.of("third")));

    final var accepted = acceptedAudiencesOfEveryClient(providers);

    assertThat(accepted).containsOnlyKeys("cli", "modeler");
    accepted.values().forEach(audiences -> assertThat(audiences).containsExactly("api"));
    assertThat(audiencesTheApiChainApplies(providers)).containsExactly("api");
  }

  @Test
  void shouldGiveTheAudiencesOfTheOnlyUsableProvider() {
    final var providers = new LinkedHashMap<String, OidcConfiguration>();
    providers.put("cli", publicClient("cli", idp.issuerUri(), Set.of("api")));
    // a registration that CSL drops (a public client with a secret) leaves one usable provider
    providers.put(
        "dropped",
        configured(
            idp.issuerUri(),
            b ->
                b.type("public").clientSecret("s").clientId("dropped").audiences(Set.of("other"))));

    final var accepted = acceptedAudiencesOfEveryClient(providers);

    assertThat(accepted).containsOnlyKeys("cli");
    assertThat(accepted.get("cli")).containsExactly("api");
    assertThat(audiencesTheApiChainApplies(providers)).containsExactly("api");
  }

  @Test
  void shouldGiveNoAudiencesWhenTheApiChainChecksNone() {
    final var providers = new LinkedHashMap<String, OidcConfiguration>();
    providers.put("login", confidential(idp.issuerUri(), null));
    providers.put("cli", publicClient("cli", idp.issuerUri(), Set.of("other")));

    assertThat(acceptedAudiencesOfEveryClient(providers)).isEmpty();
    assertThat(audiencesTheApiChainApplies(providers)).containsExactlyElementsOf(CANDIDATES);
  }

  @Test
  void shouldGiveTheAudiencesOfAnAdvertisedFirstRegistration() {
    final var providers = new LinkedHashMap<String, OidcConfiguration>();
    providers.put("cli", publicClient("cli", idp.issuerUri(), Set.of("other")));
    providers.put("modeler", publicClient("modeler", idp.issuerUri(), Set.of("api")));

    final var accepted = acceptedAudiencesOfEveryClient(providers);

    assertThat(accepted.values()).allSatisfy(a -> assertThat(a).containsExactly("other"));
    assertThat(audiencesTheApiChainApplies(providers)).containsExactly("other");
  }

  // ---------------------------------------------------------------------------------------------

  /**
   * The {@code accepted_audiences} of each entry. An entry without the member is not in the map.
   */
  private Map<String, List<String>> acceptedAudiencesOfEveryClient(
      final Map<String, OidcConfiguration> providers) {
    final var authentication = new AuthenticationConfiguration();
    authentication.setMethod(AuthenticationMethod.OIDC);
    authentication.getProviders().getOidc().putAll(providers);
    final var json = new DiscoveryDocumentBuilder(factory).build(authentication).toJson();
    DiscoveryDocumentSchema.assertValid(json);
    final var accepted = new LinkedHashMap<String, List<String>>();
    try {
      for (final JsonNode client : new ObjectMapper().readTree(json).get("clients")) {
        if (client.has("accepted_audiences")) {
          accepted.put(
              client.get("id").textValue(),
              StreamSupport.stream(client.get("accepted_audiences").spliterator(), false)
                  .map(JsonNode::textValue)
                  .toList());
        }
      }
    } catch (final com.fasterxml.jackson.core.JsonProcessingException e) {
      throw new AssertionError(e);
    }
    return accepted;
  }

  /**
   * The candidate audiences that the decoder of the API chain accepts, with a token that the test
   * server signs. The decoder is the one that {@link
   * OidcAccessTokenDecoderFactory#selectAccessTokenDecoder(Map, java.util.function.Function,
   * TokenValidatorFactory)} selects: one provider takes the single-issuer branch, several take the
   * issuer-aware branch.
   */
  private List<String> audiencesTheApiChainApplies(final Map<String, OidcConfiguration> providers) {
    final var usable = ScopedClientRegistrationFactory.withoutUnusableRegistrations(providers);
    final var registrations = new LinkedHashMap<String, ClientRegistration>();
    factory
        .createWithoutLoginRoutes(usable)
        .forEach(registration -> registrations.put(registration.getRegistrationId(), registration));
    final var validators = new TokenValidatorFactory(usable, Duration.ofSeconds(60), List.of());
    final var decoder =
        new OidcAccessTokenDecoderFactory(new JWSKeySelectorFactory(), validators)
            .selectAccessTokenDecoder(usable, registrations::get, validators);
    return CANDIDATES.stream().filter(audience -> accepts(decoder, audience)).toList();
  }

  private boolean accepts(final JwtDecoder decoder, final String audience) {
    try {
      decoder.decode(idp.signWithAudience(idp.issuerUri(), audience));
      return true;
    } catch (final JwtException refused) {
      return false;
    } catch (final Exception e) {
      throw new AssertionError(e);
    }
  }

  private OidcConfiguration confidential(final String issuer, final Set<String> audiences) {
    return configured(
        issuer,
        b -> b.type("confidential").clientSecret("s").clientId("login").audiences(audiences));
  }

  private OidcConfiguration publicClient(
      final String clientId, final String issuer, final Set<String> audiences) {
    return configured(
        issuer, b -> b.type("public").advertise(true).clientId(clientId).audiences(audiences));
  }

  private OidcConfiguration configured(
      final String issuer, final UnaryOperator<OidcConfiguration.Builder> tweak) {
    final var base = idp.issuerUri();
    return tweak
        .apply(
            OidcConfiguration.builder()
                .issuerUri(issuer)
                .redirectUri("{baseUrl}/sso-callback")
                .authorizationUri(base + "/auth")
                .tokenUri(base + "/token")
                .jwkSetUri(base + "/jwks"))
        .build();
  }
}
