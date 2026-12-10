/*
 * Copyright Camunda Services GmbH and/or licensed to Camunda Services GmbH under
 * one or more contributor license agreements. See the NOTICE file distributed
 * with this work for additional information regarding copyright ownership.
 * Licensed under the Camunda License 1.0. You may not use this file
 * except in compliance with the Camunda License 1.0.
 */
package io.camunda.security.spring.oidc;

import static io.camunda.security.spring.security.CamundaSecurityFilterChainConstants.REDIRECT_URI;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatNoException;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.params.provider.Arguments.arguments;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import io.camunda.security.api.model.config.AssertionConfiguration;
import io.camunda.security.api.model.config.AuthenticationConfiguration;
import io.camunda.security.api.model.config.KeystoreConfiguration;
import io.camunda.security.api.model.config.oidc.OidcConfiguration;
import io.camunda.security.api.model.config.oidc.OidcPrincipalClaims;
import jakarta.servlet.http.HttpServletRequest;
import java.time.Duration;
import java.time.Instant;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.UnaryOperator;
import java.util.stream.Stream;
import org.assertj.core.api.InstanceOfAssertFactories;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.slf4j.LoggerFactory;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.InMemoryClientRegistrationRepository;
import org.springframework.security.oauth2.client.web.DefaultOAuth2AuthorizationRequestResolver;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.web.firewall.RequestRejectedException;
import org.springframework.security.web.firewall.StrictHttpFirewall;

/**
 * Unit tests for {@link ScopedClientRegistrationFactory}: provider-map handling, redirect-uri
 * resolution and metadata merging. Every provider here uses explicit endpoint URIs, so no test in
 * this class touches the network. The per-issuer discovery cache is covered by {@link
 * ScopedClientRegistrationFactoryDiscoveryCacheTest}.
 */
class ScopedClientRegistrationFactoryTest {

  private ScopedClientRegistrationFactory factory;

  @BeforeEach
  void setUp() {
    factory = new ScopedClientRegistrationFactory();
  }

  // ---------------------------------------------------------------------------
  // createFromProviderMap
  // ---------------------------------------------------------------------------

  @Test
  void shouldBuildOneRegistrationFromSingleProviderMapEntry() {
    final var oidc = explicitEndpoints("my-client", "https://idp.example.com");
    final var registrations = factory.createFromProviderMap(Map.of("myid", oidc));

    assertThat(registrations).hasSize(1);
    final var reg = registrations.get(0);
    assertThat(reg.getRegistrationId()).isEqualTo("myid");
    assertThat(reg.getClientId()).isEqualTo("my-client");
    assertThat(reg.getProviderDetails().getAuthorizationUri())
        .isEqualTo("https://idp.example.com/auth");
    assertThat(reg.getProviderDetails().getTokenUri()).isEqualTo("https://idp.example.com/token");
    assertThat(reg.getProviderDetails().getJwkSetUri()).isEqualTo("https://idp.example.com/jwks");
  }

  @Test
  void shouldBuildOneRegistrationPerEntryInProviderMap() {
    final Map<String, OidcConfiguration> providers = new LinkedHashMap<>();
    providers.put("idp1", explicitEndpoints("client1", "https://idp1.example.com"));
    providers.put("idp2", explicitEndpoints("client2", "https://idp2.example.com"));

    final var registrations = factory.createFromProviderMap(providers);

    assertThat(registrations).hasSize(2);
    assertThat(registrations.get(0).getRegistrationId()).isEqualTo("idp1");
    assertThat(registrations.get(0).getClientId()).isEqualTo("client1");
    assertThat(registrations.get(1).getRegistrationId()).isEqualTo("idp2");
    assertThat(registrations.get(1).getClientId()).isEqualTo("client2");
  }

  @Test
  void shouldFailWithActionableErrorWhenProviderMapKeyIsBlank() {
    // Spring's own build() still rejects a blank registrationId when a registration is actually
    // built; only the eager, no-network validation of validateWithoutNetwork stops throwing.
    final var oidc = explicitEndpoints("my-client", "https://idp.example.com");
    assertThatThrownBy(() -> factory.createFromProviderMap(Map.of("", oidc)))
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void shouldFailWithActionableErrorWhenNoIssuerAndMissingExplicitEndpoints() {
    // Spring's own build() still rejects a missing authorization-uri/token-uri under the
    // authorization_code grant type when a registration is actually built.
    final var oidc = OidcConfiguration.builder().clientId("my-client").build();
    assertThatThrownBy(() -> factory.createFromProviderMap(Map.of("myid", oidc)))
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void shouldFailFastWhenProviderMapIsNull() {
    assertThatThrownBy(() -> factory.createFromProviderMap(null))
        .isInstanceOf(NullPointerException.class)
        .hasMessageContaining("providers");
  }

  @Test
  void shouldPrefixRedirectUriWhenScopedPathGiven() {
    // given
    final var oidc = explicitEndpoints("my-client", "https://idp.example.com");

    // when
    final var registrations =
        factory.createFromProviderMap(Map.of("myid", oidc), "/physical-tenants/t1/sso-callback");

    // then
    assertThat(registrations).hasSize(1);
    assertThat(registrations.get(0).getRedirectUri())
        .isEqualTo("{baseUrl}/physical-tenants/t1/sso-callback");
  }

  @Test
  void shouldRejectScopedRedirectUriPathWithoutLeadingSlash() {
    // given
    final var oidc = explicitEndpoints("my-client", "https://idp.example.com");

    // when / then
    assertThatThrownBy(
            () ->
                factory.createFromProviderMap(
                    Map.of("myid", oidc), "physical-tenants/t1/sso-callback"))
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void shouldUseConfiguredRedirectUriWhenNoScopedPath() {
    // given
    final var oidc = explicitEndpoints("my-client", "https://idp.example.com");

    // when
    final var registrations = factory.createFromProviderMap(Map.of("myid", oidc));

    // then
    assertThat(registrations).hasSize(1);
    assertThat(registrations.get(0).getRedirectUri())
        .isEqualTo("{baseUrl}/login/oauth2/code/{registrationId}");
  }

  @Test
  void shouldWarnRatherThanFailOnAConfiguredRedirectUriWithoutBaseUrlOrSchemePrefix() {
    // given a bare-path redirect-uri (no {baseUrl} template, no scheme://host), which would send
    // the IdP a non-absolute redirect_uri and break login — but should log, not stop the app. It
    // is kept verbatim, not defaulted: OidcRedirectionEndpoint#fallsBackToDefault does not trigger
    // for a value that is already a non-blank path starting with '/', so the mounted endpoint and
    // the registration's redirect_uri still agree — both use this same value as-is.
    final var oidc =
        OidcConfiguration.builder()
            .clientId("my-client")
            .authorizationUri("https://idp.example.com/auth")
            .tokenUri("https://idp.example.com/token")
            .jwkSetUri("https://idp.example.com/jwks")
            .redirectUri("/api/authentication/callback")
            .build();

    final var registrations = factory.createFromProviderMap(Map.of("myid", oidc));

    assertThat(registrations).hasSize(1);
    assertThat(registrations.get(0).getRedirectUri()).isEqualTo("/api/authentication/callback");
  }

  @Test
  void shouldDefaultRedirectUriToSsoCallbackWhenUnsetAndNoScopedPath() {
    // given a provider that configures no redirect-uri
    final var oidc =
        OidcConfiguration.builder()
            .clientId("my-client")
            .authorizationUri("https://idp.example.com/auth")
            .tokenUri("https://idp.example.com/token")
            .jwkSetUri("https://idp.example.com/jwks")
            .build();

    // when
    final var registrations = factory.createFromProviderMap(Map.of("myid", oidc));

    // then it falls back to the cluster redirection endpoint rather than a null redirect-uri
    assertThat(registrations).hasSize(1);
    assertThat(registrations.get(0).getRedirectUri()).isEqualTo("{baseUrl}" + REDIRECT_URI);
  }

  @Test
  void shouldPreferScopedPathOverDefaultWhenRedirectUriUnset() {
    // given a provider that configures no redirect-uri, built for a scoped chain
    final var oidc =
        OidcConfiguration.builder()
            .clientId("my-client")
            .authorizationUri("https://idp.example.com/auth")
            .tokenUri("https://idp.example.com/token")
            .jwkSetUri("https://idp.example.com/jwks")
            .build();

    // when
    final var registrations =
        factory.createFromProviderMap(Map.of("myid", oidc), "/physical-tenants/t1/sso-callback");

    // then the scoped path wins over the default
    assertThat(registrations).hasSize(1);
    assertThat(registrations.get(0).getRedirectUri())
        .isEqualTo("{baseUrl}/physical-tenants/t1/sso-callback");
  }

  @Test
  void shouldCarryAudiencesInProviderConfigurationMetadata() {
    // given
    final var oidc =
        OidcConfiguration.builder()
            .clientId("my-client")
            .redirectUri("{baseUrl}/login/oauth2/code/{registrationId}")
            .authorizationUri("https://idp.example.com/auth")
            .tokenUri("https://idp.example.com/token")
            .jwkSetUri("https://idp.example.com/jwks")
            .audiences(Set.of("scoped-aud"))
            .build();

    // when
    final var registrations = factory.createFromProviderMap(Map.of("myid", oidc));

    // then
    assertThat(registrations).hasSize(1);
    final var metadata = registrations.get(0).getProviderDetails().getConfigurationMetadata();
    assertThat(metadata.get(TokenValidatorFactory.AUDIENCES_METADATA_KEY))
        .asInstanceOf(InstanceOfAssertFactories.collection(String.class))
        .containsExactly("scoped-aud");
  }

  @Test
  void shouldCarryBothEndSessionAndAudiencesInMetadata() {
    // given
    final var oidc =
        OidcConfiguration.builder()
            .clientId("my-client")
            .redirectUri("{baseUrl}/login/oauth2/code/{registrationId}")
            .authorizationUri("https://idp.example.com/auth")
            .tokenUri("https://idp.example.com/token")
            .jwkSetUri("https://idp.example.com/jwks")
            .endSessionEndpointUri("https://idp.example.com/logout")
            .audiences(Set.of("scoped-aud"))
            .build();

    // when
    final var registrations = factory.createFromProviderMap(Map.of("myid", oidc));

    // then
    final var metadata = registrations.get(0).getProviderDetails().getConfigurationMetadata();
    assertThat(metadata).containsKey("end_session_endpoint");
    assertThat(metadata).containsKey(TokenValidatorFactory.AUDIENCES_METADATA_KEY);
    assertThat(metadata.get("end_session_endpoint")).isEqualTo("https://idp.example.com/logout");
  }

  @Test
  void shouldCarryConfiguredRevocationEndpointInMetadata() {
    // given a provider configured with explicit endpoints, including a revocation endpoint, as a
    // deployment that does not use issuer discovery must do to get revocation at all (ADR-0036)
    final var oidc =
        OidcConfiguration.builder()
            .clientId("my-client")
            .redirectUri("{baseUrl}/login/oauth2/code/{registrationId}")
            .authorizationUri("https://idp.example.com/auth")
            .tokenUri("https://idp.example.com/token")
            .jwkSetUri("https://idp.example.com/jwks")
            .revocationEndpointUri("https://idp.example.com/revoke")
            .build();

    // when
    final var registrations = factory.createFromProviderMap(Map.of("myid", oidc));

    // then RefreshTokenRevocationLogoutHandler finds it under the standard RFC 8414 metadata key
    final var metadata = registrations.get(0).getProviderDetails().getConfigurationMetadata();
    assertThat(metadata.get("revocation_endpoint")).isEqualTo("https://idp.example.com/revoke");
  }

  @Test
  void shouldSuppressConfiguredRevocationEndpointWhenRevocationDisabled() {
    // given a provider that configures a revocation endpoint and then opts out
    final var oidc =
        OidcConfiguration.builder()
            .clientId("my-client")
            .redirectUri("{baseUrl}/login/oauth2/code/{registrationId}")
            .authorizationUri("https://idp.example.com/auth")
            .tokenUri("https://idp.example.com/token")
            .jwkSetUri("https://idp.example.com/jwks")
            .revocationEndpointUri("https://idp.example.com/revoke")
            .revocationEnabled(false)
            .build();

    // when
    final var registrations = factory.createFromProviderMap(Map.of("myid", oidc));

    // then the opt-out wins over the configured URI, as it does for post-logout-redirect-enabled
    final var metadata = registrations.get(0).getProviderDetails().getConfigurationMetadata();
    assertThat(metadata).doesNotContainKey("revocation_endpoint");
  }

  @Test
  void shouldOmitRevocationEndpointFromMetadataWhenUnset() {
    // given a provider that configures no revocation endpoint, as MS Entra deployments cannot
    final var oidc = explicitEndpoints("my-client", "https://idp.example.com");

    // when
    final var registrations = factory.createFromProviderMap(Map.of("myid", oidc));

    // then the key is absent rather than present-and-empty, which is what the handler treats as
    // "this provider cannot revoke"
    final var metadata = registrations.get(0).getProviderDetails().getConfigurationMetadata();
    assertThat(metadata).doesNotContainKey("revocation_endpoint");
  }

  @Test
  void shouldStashEmptyAudiencesEntryWhenAudiencesUnset() {
    // given a scoped provider with no audiences configured
    final var oidc = explicitEndpoints("my-client", "https://idp.example.com");

    // when
    final var registrations = factory.createFromProviderMap(Map.of("myid", oidc));

    // then the audiences key is still present (authoritative by presence) but empty
    final var metadata = registrations.get(0).getProviderDetails().getConfigurationMetadata();
    assertThat(metadata).containsKey(TokenValidatorFactory.AUDIENCES_METADATA_KEY);
    assertThat(metadata.get(TokenValidatorFactory.AUDIENCES_METADATA_KEY))
        .asInstanceOf(InstanceOfAssertFactories.collection(String.class))
        .isEmpty();
  }

  @Test
  void shouldStashEmptyIssuerEntryWhenIssuerUnsetSoItNeverInheritsAnotherScopesIssuer() {
    // given a scoped provider on explicit endpoints, with no issuer-uri
    final var oidc = explicitEndpoints("my-client", "https://idp.example.com");

    // when
    final var registration = factory.createFromProviderMap(Map.of("myid", oidc)).get(0);

    // then the issuer key is present (authoritative by presence) but empty
    assertThat(registration.getProviderDetails().getConfigurationMetadata())
        .containsEntry(ClientRegistrationMetadata.ISSUER, "");
    // and a validator built over a conflicting providers-map issuer for the same id ignores it
    final var rootConfig = new OidcConfiguration();
    rootConfig.setIssuerUri("https://root-issuer");
    final var validator =
        new TokenValidatorFactory(Map.of("myid", rootConfig), Duration.ofSeconds(60), List.of())
            .createTokenValidator(registration);
    final var now = Instant.now();
    final var jwt =
        new Jwt(
            "t",
            now,
            now.plusSeconds(60),
            Map.of("alg", "RS256"),
            Map.of("sub", "alice", "iss", "https://scope-issuer"));
    assertThat(validator.validate(jwt).hasErrors()).isFalse();
  }

  @Test
  void shouldCarryTheLoginSettingsOfTheScopeInTheRegistration() {
    // given two scopes that share a registration id with different login settings
    final var withSettings = explicitEndpoints("my-client", "https://idp-a.example.com");
    withSettings.setAdditionalJwkSetUris(List.of("https://idp-a.example.com/extra-jwks", " "));
    withSettings.setPreferIdTokenClaims(true);
    final var withoutSettings = explicitEndpoints("my-client", "https://idp-b.example.com");

    // when
    final var a = factory.createFromProviderMap(Map.of("myid", withSettings)).get(0);
    final var b = factory.createFromProviderMap(Map.of("myid", withoutSettings)).get(0);

    // then each registration carries its own values, and the empty ones are still present
    assertThat(a.getProviderDetails().getConfigurationMetadata())
        .containsEntry(
            ClientRegistrationMetadata.ADDITIONAL_JWK_SET_URIS,
            List.of("https://idp-a.example.com/extra-jwks"))
        .containsEntry(ClientRegistrationMetadata.PREFER_ID_TOKEN_CLAIMS, true);
    assertThat(b.getProviderDetails().getConfigurationMetadata())
        .containsEntry(ClientRegistrationMetadata.ADDITIONAL_JWK_SET_URIS, List.of())
        .containsEntry(ClientRegistrationMetadata.PREFER_ID_TOKEN_CLAIMS, false);
  }

  @Test
  void metadataCarriesUserInfoRequiredFlagWhenSet() {
    // userInfoUri is required alongside userInfoRequired here: the manual-endpoints path (no
    // issuer-uri) has no other way to resolve a UserInfo endpoint, and
    // requireUserInfoRequiredConsistency
    // rejects userInfoRequired=true when neither is set.
    final var oidc =
        explicitEndpointsWith(
            b -> b.userInfoRequired(true).userInfoUri("https://idp.example.com/userinfo"));

    final var registrations = factory.createFromProviderMap(Map.of("myid", oidc));

    final var metadata = registrations.get(0).getProviderDetails().getConfigurationMetadata();
    assertThat(metadata)
        .containsEntry(FailSoftOidcUserService.USER_INFO_REQUIRED_METADATA_KEY, true);
  }

  @Test
  void metadataCarriesUserInfoRequiredFlagFalseByDefault() {
    final var oidc = explicitEndpoints("my-client", "https://idp.example.com");

    final var registrations = factory.createFromProviderMap(Map.of("myid", oidc));

    final var metadata = registrations.get(0).getProviderDetails().getConfigurationMetadata();
    assertThat(metadata)
        .containsEntry(FailSoftOidcUserService.USER_INFO_REQUIRED_METADATA_KEY, false);
  }

  @Test
  void rejectsUserInfoRequiredWithoutUserInfoEnabled() {
    final var oidc = explicitEndpointsWith(b -> b.userInfoRequired(true).userInfoEnabled(false));

    assertThatThrownBy(() -> factory.createFromProviderMap(Map.of("myid", oidc)))
        .isInstanceOf(IllegalStateException.class)
        .hasMessageContaining("user-info-required")
        .hasMessageContaining("user-info-enabled");
  }

  @Test
  void rejectsUserInfoRequiredWithoutIssuerOrUserInfoUri() {
    // Manual-endpoints provider (no issuer-uri) with no user-info-uri either: userInfoEnabled
    // stays true, so the check above doesn't fire, but shouldRetrieveUserInfo will still never
    // call UserInfo — the same silent no-op, reached a different way.
    final var oidc = explicitEndpointsWith(b -> b.userInfoRequired(true));

    assertThatThrownBy(() -> factory.createFromProviderMap(Map.of("myid", oidc)))
        .isInstanceOf(IllegalStateException.class)
        .hasMessageContaining("user-info-required")
        .hasMessageContaining("user-info-uri");
  }

  // ---------------------------------------------------------------------------
  // userInfoUri / userNameAttributeName
  // ---------------------------------------------------------------------------

  @Test
  void shouldSetUserNameAttributeNameToSubWhenUserInfoUriConfiguredWithoutIssuer() {
    // given a manual-endpoint provider that also configures a UserInfo endpoint
    final var oidc =
        OidcConfiguration.builder()
            .clientId("my-client")
            .authorizationUri("https://idp.example.com/auth")
            .tokenUri("https://idp.example.com/token")
            .jwkSetUri("https://idp.example.com/jwks")
            .userInfoUri("https://idp.example.com/userinfo")
            .build();

    // when
    final var registrations = factory.createFromProviderMap(Map.of("myid", oidc));

    // then DefaultOAuth2UserService needs this set, or every login fails with
    // missing_user_name_attribute as soon as a UserInfo endpoint is configured
    final var userInfoEndpoint = registrations.get(0).getProviderDetails().getUserInfoEndpoint();
    assertThat(userInfoEndpoint.getUri()).isEqualTo("https://idp.example.com/userinfo");
    assertThat(userInfoEndpoint.getUserNameAttributeName()).isEqualTo("sub");
  }

  @Test
  void shouldLeaveUserNameAttributeNameUnsetWhenUserInfoUriNotConfigured() {
    // given a manual-endpoint provider with no UserInfo endpoint at all
    final var oidc = explicitEndpoints("my-client", "https://idp.example.com");

    // when
    final var registrations = factory.createFromProviderMap(Map.of("myid", oidc));

    // then
    final var userInfoEndpoint = registrations.get(0).getProviderDetails().getUserInfoEndpoint();
    assertThat(userInfoEndpoint.getUri()).isNull();
    assertThat(userInfoEndpoint.getUserNameAttributeName()).isNull();
  }

  // ---------------------------------------------------------------------------
  // create(AuthenticationConfiguration)
  // ---------------------------------------------------------------------------

  @Test
  void shouldBuildOneRegistrationFromFlatAuthenticationConfiguration() {
    final var auth = new AuthenticationConfiguration();
    final var flat = explicitEndpoints("flat-client", "https://flat.example.com");
    flat.setRegistrationId("oidc");
    auth.setOidc(flat);

    final var registrations = factory.create(auth);

    assertThat(registrations).hasSize(1);
    assertThat(registrations.get(0).getRegistrationId()).isEqualTo("oidc");
    assertThat(registrations.get(0).getClientId()).isEqualTo("flat-client");
  }

  @Test
  void shouldBuildTwoRegistrationsFromFlatPlusOneProvider() {
    final var auth = new AuthenticationConfiguration();
    final var flat = explicitEndpoints("flat-client", "https://flat.example.com");
    flat.setRegistrationId("oidc");
    auth.setOidc(flat);
    auth.getProviders()
        .getOidc()
        .put("foo", explicitEndpoints("foo-client", "https://foo.example.com"));

    final var registrations = factory.create(auth);

    assertThat(registrations).hasSize(2);
    assertThat(registrations.stream().map(r -> r.getRegistrationId()))
        .containsExactly("oidc", "foo");
    assertThat(registrations.stream().map(r -> r.getClientId()))
        .containsExactly("flat-client", "foo-client");
  }

  @Test
  void shouldLetProviderOverwriteFlatWhenRegistrationIdCollides() {
    final var auth = new AuthenticationConfiguration();
    final var flat = explicitEndpoints("flat-client", "https://flat.example.com");
    flat.setRegistrationId("oidc");
    auth.setOidc(flat);
    // provider key "oidc" collides with the flat registrationId
    auth.getProviders()
        .getOidc()
        .put("oidc", explicitEndpoints("provider-client", "https://provider.example.com"));

    final var registrations = factory.create(auth);

    assertThat(registrations).hasSize(1);
    assertThat(registrations.get(0).getRegistrationId()).isEqualTo("oidc");
    assertThat(registrations.get(0).getClientId()).isEqualTo("provider-client");
  }

  @Test
  void shouldSkipFlatBlockWhenClientIdIsAbsent() {
    final var auth = new AuthenticationConfiguration();
    // flat has no clientId → should be ignored
    auth.getProviders()
        .getOidc()
        .put("bar", explicitEndpoints("bar-client", "https://bar.example.com"));

    final var registrations = factory.create(auth);

    assertThat(registrations).hasSize(1);
    assertThat(registrations.get(0).getRegistrationId()).isEqualTo("bar");
  }

  // ---------------------------------------------------------------------------
  // flatten(AuthenticationConfiguration)
  // ---------------------------------------------------------------------------

  @Test
  void shouldReturnSingleFlattenedEntryForFlatWithClientId() {
    final var auth = new AuthenticationConfiguration();
    final var flat = explicitEndpoints("flat-client", "https://flat.example.com");
    flat.setRegistrationId("oidc");
    auth.setOidc(flat);

    final var map = factory.flatten(auth);

    assertThat(map).containsOnlyKeys("oidc");
    assertThat(map.get("oidc").getClientId()).isEqualTo("flat-client");
  }

  @Test
  void shouldLetProviderOverwriteFlatInFlattenedMapOnCollision() {
    final var auth = new AuthenticationConfiguration();
    final var flat = explicitEndpoints("flat-client", "https://flat.example.com");
    flat.setRegistrationId("oidc");
    auth.setOidc(flat);
    auth.getProviders()
        .getOidc()
        .put("oidc", explicitEndpoints("provider-client", "https://provider.example.com"));

    final var map = factory.flatten(auth);

    assertThat(map).containsOnlyKeys("oidc");
    assertThat(map.get("oidc").getClientId()).isEqualTo("provider-client");
  }

  @Test
  void shouldFailFastWhenAuthenticationIsNull() {
    assertThatThrownBy(() -> factory.flatten(null))
        .isInstanceOf(NullPointerException.class)
        .hasMessageContaining("authentication");
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("principalClaimsScopes")
  void shouldGivePrincipalClaimsForEveryFlattenedRegistration(
      final String scope, final AuthenticationConfiguration auth) {
    // given - AuthenticationConfiguration#getPrincipalClaims must know the same providers as
    // flatten, which builds the client registrations
    final var flattened = factory.flatten(auth);

    // expect
    assertThat(flattened)
        .isNotEmpty()
        .allSatisfy(
            (registrationId, provider) ->
                assertThat(auth.getPrincipalClaims(registrationId))
                    .isEqualTo(OidcPrincipalClaims.resolve(provider, auth.getOidc())));
  }

  @Test
  void shouldGiveNoPrincipalClaimsForADefaultSlotThatFlattenLeavesOut() {
    // given - the default slot holds only the global claims, so flatten leaves it out
    final var auth = principalClaimsScope(false, false);

    // when
    final var flattened = factory.flatten(auth);

    // then
    assertThat(flattened).doesNotContainKey(OidcConfiguration.DEFAULT_REGISTRATION_ID);
    assertThatThrownBy(() -> auth.getPrincipalClaims(OidcConfiguration.DEFAULT_REGISTRATION_ID))
        .isInstanceOf(IllegalArgumentException.class);
  }

  private static Stream<Arguments> principalClaimsScopes() {
    return Stream.of(
        arguments(
            "default slot with client-id and a named provider", principalClaimsScope(true, false)),
        arguments(
            "default slot without client-id and a named provider",
            principalClaimsScope(false, false)),
        arguments("named provider replaces the default slot", principalClaimsScope(true, true)));
  }

  private static AuthenticationConfiguration principalClaimsScope(
      final boolean slotIsProvider, final boolean namedReplacesSlot) {
    final var auth = new AuthenticationConfiguration();
    final OidcConfiguration slot =
        slotIsProvider
            ? explicitEndpoints("flat-client", "https://flat.example.com")
            : new OidcConfiguration();
    slot.setUsernameClaim("preferred_username");
    slot.setClientIdClaim("azp");
    auth.setOidc(slot);
    final var okta = explicitEndpoints("okta-client", "https://okta.example.com");
    okta.setUsernameClaim("upn");
    auth.getProviders().getOidc().put("okta", okta);
    if (namedReplacesSlot) {
      auth.getProviders()
          .getOidc()
          .put(
              OidcConfiguration.DEFAULT_REGISTRATION_ID,
              explicitEndpoints("replacement-client", "https://replacement.example.com"));
    }
    return auth;
  }

  @Test
  void shouldValidateAnIssuerBasedProviderWithoutContactingIt() {
    // given a provider whose issuer is not listening at all
    final var oidc =
        OidcConfiguration.builder()
            .clientId("my-client")
            .redirectUri("{baseUrl}/sso-callback")
            .issuerUri("http://127.0.0.1:1/realms/camunda")
            .build();

    // when / then the configuration is accepted without any discovery call
    assertThatNoException()
        .isThrownBy(() -> factory.validateWithoutNetwork(Map.of("oidc", oidc), null));
  }

  @Test
  void shouldWarnRatherThanFailOnABlankRegistrationIdWithoutNetwork() {
    final var oidc = explicitEndpoints("my-client", "https://idp.example.com");

    assertFactoryWarns(() -> factory.validateWithoutNetwork(Map.of(" ", oidc), null))
        .contains("registrationId");
  }

  @Test
  void shouldNotThrowOnANullRegistrationIdWithARedirectUriToCheck() {
    // given a null registrationId (OidcConfiguration#setRegistrationId accepts null) alongside a
    // configured redirect-uri, so resolveRedirectUri's callback-usability check runs with it —
    // sampleRequestShape expands {registrationId} through Map.of, which rejects a null value
    final var oidc = explicitEndpoints("my-client", "https://idp.example.com");
    oidc.setRedirectUri("{baseUrl}/sso-callback/{registrationId}");
    final var providers = Collections.<String, OidcConfiguration>singletonMap(null, oidc);

    assertThatNoException().isThrownBy(() -> factory.validateWithoutNetwork(providers, null));
  }

  @Test
  void shouldNotThrowOnANullRegistrationIdWithAPostLogoutRedirectUriToCheck() {
    // given a null registrationId alongside a post-logout-redirect-uri usable enough to reach
    // isUsablePostLogoutRedirectUri, which also expands {registrationId} through sampleRequestShape
    final var oidc =
        explicitEndpointsWith(b -> b.postLogoutRedirectUri("{baseUrl}/logout/{registrationId}"));
    final var providers = Collections.<String, OidcConfiguration>singletonMap(null, oidc);

    assertThatNoException().isThrownBy(() -> factory.validateWithoutNetwork(providers, null));
  }

  @Test
  void shouldEscapeControlCharactersSanitizeForLogDoesNotCatchViaAsciiOnlyRegex() {
    // given a value carrying a non-ASCII line separator (U+2028), which java's \p{Cntrl} regex
    // class does not match, unlike Character#isISOControl
    assertThat(ScopedClientRegistrationFactory.sanitizeForLog("foo" + (char) 0x2028 + "bar"))
        .isEqualTo("foo\\u2028bar");
    assertThat(ScopedClientRegistrationFactory.sanitizeForLog("foo\r\nbar"))
        .isEqualTo("foo\\u000d\\u000abar");
    assertThat(ScopedClientRegistrationFactory.sanitizeForLog("plain-id")).isEqualTo("plain-id");
    assertThat(ScopedClientRegistrationFactory.sanitizeForLog(null)).isNull();
  }

  @Test
  void shouldWarnRatherThanFailOnABlankClientIdWithoutNetwork() {
    // given a provider whose client-id is missing — Spring's build() rejects it only once the
    // registration is actually built, which validateWithoutNetwork never does
    final var oidc =
        OidcConfiguration.builder()
            .redirectUri("{baseUrl}/sso-callback")
            .issuerUri("https://idp.example.com/realms/camunda")
            .build();

    assertFactoryWarns(() -> factory.validateWithoutNetwork(Map.of("oidc", oidc), null))
        .contains("client-id");
  }

  @Test
  void shouldWarnRatherThanFailOnMissingExplicitEndpointsWithoutNetwork() {
    final var oidc = OidcConfiguration.builder().clientId("my-client").build();

    assertFactoryWarns(() -> factory.validateWithoutNetwork(Map.of("oidc", oidc), null))
        .contains("is incomplete");
  }

  @Test
  void shouldWarnRatherThanFailOnAMalformedEndpointUrlWithoutNetwork() {
    // given a block whose one configured endpoint is malformed, leaving it incomplete as well
    final var oidc =
        OidcConfiguration.builder().clientId("my-client").authorizationUri("not a URL").build();

    assertFactoryWarns(() -> factory.validateWithoutNetwork(Map.of("oidc", oidc), null))
        .contains("authorization-uri");
  }

  @Test
  void shouldRejectAScopedRedirectUriPathWithoutLeadingSlashWithoutNetwork() {
    final var oidc = explicitEndpoints("my-client", "https://idp.example.com");

    assertThatThrownBy(
            () -> factory.validateWithoutNetwork(Map.of("oidc", oidc), "physical-tenants/t1"))
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void shouldWarnRatherThanFailOnAConfiguredRedirectUriWithoutBaseUrlOrSchemeWithoutNetwork() {
    final var oidc = explicitEndpoints("my-client", "https://idp.example.com");
    oidc.setRedirectUri("sso-callback");

    assertFactoryWarns(() -> factory.validateWithoutNetwork(Map.of("oidc", oidc), null))
        .contains("redirect-uri");
  }

  @Test
  void shouldMakeNoNetworkCallWhileValidatingAMultiProviderMap() {
    // given a first provider whose issuer is not listening at all, and a second one with a
    // redirect-uri that would break login
    final var providers = new LinkedHashMap<String, OidcConfiguration>();
    providers.put(
        "unreachable",
        OidcConfiguration.builder()
            .clientId("my-client")
            .redirectUri("{baseUrl}/sso-callback")
            .issuerUri("http://127.0.0.1:1/realms/camunda")
            .build());
    providers.put("broken", explicitEndpointsWith(b -> b.redirectUri("{baseUrl}api/callback")));

    // when / then validation completes (and warns) without ever contacting the unreachable issuer
    assertThatNoException().isThrownBy(() -> factory.validateWithoutNetwork(providers, null));
  }

  @Test
  void shouldRejectABlankClientIdWhenBuildingARegistration() {
    // given the same missing client-id, now on the building path — Spring's own build() still
    // rejects it, since our own pre-check no longer does
    final var oidc =
        OidcConfiguration.builder()
            .redirectUri("{baseUrl}/sso-callback")
            .authorizationUri("https://idp.example.com/auth")
            .tokenUri("https://idp.example.com/token")
            .jwkSetUri("https://idp.example.com/jwks")
            .build();

    assertThatThrownBy(() -> factory.createFromProviderMap(Map.of("oidc", oidc)))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("clientId");
  }

  @Test
  void shouldWarnRatherThanFailOnAMalformedIssuerUriWithoutNetwork() {
    // given an issuer-uri that cannot be parsed as a URI at all
    final var oidc =
        OidcConfiguration.builder()
            .clientId("my-client")
            .redirectUri("{baseUrl}/sso-callback")
            .issuerUri("not a URI")
            .build();

    assertThatNoException()
        .isThrownBy(() -> factory.validateWithoutNetwork(Map.of("oidc", oidc), null));
  }

  @Test
  void shouldWarnRatherThanFailOnAnIssuerUriWithoutASchemeWithoutNetwork() {
    final var oidc =
        OidcConfiguration.builder()
            .clientId("my-client")
            .redirectUri("{baseUrl}/sso-callback")
            .issuerUri("idp.example.com/realms/camunda")
            .build();

    assertThatNoException()
        .isThrownBy(() -> factory.validateWithoutNetwork(Map.of("oidc", oidc), null));
  }

  @Test
  void shouldWarnRatherThanFailOnANonHttpIssuerUriWithoutNetwork() {
    final var oidc =
        OidcConfiguration.builder()
            .clientId("my-client")
            .redirectUri("{baseUrl}/sso-callback")
            .issuerUri("ftp://idp.example.com/realms/camunda")
            .build();

    assertThatNoException()
        .isThrownBy(() -> factory.validateWithoutNetwork(Map.of("oidc", oidc), null));
  }

  @Test
  void shouldRejectAMalformedIssuerUriWhenBuildingARegistration() {
    // given the same malformed issuer-uri, now on the building path
    final var oidc =
        OidcConfiguration.builder()
            .clientId("my-client")
            .redirectUri("{baseUrl}/sso-callback")
            .issuerUri("not a URI")
            .build();

    // when / then Spring's own discovery attempt fails on the malformed URI
    assertThatThrownBy(() -> factory.createFromProviderMap(Map.of("oidc", oidc)))
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void shouldAcceptAnIssuerUriWhoseSchemeIsUppercaseWithoutNetwork() {
    // given an issuer-uri whose scheme is spelled in uppercase, which URI syntax allows
    final var oidc =
        OidcConfiguration.builder()
            .clientId("my-client")
            .redirectUri("{baseUrl}/sso-callback")
            .issuerUri("HTTPS://idp.example.com/realms/camunda")
            .build();

    // when / then
    assertThatNoException()
        .isThrownBy(() -> factory.validateWithoutNetwork(Map.of("oidc", oidc), null));
  }

  @ParameterizedTest(name = "{0}")
  @ValueSource(strings = {"0", "65536", "99999"})
  void shouldWarnRatherThanFailOnAnEndpointUrlNamingAPortOutsideTheTcpRangeWithoutNetwork(
      final String port) {
    // given a port no TCP connection can be opened to, which URI syntax still accepts
    final var oidc =
        explicitEndpointsWith(b -> b.jwkSetUri("https://idp.example.com:" + port + "/keys"));

    assertThatNoException()
        .isThrownBy(() -> factory.validateWithoutNetwork(Map.of("oidc", oidc), null));
  }

  @Test
  void shouldAcceptAnEndpointUrlNamingTheHighestPortInTheTcpRangeWithoutNetwork() {
    // given the boundary value, which is usable
    final var oidc = explicitEndpointsWith(b -> b.jwkSetUri("https://idp.example.com:65535/keys"));

    // when / then
    assertThatNoException()
        .isThrownBy(() -> factory.validateWithoutNetwork(Map.of("oidc", oidc), null));
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("providersWithOneMalformedEndpointUrl")
  void shouldWarnRatherThanFailOnAMalformedEndpointUrlWithoutNetwork(
      final String property, final OidcConfiguration oidc) {
    assertThatNoException()
        .isThrownBy(() -> factory.validateWithoutNetwork(Map.of("oidc", oidc), null));
  }

  @Test
  void shouldBuildWithoutLoginRoutesGivenACallbackThisApplicationCouldNotServe() {
    // given a redirect-uri naming no callback path
    final var providers =
        Map.of("oidc", explicitEndpointsWith(b -> b.redirectUri("https://example.com")));

    // when a caller derives no redirection endpoint from it
    // then it is no reason to refuse to start — a login path warns about it too, rather than
    // refusing to start
    assertThatNoException().isThrownBy(() -> factory.createWithoutLoginRoutes(providers));
    assertThatNoException().isThrownBy(() -> factory.createFromProviderMap(providers));
  }

  @Test
  void shouldBuildGivenAnIdTheLoginRouteCouldNotAddress() {
    // given an id usable as a registration key but not as a path segment
    final var providers = Map.of("foo/bar", explicitEndpointsWith(b -> b));

    // when / then it warns, but is no reason to refuse to start, in either mode
    assertThatNoException().isThrownBy(() -> factory.createWithoutLoginRoutes(providers));
    assertThatNoException().isThrownBy(() -> factory.createFromProviderMap(providers));
  }

  @Test
  void shouldRejectABlankIdEvenWithoutLoginRoutes() {
    // given no registration key at all — Spring's own build() still rejects it once the
    // registration is actually built
    final var providers = Map.of(" ", explicitEndpointsWith(b -> b));

    assertThatThrownBy(() -> factory.createWithoutLoginRoutes(providers))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("registrationId");
  }

  @Test
  void shouldBuildWithoutLoginRoutesGivenAMalformedEndpointUrl() {
    // given a value that only warns now — Spring itself never validates a jwk-set-uri's shape
    final var providers = Map.of("oidc", explicitEndpointsWith(b -> b.jwkSetUri("not a URL")));

    assertThatNoException().isThrownBy(() -> factory.createWithoutLoginRoutes(providers));
  }

  @Test
  void shouldBuildGivenAnEndSessionEndpointOnlyLogoutWouldDereference() {
    // given a malformed end-session endpoint, whose only consumer is the webapp logout handler
    final var providers =
        Map.of("oidc", explicitEndpointsWith(b -> b.endSessionEndpointUri("not a URL")));

    // when / then it warns, but is no reason to refuse to start, in either mode
    assertThatNoException().isThrownBy(() -> factory.createWithoutLoginRoutes(providers));
    assertThatNoException().isThrownBy(() -> factory.createFromProviderMap(providers));
  }

  @Test
  void shouldIgnoreAMalformedUserInfoUriOfAProviderThatDisabledUserInfo() {
    // given a stale user-info-uri on a provider whose UserInfo lookup is switched off
    final var oidc = explicitEndpointsWith(b -> b.userInfoUri("not a URL").userInfoEnabled(false));

    // when / then the value the build path discards does not fail a deployment that works today
    assertThatNoException()
        .isThrownBy(() -> factory.validateWithoutNetwork(Map.of("oidc", oidc), null));
  }

  @Test
  void shouldBuildWithoutLoginRoutesGivenUserInfoRequiredWithNoEffect() {
    // given user-info-required=true combined with user-info-enabled=false — inert either way,
    // since FailSoftOidcUserService only ever runs on the browser login chain
    final var providers =
        Map.of("oidc", explicitEndpointsWith(b -> b.userInfoRequired(true).userInfoEnabled(false)));

    // when a caller mounts no login chain, and therefore never constructs a FailSoftOidcUserService
    // then the flag having no effect is no reason to refuse to start, while a login path still
    // rejects it
    assertThatNoException().isThrownBy(() -> factory.createWithoutLoginRoutes(providers));
    assertThatThrownBy(() -> factory.createFromProviderMap(providers))
        .isInstanceOf(IllegalStateException.class)
        .hasMessageContaining("user-info-required")
        .hasMessageContaining("user-info-enabled");
  }

  private static Stream<Arguments> providersWithOneMalformedEndpointUrl() {
    return Stream.of(
        arguments("authorization-uri", explicitEndpointsWith(b -> b.authorizationUri("not a URL"))),
        arguments("token-uri", explicitEndpointsWith(b -> b.tokenUri("not a URL"))),
        arguments("jwk-set-uri", explicitEndpointsWith(b -> b.jwkSetUri("not a URL"))),
        arguments("user-info-uri", explicitEndpointsWith(b -> b.userInfoUri("not a URL"))),
        arguments(
            "end-session-endpoint-uri",
            explicitEndpointsWith(b -> b.endSessionEndpointUri("not a URL"))),
        arguments(
            "additional-jwk-set-uris",
            explicitEndpointsWith(b -> b.additionalJwkSetUris(List.of("not a URL")))));
  }

  @ParameterizedTest(name = "{0}")
  @ValueSource(
      strings = {
        "/physical-tenants/t%2fa/sso-callback",
        "/physical-tenants/t;a/sso-callback",
        "/physical-tenants//sso-callback",
        "/physical-tenants/./sso-callback",
        "/physical-tenants/../sso-callback",
        "/physical-tenants/t%zz/sso-callback"
      })
  void shouldWarnRatherThanFailOnAScopedRedirectPathTheDeploymentCannotServe(
      final String scopedPath) {
    // given a scope whose base path is valid per BasePathSyntax but yields a callback no chain is
    // asked about: a form the default firewall blocks, a non-normalized segment, or no URL at all
    final var oidc = explicitEndpoints("my-client", "https://idp.example.com");

    assertThatNoException()
        .isThrownBy(() -> factory.validateWithoutNetwork(Map.of("oidc", oidc), scopedPath));
  }

  @Test
  void shouldWarnRatherThanFailWhenEncodingTheEndpointAndTheCallbackDisagree() {
    // given a scope whose base path carries an encoded space — one the default firewall allows
    final var scopedPath = "/physical-tenants/t%20a/sso-callback";
    final var firewall = new StrictHttpFirewall();
    final var request = new MockHttpServletRequest("GET", scopedPath);
    assertThatNoException().isThrownBy(() -> firewall.getFirewalledRequest(request));

    // when / then it is still unusable, for the other reason: the endpoint pattern keeps the escape
    // while the expanded callback path decodes it, so the two never match and the IdP would send
    // the browser to a callback the scoped chain's redirection endpoint does not serve — but that
    // only warns now
    final var oidc = explicitEndpoints("my-client", "https://idp.example.com");
    assertThatNoException()
        .isThrownBy(() -> factory.validateWithoutNetwork(Map.of("oidc", oidc), scopedPath));
  }

  @ParameterizedTest
  @ValueSource(
      strings = {"foo?bar", "foo#bar", "foo/bar", "foo bar", "foo%2fbar", "foo;bar", ".", ".."})
  void shouldWarnRatherThanFailOnARegistrationIdThatDoesNotAddressItsOwnLoginRoute(
      final String registrationId) {
    // given a provider under an id that does not survive /oauth2/authorization/<id> as one segment
    final var oidc = explicitEndpointsWith(b -> b);

    assertFactoryWarns(() -> factory.validateWithoutNetwork(Map.of(registrationId, oidc), null))
        .contains("not addressable");
  }

  @Test
  void shouldNotForgeALogLineFromARegistrationIdCarryingControlCharacters() {
    // given a registrationId that fails the addressability check specifically because it carries a
    // CR/LF — the same value that would otherwise let it forge a line in the log this warns to
    final var registrationId = "foo\r\nbar";
    final var oidc = explicitEndpointsWith(b -> b);

    assertFactoryWarns(() -> factory.validateWithoutNetwork(Map.of(registrationId, oidc), null))
        .contains("not addressable")
        .doesNotContain("\r")
        .doesNotContain("\n");
  }

  @ParameterizedTest
  @ValueSource(strings = {"keycloak", "my-idp", "idp_2", "foo.bar", "foo~bar", "foo!bar"})
  void shouldAcceptARegistrationIdThatAddressesItsOwnLoginRoute(final String registrationId) {
    // given a provider under an id that is a single path segment
    final var oidc = explicitEndpointsWith(b -> b);

    // when / then the id is accepted
    assertThatNoException()
        .isThrownBy(() -> factory.validateWithoutNetwork(Map.of(registrationId, oidc), null));
  }

  @Test
  void shouldAcceptARedirectUriTemplatingAServableRegistrationId() {
    // given the same template under an ordinary id
    final var oidc =
        explicitEndpointsWith(b -> b.redirectUri("{baseUrl}/sso-callback/{registrationId}"));

    // when / then the id expands to a callback the deployment can serve
    assertThatNoException()
        .isThrownBy(() -> factory.validateWithoutNetwork(Map.of("keycloak", oidc), null));
  }

  @Test
  void shouldWarnRatherThanFailOnAScopeThatIsASpaceSeparatedListWithoutNetwork() {
    // given the scopes written as one space-separated entry instead of one entry each
    final var oidc = explicitEndpointsWith(b -> b.scope(List.of("openid profile email")));

    assertFactoryWarns(() -> factory.validateWithoutNetwork(Map.of("provider-b", oidc), null))
        .contains("unusable scope");
  }

  @Test
  void shouldNotLogTheRejectionExceptionForAnUnusableScope() {
    // given a scope Spring's own builder would reject with a message that quotes it verbatim —
    // SLF4J prints a trailing Throwable argument via the appender's own stack-trace handling, not
    // through the formatted message text, so a plain content assertion would miss this
    final var oidc = explicitEndpointsWith(b -> b.scope(List.of("open\r\nid")));

    final var appender = captureFactoryLogs();
    try {
      factory.validateWithoutNetwork(Map.of("provider-b", oidc), null);
    } finally {
      releaseFactoryLogs(appender);
    }
    assertThat(appender.list)
        .filteredOn(event -> event.getLevel() == Level.WARN)
        .filteredOn(event -> event.getFormattedMessage().contains("unusable scope"))
        .singleElement()
        .satisfies(event -> assertThat(event.getThrowableProxy()).isNull());
  }

  @Test
  void shouldWarnOnceAboutABlankClientIdAndNotMisreportItAsAnUnusableScope() {
    // given a provider with a usable, single-value scope but no client-id — build() validates
    // registrationId and clientId before scopes, so the scope probe must not use the real
    // (blank) clientId, or it would catch that failure and misreport it as a scope problem
    final var oidc =
        OidcConfiguration.builder()
            .issuerUri("https://idp.example.com/realms/camunda")
            .redirectUri("{baseUrl}/sso-callback")
            .scope(List.of("openid"))
            .build();

    assertFactoryWarns(() -> factory.validateWithoutNetwork(Map.of("oidc", oidc), null))
        .contains("client-id")
        .doesNotContain("scope");
  }

  @Test
  void shouldStartAndBuildAProviderThatConfiguresNoScope() {
    // given a provider whose scope list was unset rather than filled
    final var providers = Map.of("oidc", explicitEndpointsWith(b -> b.scope(null)));

    // when / then ClientRegistration.Builder#scope ignores a null list, so the registration builds
    // with no scope and startup has nothing to reject
    assertThatNoException().isThrownBy(() -> factory.validateWithoutNetwork(providers, null));
    assertThat(factory.createFromProviderMap(providers).getFirst().getScopes()).isEmpty();
  }

  @Test
  void shouldWarnRatherThanFailOnABlankClientAuthenticationMethodWithoutNetwork() {
    // given a provider whose client-authentication-method was blanked out
    final var oidc = explicitEndpointsWith(b -> b.clientAuthenticationMethod(""));

    assertFactoryWarns(() -> factory.validateWithoutNetwork(Map.of("provider-b", oidc), null))
        .contains("client-authentication-method");
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("io.camunda.security.spring.oidc.RedirectUriSamples#unusable")
  void shouldWarnRatherThanFailOnARedirectUriThatIsNotAUsableCallbackUrlWithoutNetwork(
      final String redirectUri) {
    final var oidc = explicitEndpointsWith(b -> b.redirectUri(redirectUri));

    assertThatNoException()
        .isThrownBy(() -> factory.validateWithoutNetwork(Map.of("provider-b", oidc), null));
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource({
    "io.camunda.security.spring.oidc.RedirectUriSamples#unusable",
    "io.camunda.security.spring.oidc.RedirectUriSamples#usable"
  })
  void shouldAgreeWithOidcRedirectionEndpointOnWhenToFallBack(final String redirectUri) {
    // given a redirect-uri, usable or not, built into a registration with the empty context path
    // OidcRedirectionEndpoint#resolve is also given below — a usable sample must never trigger a
    // fallback either, or the registration would silently start using the default in its place
    // with no WARN to explain why
    final var oidc = explicitEndpointsWith(b -> b.redirectUri(redirectUri));

    final var registrationRedirectUri =
        factory.createFromProviderMap(Map.of("provider-b", oidc)).getFirst().getRedirectUri();
    final var chainMountsAtDefault = OidcRedirectionEndpoint.fallsBackToDefault(redirectUri, "");

    // then the registration's redirect_uri falls back exactly when the chain's redirection
    // endpoint does too — never one without the other, or a login loop follows. Compared against
    // the value each side is expected to produce, not a literal-equals check against the default
    // string: a usable sample can happen to already read as "{baseUrl}" + DEFAULT_PATH without
    // ever having fallen back to it, which a literal-equals check alone cannot tell apart.
    final var expectedRedirectUri =
        chainMountsAtDefault ? "{baseUrl}" + OidcRedirectionEndpoint.DEFAULT_PATH : redirectUri;
    assertThat(registrationRedirectUri)
        .as(
            "registration redirect_uri '%s' and chain mount fallback (%s) must agree for '%s'",
            registrationRedirectUri, chainMountsAtDefault, redirectUri)
        .isEqualTo(expectedRedirectUri);
  }

  @Test
  void shouldWarnOnlyOnceAboutAnUnusableRedirectUriWhenBuildingARegistration() {
    // given a redirect-uri that is unusable, on a call that both validates and builds
    final var oidc = explicitEndpointsWith(b -> b.redirectUri("https://example.com"));

    // when the diagnostic fires once, not once from validateWithoutNetwork and again from
    // resolving the value while building
    final var appender = captureFactoryLogs();
    try {
      factory.createFromProviderMap(Map.of("provider-b", oidc));
    } finally {
      releaseFactoryLogs(appender);
    }
    assertThat(appender.list)
        .filteredOn(event -> event.getLevel() == Level.WARN)
        .filteredOn(event -> event.getFormattedMessage().contains("redirect-uri that may not"))
        .hasSize(1);
  }

  @Test
  void shouldNotReWarnOnEachRetryOfAnAlreadyValidatedRegistration() {
    // given a provider block that validateWithoutNetwork would warn about (no client-id)
    final var oidc =
        OidcConfiguration.builder()
            .issuerUri("http://127.0.0.1:1/realms/camunda")
            .redirectUri("{baseUrl}/sso-callback")
            .build();
    final var providers = Map.of("oidc", oidc);
    // when the whole map is validated once, as a caller resolving lazily does at construction
    factory.validateWithoutNetwork(providers, null);

    // then a caller retrying resolution of one already-validated registration (as
    // LazyClientRegistrationRepository, ScopedJwtDecoderFactory and
    // ScopedOidcClaimsProviderFactory do on every attempt) does not warn again
    final var appender = captureFactoryLogs();
    try {
      assertThatThrownBy(
              () ->
                  factory.buildAll(
                      providers, null, ScopedClientRegistrationFactory.LoginRouteChecks.ENFORCED))
          .isInstanceOf(IllegalArgumentException.class);
      assertThatThrownBy(
              () ->
                  factory.buildAll(
                      providers, null, ScopedClientRegistrationFactory.LoginRouteChecks.SKIPPED))
          .isInstanceOf(IllegalArgumentException.class);
    } finally {
      releaseFactoryLogs(appender);
    }
    assertThat(appender.list).filteredOn(event -> event.getLevel() == Level.WARN).isEmpty();
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("io.camunda.security.spring.oidc.RedirectUriSamples#unusable")
  void shouldWarnRatherThanFailOnAFlatRedirectUriTheWebappChainCannotMount(
      final String redirectUri) {
    // given a flat redirect-uri that contributes no registration of its own — no client-id beside
    // it — but still decides where the unscoped chain mounts its redirection endpoint
    assertFactoryWarns(() -> factory.validateRedirectionEndpointSource(redirectUri, "oidc"))
        .contains("redirect-uri");
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("io.camunda.security.spring.oidc.RedirectUriSamples#usable")
  void shouldAcceptAFlatRedirectUriTheWebappChainCanMount(final String redirectUri) {
    // when / then the value the chain mounts its endpoint from names a callback it can serve
    assertThatNoException()
        .isThrownBy(() -> factory.validateRedirectionEndpointSource(redirectUri, "oidc"));
  }

  @Test
  void shouldValidateAFlatRedirectUriWhoseBlockHasNoRegistrationIdOfItsOwn() {
    // given a redirect-only flat block: it moves the mounted endpoint but contributes no
    // registration, so it carries no registration id

    // when / then the template is judged under the default registration id rather than failing on
    // the absent one
    assertThatNoException()
        .isThrownBy(
            () ->
                factory.validateRedirectionEndpointSource(
                    "{baseUrl}/login/oauth2/code/{registrationId}", null));
    assertThatNoException()
        .isThrownBy(() -> factory.validateRedirectionEndpointSource("https://example.com", null));
  }

  @Test
  void shouldAcceptAnUnsetFlatRedirectUri() {
    // when / then the default callback stays in place, which the chain mounts by default too
    assertThatNoException()
        .isThrownBy(
            () -> {
              factory.validateRedirectionEndpointSource(null, "oidc");
              factory.validateRedirectionEndpointSource("  ", "oidc");
            });
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("io.camunda.security.spring.oidc.RedirectUriSamples#usable")
  void shouldAcceptAnAbsoluteOrTemplatedRedirectUriWithoutNetwork(final String redirectUri) {
    final var oidc = explicitEndpointsWith(b -> b.redirectUri(redirectUri));

    // when / then a placeholder is only expanded per request, so it cannot be checked here
    assertThatNoException()
        .isThrownBy(() -> factory.validateWithoutNetwork(Map.of("oidc", oidc), null));
  }

  @ParameterizedTest(name = "{0}")
  @ValueSource(
      strings = {
        "/sso//callback",
        "/sso;callback",
        "/sso%3bcallback",
        "/sso%2fcallback",
        "/sso\\callback",
        "/sso%5ccallback",
        "/sso%25callback",
        "/sso%2ecallback",
        "/sso%00callback",
        "/sso%0acallback",
        "/sso%0dcallback",
        "/sso/./callback",
        "/sso/../callback"
      })
  void shouldPinThatTheDefaultFirewallRejectsTheCallbackPathsValidationRejects(
      final String callbackPath) {
    // given Spring Security's default firewall, the one a chain is wrapped in
    final var firewall = new StrictHttpFirewall();
    final var request = new MockHttpServletRequest("GET", callbackPath);

    // when / then the callback never reaches a chain, so rejecting the redirect-uri that produces
    // it at startup is not a rule of ours to keep current
    assertThatThrownBy(() -> firewall.getFirewalledRequest(request))
        .isInstanceOf(RequestRejectedException.class);
  }

  @ParameterizedTest(name = "{0}")
  @ValueSource(
      strings = {"/sso-callback", "/login/oauth2/code/oidc", "/orchestration/sso-callback"})
  void shouldPinThatTheDefaultFirewallPassesTheCallbackPathsValidationAccepts(
      final String callbackPath) {
    // given the same firewall and a callback an accepted redirect-uri expands to
    final var firewall = new StrictHttpFirewall();
    final var request = new MockHttpServletRequest("GET", callbackPath);

    // when / then accepting the value does not promise a shape the firewall blocks
    assertThatNoException().isThrownBy(() -> firewall.getFirewalledRequest(request));
  }

  @Test
  void shouldWarnRatherThanFailOnARedirectUriThatIsTheDeploymentContextPathWithoutNetwork() {
    // given a deployment under a context path, and a redirect-uri pointing at its root
    final var contextPathFactory = new ScopedClientRegistrationFactory("/orchestration");
    final var oidc = explicitEndpointsWith(b -> b.redirectUri("https://example.com/orchestration"));

    // when / then the redirection endpoint would strip the whole path away and listen at the
    // default callback instead, while the IdP redirects the browser to the context root — but that
    // only warns now
    assertThatNoException()
        .isThrownBy(() -> contextPathFactory.validateWithoutNetwork(Map.of("oidc", oidc), null));
  }

  @Test
  void shouldNormalizeATrailingSlashOnTheDeploymentContextPath() {
    // given a context path configured with a trailing slash, as the servlet never reports it
    final var contextPathFactory = new ScopedClientRegistrationFactory("/orchestration/");
    final var usable = explicitEndpointsWith(b -> b.redirectUri("{baseUrl}/sso-callback"));
    final var contextRoot =
        explicitEndpointsWith(b -> b.redirectUri("https://example.com/orchestration"));

    // when / then the slash does not make a usable template expand to an empty path segment, and
    // the context root is still rejected
    assertThatNoException()
        .isThrownBy(() -> contextPathFactory.validateWithoutNetwork(Map.of("oidc", usable), null));
    assertThatNoException()
        .isThrownBy(
            () -> contextPathFactory.validateWithoutNetwork(Map.of("oidc", contextRoot), null));
  }

  @Test
  void shouldAcceptARedirectUriRepeatingTheContextPathBehindAPlaceholder() {
    // given a deployment under a context path and a {baseUrl} template whose own path repeats that
    // segment, so the IdP is handed /orchestration/orchestration/sso-callback — {baseUrl} expands
    // from request.getContextPath(), so the repeated segment is part of the callback
    final var contextPathFactory = new ScopedClientRegistrationFactory("/orchestration");
    final var oidc =
        explicitEndpointsWith(b -> b.redirectUri("{baseUrl}/orchestration/sso-callback"));

    // when / then the endpoint derived from the value matches that callback, so the value is not
    // refused for a context path the placeholder had already accounted for
    assertThatNoException()
        .isThrownBy(() -> contextPathFactory.validateWithoutNetwork(Map.of("oidc", oidc), null));
  }

  @Test
  void shouldAcceptARedirectUriUnderTheDeploymentContextPathWithoutNetwork() {
    // given a deployment under a context path, and a callback below it
    final var contextPathFactory = new ScopedClientRegistrationFactory("/orchestration");
    final var oidc =
        explicitEndpointsWith(b -> b.redirectUri("https://example.com/orchestration/sso-callback"));

    // when / then
    assertThatNoException()
        .isThrownBy(() -> contextPathFactory.validateWithoutNetwork(Map.of("oidc", oidc), null));
  }

  /**
   * Pins what the factory's sample request shapes stand in for against Spring's own resolver: a
   * renamed variable, a changed expansion or {@code basePort}/{@code basePath} losing their own
   * {@code :} and {@code /} fails here, instead of turning a working redirect-uri into a startup
   * failure or letting a broken one through.
   */
  @Test
  void shouldExpandRedirectUriPlaceholdersTheWaySpringsResolverDoes() {
    // given a request on a non-default port under a context path, and one without either
    final var contextPathRequest = authorizationRequestTo("https", "host", 8443, "/context");
    final var rootRequest = authorizationRequestTo("https", "host", 443, "");

    // when Spring expands templates naming every variable the factory supplies values for
    final var placeholders =
        "{baseScheme}://{baseHost}{basePort}{basePath}/{action}/{registrationId}";

    // then
    assertThat(expandWithSpring(placeholders, contextPathRequest))
        .isEqualTo("https://host:8443/context/login/registration");
    assertThat(expandWithSpring("{baseUrl}/sso-callback", contextPathRequest))
        .isEqualTo("https://host:8443/context/sso-callback");
    assertThat(expandWithSpring(placeholders, rootRequest))
        .isEqualTo("https://host/login/registration");
    assertThat(expandWithSpring("{baseUrl}/sso-callback", rootRequest))
        .isEqualTo("https://host/sso-callback");
  }

  @Test
  void shouldFailSpringsResolverOnAPlaceholderItDoesNotExpand() {
    // given
    final var request = authorizationRequestTo("https", "host", 443, "");

    // when / then rejecting an unknown placeholder at startup matches what the resolver would do
    // with it on the first login request
    assertThatThrownBy(() -> expandWithSpring("{typo}/sso-callback", request))
        .isInstanceOf(IllegalArgumentException.class);
  }

  // ---------------------------------------------------------------------------
  // Helpers
  // ---------------------------------------------------------------------------

  private static MockHttpServletRequest authorizationRequestTo(
      final String scheme, final String host, final int port, final String contextPath) {
    final var request =
        new MockHttpServletRequest("GET", contextPath + "/oauth2/authorization/registration");
    request.setScheme(scheme);
    request.setServerName(host);
    request.setServerPort(port);
    request.setContextPath(contextPath);
    return request;
  }

  /** Expands a redirect-uri template the way a login request would, using Spring's own resolver. */
  private static String expandWithSpring(
      final String redirectUri, final HttpServletRequest request) {
    final var registration =
        ClientRegistration.withRegistrationId("registration")
            .clientId("my-client")
            .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
            .authorizationUri("https://idp.example.com/auth")
            .tokenUri("https://idp.example.com/token")
            .redirectUri(redirectUri)
            .build();
    final var resolver =
        new DefaultOAuth2AuthorizationRequestResolver(
            new InMemoryClientRegistrationRepository(registration), "/oauth2/authorization");
    return resolver.resolve(request).getRedirectUri();
  }

  /**
   * Creates an {@link OidcConfiguration} with explicit endpoints, letting the caller replace one of
   * them.
   */
  // post-logout-redirect-uri (ADR-0026)
  //
  // Validated here, with every other OIDC provider-block check, rather than where the value is
  // consumed. ScopedWebappSecurityChainBuilder only composes an already-valid value against its
  // chain.

  private void validatePostLogoutRedirectUri(final String configured) {
    factory.validateWithoutNetwork(
        Map.of("oidc", explicitEndpointsWith(b -> b.postLogoutRedirectUri(configured))), null);
  }

  /**
   * Runs the same validation as before, but the value is no longer rejected by an exception — it is
   * logged. Captures the warning and returns an assertion on its message, so every existing
   * caller's {@code .hasMessageContaining(...)} chain still reads the same way.
   */
  private org.assertj.core.api.AbstractStringAssert<?> assertPostLogoutRedirectUriRejected(
      final String configured) {
    final var appender = captureFactoryLogs();
    try {
      validatePostLogoutRedirectUri(configured);
    } finally {
      releaseFactoryLogs(appender);
    }
    return assertThat(appender.list)
        .filteredOn(event -> event.getLevel() == Level.WARN)
        .singleElement()
        .extracting(ILoggingEvent::getFormattedMessage)
        .asInstanceOf(org.assertj.core.api.InstanceOfAssertFactories.STRING)
        .contains("post-logout-redirect-uri");
  }

  /**
   * Runs {@code action}, captures every {@code WARN} the factory's logger emits meanwhile, and
   * returns an assertion on their combined formatted messages. Lets a test prove the diagnostic
   * itself fires, not just that no exception is thrown.
   */
  private org.assertj.core.api.AbstractStringAssert<?> assertFactoryWarns(final Runnable action) {
    final var appender = captureFactoryLogs();
    try {
      action.run();
    } finally {
      releaseFactoryLogs(appender);
    }
    return assertThat(appender.list)
        .filteredOn(event -> event.getLevel() == Level.WARN)
        .isNotEmpty()
        .extracting(ILoggingEvent::getFormattedMessage)
        .asInstanceOf(InstanceOfAssertFactories.LIST)
        .asString();
  }

  private static ListAppender<ILoggingEvent> captureFactoryLogs() {
    final var appender = new ListAppender<ILoggingEvent>();
    appender.start();
    ((Logger) LoggerFactory.getLogger(ScopedClientRegistrationFactory.class)).addAppender(appender);
    return appender;
  }

  private static void releaseFactoryLogs(final ListAppender<ILoggingEvent> appender) {
    ((Logger) LoggerFactory.getLogger(ScopedClientRegistrationFactory.class))
        .detachAppender(appender);
    appender.stop();
  }

  @Test
  void shouldAcceptAnUnsetPostLogoutRedirectUri() {
    assertThatNoException().isThrownBy(() -> validatePostLogoutRedirectUri(null));
  }

  /**
   * {@code {basePort}} carries its own {@code ':'}, so {@code {baseHost}{basePort}} is the
   * canonical way to write a host with an optional port — rejecting it would fail a working
   * deployment at startup, which is worse than the false accepts this validation exists to stop.
   */
  @ValueSource(
      strings = {
        "/goodbye",
        "{baseUrl}/post-logout",
        "https://accounts.example.com/logged-out",
        "{baseScheme}://{baseHost}/logged-out",
        "{baseScheme}://accounts.example.com/logged-out",
        "https://{baseHost}{basePort}/logged-out",
        "https://{baseHost}:8080/logged-out",
        "https://accounts.example.com:8443/logged-out",
        "{baseUrl}",
        // {basePath} brings its own '/' and {basePort} its own ':', so both may trail the host
        // without ending the authority — rejecting these would fail a context-path deployment.
        "https://{baseHost}{basePort}{basePath}/logged-out",
        "https://accounts.example.com{basePath}/logged-out",
        "{baseScheme}://{baseHost}{basePort}{basePath}/logged-out"
      })
  @ParameterizedTest
  void shouldAcceptAUsablePostLogoutRedirectUri(final String configured) {
    assertThatNoException().isThrownBy(() -> validatePostLogoutRedirectUri(configured));
  }

  /**
   * A {@code "://"} anywhere in the string is not a scheme. {@code
   * {basePath}https://accounts.example.com/logout} contains one, uses only supported placeholders,
   * and expands to {@code /prefix...https://...} — still relative.
   */
  @Test
  void shouldRejectAPostLogoutRedirectUriWhoseSchemeIsNotAtTheStart() {
    assertPostLogoutRedirectUriRejected("{basePath}https://accounts.example.com/logout")
        .contains("must be an absolute URL");
  }

  /** A placeholder in the port position expands to something no socket can use. */
  @Test
  void shouldRejectAPostLogoutRedirectUriWithAPlaceholderInThePortPosition() {
    assertPostLogoutRedirectUriRejected("https://accounts.example.com:{registrationId}/logout")
        .contains("must be an absolute URL");
  }

  /** A literal port still has to be a port, matching what the other endpoint URLs enforce. */
  @Test
  void shouldRejectAPostLogoutRedirectUriWithAPortOutsideTheTcpRange() {
    assertPostLogoutRedirectUriRejected("https://accounts.example.com:99999/logout")
        .contains("port");
  }

  /**
   * A templated host does not excuse the port beside it. The structural check can only see that the
   * port is digits; expanding the value is what shows the number is out of range.
   */
  @Test
  void shouldRejectAPostLogoutRedirectUriWithATemplatedHostAndAnOutOfRangePort() {
    assertPostLogoutRedirectUriRejected("https://{baseHost}:99999/logout")
        .contains("must expand to an absolute http(s) URL");
  }

  /**
   * {@code basePort} brings its own {@code ':'}, so a literal one before it doubles up — {@code
   * https://accounts.example.com::8443/…} on a non-default port.
   *
   * <p>Caught by the authority rule rather than by expansion: peeling a trailing {@code {basePort}}
   * is what lets it legitimately follow a host, and the colon left behind is the giveaway that the
   * value supplied one too.
   */
  @Test
  void shouldRejectAPostLogoutRedirectUriWithALiteralColonBeforeBasePort() {
    assertPostLogoutRedirectUriRejected("https://accounts.example.com:{basePort}/logged-out")
        .contains("must be an absolute URL");
  }

  /**
   * {@code {baseUrl}} already carries scheme, host, port and context path, so anything but a path
   * after it duplicates a component — {@code https://host:8443:8080/logout} on a non-default port.
   * Expansion alone cannot catch this: on a default-port request the result still parses.
   */
  @Test
  void shouldRejectAPostLogoutRedirectUriThatAddsAPortAfterBaseUrl() {
    assertPostLogoutRedirectUriRejected("{baseUrl}:8080/logout")
        .contains("must continue with a path after {baseUrl}");
  }

  /**
   * The path form faces the same expansion check as the rest. It returns early from the
   * absolute-URL rules, which do not apply to it, and used to return from the method with it — so a
   * malformed escape reached Spring, prefixed with {@code {baseUrl}}, and failed at logout.
   */
  @ValueSource(strings = {"/goodbye/%zz", "/goodbye/{basePath}%zz"})
  @ParameterizedTest
  void shouldRejectAPostLogoutRedirectPathThatCannotExpand(final String configured) {
    assertPostLogoutRedirectUriRejected(configured)
        .contains("must expand to an absolute http(s) URL");
  }

  /**
   * Surrounding whitespace is trimmed before anything else looks at the value, and the trimmed
   * value is what both this check and the chain composition use — so an edge newline from a YAML
   * block scalar is hygiene, not a rejected control character. One in the middle is a different
   * matter.
   */
  @Test
  void shouldTrimSurroundingWhitespaceRatherThanRejectIt() {
    assertThatNoException()
        .isThrownBy(() -> validatePostLogoutRedirectUri("\n  https://accounts.example.com/x  \n"));
  }

  /**
   * A literal path is checked even when a placeholder sits further along it. Parsing only the
   * authority in that case would let a malformed escape through to logout.
   */
  @Test
  void shouldRejectAPostLogoutRedirectUriWithAMalformedEscapeInALiteralPath() {
    assertPostLogoutRedirectUriRejected("https://accounts.example.com/%zz/{basePath}")
        .contains("must expand to an absolute http(s) URL");
  }

  /**
   * A placeholder in the path must not excuse a malformed literal host. Skipping the parse for any
   * templated value was too coarse: the host here is literal, and wrong.
   */
  @ValueSource(
      strings = {"https://ex ample.com/{basePath}", "{baseScheme}://ex ample.com/logged-out"})
  @ParameterizedTest
  void shouldRejectAPostLogoutRedirectUriWithALiteralHostThatCannotParse(final String configured) {
    assertPostLogoutRedirectUriRejected(configured).contains("is not a valid URI");
  }

  /**
   * A relative value, whatever placeholders it uses. RP-Initiated Logout requires {@code
   * post_logout_redirect_uri} to be absolute, so the OP rejects the logout rather than the
   * deployment failing to start.
   *
   * <p>{@code https://{basePath}/goodbye} is the one worth spelling out: it carries a scheme and
   * every placeholder in it is supported, so only the host-position rule catches it — Spring
   * expands it to {@code https:///goodbye}.
   */
  @ValueSource(
      strings = {
        "goodbye",
        "{basePath}/goodbye",
        "{baseHost}/logged-out",
        "{registrationId}/goodbye",
        "https://{basePath}/goodbye",
        "https://{registrationId}/goodbye",
        "https://",
        "file:///logged-out"
      })
  @ParameterizedTest
  void shouldRejectAPostLogoutRedirectUriThatIsNotAbsolute(final String configured) {
    assertPostLogoutRedirectUriRejected(configured).contains("must be an absolute URL");
  }

  /**
   * Spring expands the template with a fixed variable map, so an unsupported name throws from
   * inside {@code buildAndExpand} on the logout request itself — a 500 on the one request a user
   * cannot usefully retry.
   */
  /**
   * Every property routed through {@code warnIfNotAbsoluteHttpUrl} quotes the value it rejects, so
   * a scheme-less one must be redacted there too — not only for post-logout.
   */
  @Test
  void shouldRedactCredentialsFromASchemelessEndpointUrlWarning() {
    final var appender = captureFactoryLogs();
    try {
      factory.validateWithoutNetwork(
          Map.of(
              "oidc",
              OidcConfiguration.builder()
                  .clientId("my-client")
                  .redirectUri("{baseUrl}/sso-callback")
                  .issuerUri("user:secret@idp.example.com/realm")
                  .build()),
          null);
    } finally {
      releaseFactoryLogs(appender);
    }
    assertThat(appender.list)
        .filteredOn(event -> event.getLevel() == Level.WARN)
        .anySatisfy(
            event -> {
              final var message = event.getFormattedMessage();
              assertThat(message).doesNotContain("secret").contains("idp.example.com");
            });
  }

  @Test
  void shouldRejectAPostLogoutRedirectUriWithAnUnsupportedTemplateVariable() {
    assertPostLogoutRedirectUriRejected("{baseUrl}/{tenantId}")
        .contains("unsupported template variable {tenantId}");
  }

  /**
   * The variable name reaches the message before the value is redacted, so a name that is not a
   * plausible identifier is reported generically rather than echoed — otherwise anything can be
   * written between the braces to get it into the log verbatim.
   */
  @Test
  void shouldNotEchoAnUnsupportedTemplateVariableThatCarriesCredentials() {
    assertPostLogoutRedirectUriRejected("{baseUrl}/{https://user:secret@host}")
        .doesNotContain("secret")
        .contains("an unsupported template variable")
        .contains("supported variables are");
  }

  /**
   * An unclosed brace is invisible to a closed-pair check, and {@code UriComponentsBuilder} does
   * not reject it either — it expands to a literal and ships to the IdP as-is.
   */
  @ValueSource(strings = {"{baseUrl}{tenantId", "{baseUrl"})
  @ParameterizedTest
  void shouldRejectAPostLogoutRedirectUriWithAnUnclosedBrace(final String configured) {
    assertPostLogoutRedirectUriRejected(configured).contains("unclosed '{'");
  }

  @Test
  void shouldRejectAPostLogoutRedirectUriWithAnUnmatchedClosingBrace() {
    assertPostLogoutRedirectUriRejected("https://accounts.example.com/a}")
        .contains("unmatched '}'");
  }

  /** A literal host reaches the URI parse, which is what catches a host that cannot be parsed. */
  @Test
  void shouldRejectAPostLogoutRedirectUriWithAnUnparseableHost() {
    assertPostLogoutRedirectUriRejected("https://ex ample.com/logout")
        .contains("is not a valid URI");
  }

  /** RP-Initiated Logout 1.0 §2 gives the parameter no fragment, for any of the accepted forms. */
  @ValueSource(strings = {"https://accounts.example.com/logged-out#section", "/goodbye#section"})
  @ParameterizedTest
  void shouldRejectAPostLogoutRedirectUriWithAFragment(final String configured) {
    assertPostLogoutRedirectUriRejected(configured).contains("must not contain");
  }

  /**
   * CR and LF would forge a line in the log this very message lands in; the other control
   * characters are simply unusable. Both are rejected by the same check.
   */
  @ValueSource(strings = {"https://accounts.example.com/x\r\nSet-Cookie: a=b", "/good\tbye"})
  @ParameterizedTest
  void shouldRejectAPostLogoutRedirectUriWithControlCharacters(final String configured) {
    assertPostLogoutRedirectUriRejected(configured).contains("must not contain control characters");
  }

  /** And the message that reports one must not carry the control characters either. */
  @Test
  void shouldEscapeControlCharactersInTheRejectionMessage() {
    assertPostLogoutRedirectUriRejected("https://accounts.example.com/x\r\nINFO forged")
        .doesNotContain("\r")
        .doesNotContain("\n");
  }

  /**
   * The value is validated even when the redirect is switched off, so a typo surfaces at startup
   * rather than lying dormant until someone flips the flag back on.
   */
  @Test
  void shouldWarnOnAnUnusablePostLogoutRedirectUriEvenWhenTheRedirectIsDisabled() {
    final var appender = captureFactoryLogs();
    try {
      factory.validateWithoutNetwork(
          Map.of(
              "oidc",
              explicitEndpointsWith(
                  b ->
                      b.postLogoutRedirectUri("{tenantId}/goodbye")
                          .postLogoutRedirectEnabled(false))),
          null);
    } finally {
      releaseFactoryLogs(appender);
    }
    assertThat(appender.list)
        .filteredOn(event -> event.getLevel() == Level.WARN)
        .anySatisfy(
            event ->
                assertThat(event.getFormattedMessage())
                    .contains("unsupported template variable {tenantId}"));
  }

  /**
   * A rejected value reaches a startup exception that lands in application logs, so its credentials
   * and query must not travel with it. The host and path survive, which is what locates the typo.
   */
  @Test
  void shouldRedactCredentialsAndQueryFromARejectedPostLogoutRedirectUri() {
    assertPostLogoutRedirectUriRejected("https://user:secret@accounts.example.com/{tenantId}?t=abc")
        .doesNotContain("secret")
        .doesNotContain("t=abc")
        .contains("accounts.example.com");
  }

  // ---------------------------------------------------------------------------
  // client type (ADR-0042)
  // ---------------------------------------------------------------------------

  @Test
  void shouldTreatAProviderWithoutATypeAsConfidential() {
    final var oidc = explicitEndpoints("my-client", "https://idp.example.com");

    assertThat(ScopedClientRegistrationFactory.clientType(oidc)).isEqualTo("confidential");
    assertThat(ScopedClientRegistrationFactory.clientTypeVerdict(oidc))
        .isEqualTo(ScopedClientRegistrationFactory.ClientTypeVerdict.USABLE);
    assertThat(factory.createFromProviderMap(Map.of("myid", oidc)))
        .singleElement()
        .extracting(ClientRegistration::getClientAuthenticationMethod)
        .isEqualTo(ClientAuthenticationMethod.CLIENT_SECRET_BASIC);
  }

  @ParameterizedTest
  @ValueSource(strings = {"public", "PUBLIC", " Public "})
  void shouldReadTheTypeCaseInsensitively(final String configured) {
    final var oidc = explicitEndpointsWith(b -> b.type(configured));

    assertThat(ScopedClientRegistrationFactory.clientType(oidc)).isEqualTo("public");
    assertThat(ScopedClientRegistrationFactory.clientTypeVerdict(oidc))
        .isEqualTo(ScopedClientRegistrationFactory.ClientTypeVerdict.USABLE);
  }

  @Test
  void shouldDefaultAPublicClientToClientAuthenticationMethodNone() {
    final var oidc = explicitEndpointsWith(b -> b.type("public"));

    assertThat(ScopedClientRegistrationFactory.effectiveClientAuthenticationMethod(oidc))
        .isEqualTo("none");
    assertThat(factory.createFromProviderMap(Map.of("myid", oidc)))
        .singleElement()
        .extracting(ClientRegistration::getClientAuthenticationMethod)
        .isEqualTo(ClientAuthenticationMethod.NONE);
  }

  @Test
  void shouldAcceptAPublicClientThatSpellsOutNone() {
    final var oidc =
        explicitEndpointsWith(b -> b.type("public").clientAuthenticationMethod("none"));

    assertThat(ScopedClientRegistrationFactory.clientTypeVerdict(oidc))
        .isEqualTo(ScopedClientRegistrationFactory.ClientTypeVerdict.USABLE);
    assertThat(factory.createFromProviderMap(Map.of("myid", oidc)))
        .singleElement()
        .extracting(ClientRegistration::getClientAuthenticationMethod)
        .isEqualTo(ClientAuthenticationMethod.NONE);
  }

  /** `resource` stays optional for every type, so a public client without one is usable. */
  @Test
  void shouldAcceptAPublicClientWithoutAResource() {
    final var oidc = explicitEndpointsWith(b -> b.type("public"));

    assertThat(oidc.getResource()).isNull();
    assertThat(ScopedClientRegistrationFactory.clientTypeVerdict(oidc))
        .isEqualTo(ScopedClientRegistrationFactory.ClientTypeVerdict.USABLE);
  }

  /**
   * `hybrid` is validated exactly as `confidential`, and CSL has never checked that a confidential
   * client has a secret — so neither gets a warning for the absence of one.
   */
  @Test
  void shouldTreatAHybridClientWithoutASecretLikeAConfidentialOne() {
    final var hybrid = explicitEndpointsWith(b -> b.type("hybrid"));
    final var confidential = explicitEndpointsWith(b -> b.type("confidential"));

    for (final var oidc : List.of(hybrid, confidential)) {
      assertThat(oidc.getClientSecret()).isNull();
      assertThat(ScopedClientRegistrationFactory.clientTypeVerdict(oidc))
          .isEqualTo(ScopedClientRegistrationFactory.ClientTypeVerdict.USABLE);
      assertThat(factory.createFromProviderMap(Map.of("myid", oidc)))
          .singleElement()
          .extracting(ClientRegistration::getClientAuthenticationMethod)
          .isEqualTo(ClientAuthenticationMethod.CLIENT_SECRET_BASIC);
    }
  }

  @Test
  void shouldBuildAHybridClientWithASecretAsAConfidentialOne() {
    final var oidc = explicitEndpointsWith(b -> b.type("hybrid").clientSecret("s3cret"));

    assertThat(ScopedClientRegistrationFactory.clientTypeVerdict(oidc))
        .isEqualTo(ScopedClientRegistrationFactory.ClientTypeVerdict.USABLE);
    assertThat(factory.createFromProviderMap(Map.of("myid", oidc)))
        .singleElement()
        .satisfies(
            reg -> {
              assertThat(reg.getClientSecret()).isEqualTo("s3cret");
              assertThat(reg.getClientAuthenticationMethod())
                  .isEqualTo(ClientAuthenticationMethod.CLIENT_SECRET_BASIC);
            });
  }

  /** A property CSL does not read is allowed for every type, `grant-type` among them. */
  @Test
  void shouldAcceptAPublicClientThatSetsAnInertProperty() {
    final var oidc = explicitEndpointsWith(b -> b.type("public").grantType("authorization_code"));

    assertThat(ScopedClientRegistrationFactory.clientTypeVerdict(oidc))
        .isEqualTo(ScopedClientRegistrationFactory.ClientTypeVerdict.USABLE);
  }

  /**
   * The registration of a public client carries no credential at all: Spring stores an unset
   * `client-secret` as the empty string, and `none` tells its token response client to send no
   * client authentication.
   */
  @Test
  void shouldBuildAPublicClientWithoutAClientSecret() {
    final var oidc = explicitEndpointsWith(b -> b.type("public"));

    assertThat(factory.createFromProviderMap(Map.of("myid", oidc)))
        .singleElement()
        .satisfies(
            reg -> {
              assertThat(reg.getClientSecret()).isEmpty();
              assertThat(reg.getClientAuthenticationMethod())
                  .isEqualTo(ClientAuthenticationMethod.NONE);
            });
  }

  /** Each provider of a deployment follows its own type, so the two can sit side by side. */
  @Test
  void shouldBuildAPublicAndAConfidentialProviderSideBySide() {
    final Map<String, OidcConfiguration> providers = new LinkedHashMap<>();
    providers.put("public-idp", explicitEndpointsWith(b -> b.type("public")));
    providers.put(
        "confidential-idp",
        explicitEndpointsWith(b -> b.type("confidential").clientSecret("s3cret")));

    final var registrations = factory.createFromProviderMap(providers);

    assertThat(registrations)
        .satisfiesExactly(
            publicClient -> {
              assertThat(publicClient.getRegistrationId()).isEqualTo("public-idp");
              assertThat(publicClient.getClientAuthenticationMethod())
                  .isEqualTo(ClientAuthenticationMethod.NONE);
              assertThat(publicClient.getClientSecret()).isEmpty();
            },
            confidentialClient -> {
              assertThat(confidentialClient.getRegistrationId()).isEqualTo("confidential-idp");
              assertThat(confidentialClient.getClientAuthenticationMethod())
                  .isEqualTo(ClientAuthenticationMethod.CLIENT_SECRET_BASIC);
              assertThat(confidentialClient.getClientSecret()).isEqualTo("s3cret");
            });
  }

  @MethodSource("contradictoryClientTypes")
  @ParameterizedTest(name = "{0}")
  void shouldWarnAboutAndDropAContradictoryClientType(
      final String description,
      final OidcConfiguration oidc,
      final ScopedClientRegistrationFactory.ClientTypeVerdict expectedVerdict,
      final String expectedProperty) {
    // the verdict the filter reads
    assertThat(ScopedClientRegistrationFactory.clientTypeVerdict(oidc))
        .as(description)
        .isEqualTo(expectedVerdict);

    // the warning names the provider and the property
    assertFactoryWarns(() -> factory.validateWithoutNetwork(Map.of("myid", oidc), null))
        .contains("myid")
        .contains(expectedProperty);

    // and the registration is not built at all
    assertThat(factory.createFromProviderMap(Map.of("myid", oidc))).isEmpty();
    assertThat(ScopedClientRegistrationFactory.withoutUnusableRegistrations(Map.of("myid", oidc)))
        .isEmpty();
  }

  static Stream<Arguments> contradictoryClientTypes() {
    return Stream.of(
        arguments(
            "public with a client secret",
            explicitEndpointsWith(b -> b.type("public").clientSecret("s3cret")),
            ScopedClientRegistrationFactory.ClientTypeVerdict.PUBLIC_WITH_CLIENT_SECRET,
            "client-secret"),
        arguments(
            "public with client_secret_basic",
            explicitEndpointsWith(
                b -> b.type("public").clientAuthenticationMethod("client_secret_basic")),
            ScopedClientRegistrationFactory.ClientTypeVerdict.PUBLIC_WITH_CLIENT_AUTHENTICATION,
            "client-authentication-method"),
        arguments(
            // the value reaches Spring unchanged, so NONE is not none
            "public with NONE in the wrong case",
            explicitEndpointsWith(b -> b.type("public").clientAuthenticationMethod("NONE")),
            ScopedClientRegistrationFactory.ClientTypeVerdict.PUBLIC_WITH_CLIENT_AUTHENTICATION,
            "client-authentication-method"),
        arguments(
            "public with assertion key material",
            explicitEndpointsWith(b -> b.type("public").assertionConfiguration(withKeystore())),
            ScopedClientRegistrationFactory.ClientTypeVerdict.PUBLIC_WITH_ASSERTION_KEY,
            "assertion.keystore"),
        arguments(
            "confidential with none",
            explicitEndpointsWith(b -> b.type("confidential").clientAuthenticationMethod("none")),
            ScopedClientRegistrationFactory.ClientTypeVerdict.SECRET_BASED_TYPE_WITH_NONE,
            "type"),
        arguments(
            "an unset type with none",
            explicitEndpointsWith(b -> b.clientAuthenticationMethod("none")),
            ScopedClientRegistrationFactory.ClientTypeVerdict.SECRET_BASED_TYPE_WITH_NONE,
            "type"),
        arguments(
            "hybrid with none",
            explicitEndpointsWith(b -> b.type("hybrid").clientAuthenticationMethod("none")),
            ScopedClientRegistrationFactory.ClientTypeVerdict.SECRET_BASED_TYPE_WITH_NONE,
            "type"),
        arguments(
            "an unknown type",
            explicitEndpointsWith(b -> b.type("semi-public")),
            ScopedClientRegistrationFactory.ClientTypeVerdict.UNKNOWN_TYPE,
            "type"));
  }

  /**
   * A rejected provider costs nobody else: the valid one beside it still builds, and the
   * application still starts (ADR-0029).
   */
  @Test
  void shouldKeepAValidProviderBesideARejectedOne() {
    final Map<String, OidcConfiguration> providers = new LinkedHashMap<>();
    providers.put("good", explicitEndpoints("client1", "https://idp1.example.com"));
    providers.put("bad", explicitEndpointsWith(b -> b.type("public").clientSecret("s3cret")));

    assertThat(factory.createFromProviderMap(providers))
        .singleElement()
        .extracting(ClientRegistration::getRegistrationId)
        .isEqualTo("good");
    assertThat(ScopedClientRegistrationFactory.withoutUnusableRegistrations(providers))
        .containsOnlyKeys("good");
  }

  /**
   * Decision 1: a literal Spring accepts but CSL does not list is warned about and still used —
   * `client_secret_post` works end to end in Spring, and rejecting it would stop a deployment that
   * works today.
   */
  @Test
  void shouldWarnAboutButStillUseAnUnsupportedClientAuthenticationMethod() {
    final var oidc = explicitEndpointsWith(b -> b.clientAuthenticationMethod("client_secret_post"));

    assertFactoryWarns(() -> factory.validateWithoutNetwork(Map.of("myid", oidc), null))
        .contains("myid")
        .contains("client_secret_post")
        .contains("does not support");

    assertThat(factory.createFromProviderMap(Map.of("myid", oidc)))
        .singleElement()
        .extracting(ClientRegistration::getClientAuthenticationMethod)
        .isEqualTo(ClientAuthenticationMethod.CLIENT_SECRET_POST);
  }

  @ParameterizedTest
  @ValueSource(strings = {"client_secret_basic", "private_key_jwt", "none"})
  void shouldNotWarnAboutASupportedClientAuthenticationMethod(final String method) {
    final var type = "none".equals(method) ? "public" : "confidential";
    final var oidc = explicitEndpointsWith(b -> b.type(type).clientAuthenticationMethod(method));

    final var appender = captureFactoryLogs();
    try {
      factory.validateWithoutNetwork(Map.of("myid", oidc), null);
    } finally {
      releaseFactoryLogs(appender);
    }

    assertThat(appender.list).noneMatch(event -> event.getLevel() == Level.WARN);
  }

  private static AssertionConfiguration withKeystore() {
    final var keystore = new KeystoreConfiguration();
    keystore.setPath("/etc/csl/keystore.p12");
    keystore.setKeyAlias("csl");
    keystore.setKeyPassword("changeit");
    final var assertion = new AssertionConfiguration();
    assertion.setKeystore(keystore);
    return assertion;
  }

  private static OidcConfiguration explicitEndpointsWith(
      final UnaryOperator<OidcConfiguration.Builder> override) {
    return override
        .apply(
            OidcConfiguration.builder()
                .clientId("my-client")
                .redirectUri("{baseUrl}/sso-callback")
                .authorizationUri("https://idp.example.com/auth")
                .tokenUri("https://idp.example.com/token")
                .jwkSetUri("https://idp.example.com/jwks"))
        .build();
  }

  /** Creates an {@link OidcConfiguration} with explicit endpoints — no issuer-uri discovery. */
  private static OidcConfiguration explicitEndpoints(final String clientId, final String base) {
    return OidcConfiguration.builder()
        .clientId(clientId)
        .redirectUri("{baseUrl}/login/oauth2/code/{registrationId}")
        .authorizationUri(base + "/auth")
        .tokenUri(base + "/token")
        .jwkSetUri(base + "/jwks")
        .build();
  }
}
