/*
 * Copyright Camunda Services GmbH and/or licensed to Camunda Services GmbH under
 * one or more contributor license agreements. See the NOTICE file distributed
 * with this work for additional information regarding copyright ownership.
 * Licensed under the Camunda License 1.0. You may not use this file
 * except in compliance with the Camunda License 1.0.
 */
package io.camunda.security.api.model.config.oidc;

import static io.camunda.security.api.model.config.oidc.OidcConfiguration.CLIENT_AUTHENTICATION_METHOD_CLIENT_SECRET_BASIC;
import static io.camunda.security.api.model.config.oidc.OidcConfiguration.CLIENT_AUTHENTICATION_METHOD_NONE;
import static io.camunda.security.api.model.config.oidc.OidcConfiguration.CLIENT_TYPE_HYBRID;
import static io.camunda.security.api.model.config.oidc.OidcConfiguration.CLIENT_TYPE_PUBLIC;
import static io.camunda.security.api.model.config.oidc.OidcConfiguration.DEFAULT_CLIENT_TYPE;
import static io.camunda.security.api.model.config.oidc.OidcConfiguration.DEFAULT_CLOCK_SKEW;
import static io.camunda.security.api.model.config.oidc.OidcConfiguration.DEFAULT_GRANT_TYPE;
import static io.camunda.security.api.model.config.oidc.OidcConfiguration.DEFAULT_ID_TOKEN_ALGORITHM;
import static io.camunda.security.api.model.config.oidc.OidcConfiguration.DEFAULT_SCOPE;
import static io.camunda.security.api.model.config.oidc.OidcConfiguration.DEFAULT_USERNAME_CLAIM;

import io.camunda.security.api.model.config.AssertionConfiguration;
import io.camunda.security.api.model.config.AssertionConfiguration.KidDigestAlgorithm;
import io.camunda.security.api.model.config.AssertionConfiguration.KidEncoding;
import io.camunda.security.api.model.config.KeystoreConfiguration;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.stream.Stream;
import org.assertj.core.api.Assertions;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

public class OidcConfigurationTest {

  @ParameterizedTest(name = "{index}: {0}")
  @MethodSource("oidcAuthentications")
  @DisplayName("Check OIDC configuration any property is set")
  void testIsAnyPropertySet(
      final String description,
      final OidcConfiguration oidcAuthenticationConfiguration,
      final boolean expected) {
    Assertions.assertThat(oidcAuthenticationConfiguration.isAnyPropertySet())
        .withFailMessage(description)
        .isEqualTo(expected);
  }

  @Test
  void advertiseDefaultsToFalseAndIsSettable() {
    Assertions.assertThat(new OidcConfiguration().isAdvertise()).isFalse();
    Assertions.assertThat(OidcConfiguration.builder().build().isAdvertise()).isFalse();

    Assertions.assertThat(OidcConfiguration.builder().advertise(true).build().isAdvertise())
        .isTrue();

    final var viaSetter = new OidcConfiguration();
    viaSetter.setAdvertise(true);
    Assertions.assertThat(viaSetter.isAdvertise()).isTrue();
  }

  @Test
  void userInfoRequiredDefaultsToFalseAndIsSettable() {
    final var defaultConfig = new OidcConfiguration();
    Assertions.assertThat(defaultConfig.isUserInfoRequired()).isFalse();

    final var required = OidcConfiguration.builder().userInfoRequired(true).build();
    Assertions.assertThat(required.isUserInfoRequired()).isTrue();

    final var viaSetter = new OidcConfiguration();
    viaSetter.setUserInfoRequired(true);
    Assertions.assertThat(viaSetter.isUserInfoRequired()).isTrue();
  }

  static Stream<Arguments> oidcAuthentications() {
    return Stream.of(
        Arguments.of(
            "audience is set", OidcConfiguration.builder().audiences(Set.of("aud")).build(), true),
        Arguments.of(
            "authorizationUri is set",
            OidcConfiguration.builder().authorizationUri("auth-uri").build(),
            true),
        Arguments.of(
            "endSessionEndpointUri is set",
            OidcConfiguration.builder().endSessionEndpointUri("end-session-endpoint-uri").build(),
            true),
        Arguments.of(
            "revocationEndpointUri is set",
            OidcConfiguration.builder().revocationEndpointUri("revocation-endpoint-uri").build(),
            true),
        Arguments.of(
            "revocationEnabled is disabled",
            OidcConfiguration.builder().revocationEnabled(false).build(),
            true),
        Arguments.of("clientId is set", OidcConfiguration.builder().clientId("cid").build(), true),
        Arguments.of(
            "clientName is set",
            OidcConfiguration.builder().clientName("clientName").build(),
            true),
        Arguments.of(
            "clientSecret is set", OidcConfiguration.builder().clientSecret("cs").build(), true),
        Arguments.of(
            "idTokenAlgorithm is set",
            OidcConfiguration.builder().idTokenAlgorithm("PS256").build(),
            true),
        Arguments.of(
            "default idTokenAlgorithm is set",
            OidcConfiguration.builder().idTokenAlgorithm(DEFAULT_ID_TOKEN_ALGORITHM).build(),
            false),
        Arguments.of(
            "authorizeRequestConfiguration is set to null",
            OidcConfiguration.builder().authorizeRequestConfiguration(null).build(),
            true),
        Arguments.of(
            "authorizeRequestConfiguration has additional parameters",
            OidcConfiguration.builder()
                .authorizeRequestConfiguration(
                    AuthorizeRequestConfiguration.builder().additionalParameter("k1", "v1").build())
                .build(),
            true),
        Arguments.of(
            "grantType is set to empty", OidcConfiguration.builder().grantType("").build(), true),
        Arguments.of(
            "clientIdClaim is set",
            OidcConfiguration.builder().clientIdClaim("cclaim").build(),
            true),
        Arguments.of(
            "groupsClaim is set", OidcConfiguration.builder().groupsClaim("gclaim").build(), true),
        Arguments.of(
            "usernameClaim is set to null",
            OidcConfiguration.builder().usernameClaim(null).build(),
            true),
        Arguments.of(
            "usernameClaim is set empty",
            OidcConfiguration.builder().usernameClaim("").build(),
            true),
        Arguments.of(
            "usernameClaim is set",
            OidcConfiguration.builder().usernameClaim("sub1").build(),
            true),
        Arguments.of(
            "preferUsernameClaim is set",
            OidcConfiguration.builder().preferUsernameClaim(true).build(),
            true),
        Arguments.of("preferUsernameClaim is not set", OidcConfiguration.builder().build(), false),
        Arguments.of(
            "issuerUri is set", OidcConfiguration.builder().issuerUri("issuer").build(), true),
        Arguments.of(
            "jwk-url is set", OidcConfiguration.builder().jwkSetUri("jwk-url").build(), true),
        Arguments.of("scope is set to null", OidcConfiguration.builder().scope(null).build(), true),
        Arguments.of(
            "scope is set to empty",
            OidcConfiguration.builder().scope(new ArrayList<>()).build(),
            true),
        Arguments.of(
            "scope is set", OidcConfiguration.builder().scope(List.of("profile")).build(), true),
        Arguments.of(
            "redirectUri is set",
            OidcConfiguration.builder().redirectUri("redirect").build(),
            true),
        Arguments.of(
            "tokenUri is set", OidcConfiguration.builder().tokenUri("token").build(), true),
        Arguments.of(
            "organizationId is set",
            OidcConfiguration.builder().organizationId("org").build(),
            true),
        Arguments.of(
            "clientAuthenticationMethod is set",
            OidcConfiguration.builder().clientAuthenticationMethod("private_key_jwt").build(),
            true),
        Arguments.of(
            "AssertionConfiguration.path is set",
            OidcConfiguration.builder()
                .assertionConfiguration(
                    AssertionConfiguration.builder()
                        .keystoreConfiguration(
                            KeystoreConfiguration.builder().path("/path/to/keystore.p12").build())
                        .build())
                .build(),
            true),
        Arguments.of(
            "AssertionConfiguration.password is set",
            OidcConfiguration.builder()
                .assertionConfiguration(
                    AssertionConfiguration.builder()
                        .keystoreConfiguration(
                            KeystoreConfiguration.builder().password("keystorepass").build())
                        .build())
                .build(),
            true),
        Arguments.of(
            "AssertionConfiguration.keyAlias is set",
            OidcConfiguration.builder()
                .assertionConfiguration(
                    AssertionConfiguration.builder()
                        .keystoreConfiguration(
                            KeystoreConfiguration.builder().keyAlias("keyalias").build())
                        .build())
                .build(),
            true),
        Arguments.of(
            "AssertionConfiguration.keyPassword is set",
            OidcConfiguration.builder()
                .assertionConfiguration(
                    AssertionConfiguration.builder()
                        .keystoreConfiguration(
                            KeystoreConfiguration.builder().keyPassword("keypass").build())
                        .build())
                .build(),
            true),
        Arguments.of(
            "AssertionConfiguration.kidSource is set",
            OidcConfiguration.builder()
                .assertionConfiguration(
                    AssertionConfiguration.builder()
                        .kidSource(AssertionConfiguration.KidSource.CERTIFICATE)
                        .build())
                .build(),
            true),
        Arguments.of(
            "AssertionConfiguration.kidDigestAlgorithm is set",
            OidcConfiguration.builder()
                .assertionConfiguration(
                    AssertionConfiguration.builder()
                        .kidDigestAlgorithm(KidDigestAlgorithm.SHA1)
                        .build())
                .build(),
            true),
        Arguments.of(
            "AssertionConfiguration.kidEncoding is set",
            OidcConfiguration.builder()
                .assertionConfiguration(
                    AssertionConfiguration.builder().kidEncoding(KidEncoding.HEX).build())
                .build(),
            true),
        Arguments.of(
            "AssertionConfiguration.kidCase is set",
            OidcConfiguration.builder()
                .assertionConfiguration(
                    AssertionConfiguration.builder()
                        .kidEncoding(KidEncoding.HEX)
                        .kidCase(AssertionConfiguration.KidCase.LOWER)
                        .build())
                .build(),
            true),
        Arguments.of(
            "AssertionConfiguration is set to null",
            OidcConfiguration.builder().assertionConfiguration(null).build(),
            true),
        Arguments.of(
            "AssertionConfiguration.keystore is set to null",
            OidcConfiguration.builder()
                .assertionConfiguration(
                    AssertionConfiguration.builder().keystoreConfiguration(null).build())
                .build(),
            true),
        Arguments.of(
            "clockSkew is set",
            OidcConfiguration.builder().clockSkew(DEFAULT_CLOCK_SKEW.plusSeconds(1)).build(),
            true),
        Arguments.of(
            "postLogoutRedirectEnabled is set to false",
            OidcConfiguration.builder().postLogoutRedirectEnabled(false).build(),
            true),
        Arguments.of(
            "default postLogoutRedirectEnabled is set",
            OidcConfiguration.builder()
                .postLogoutRedirectEnabled(OidcConfiguration.DEFAULT_POST_LOGOUT_REDIRECT_ENABLED)
                .build(),
            false),
        Arguments.of(
            "postLogoutRedirectUri is set",
            OidcConfiguration.builder()
                .postLogoutRedirectUri("https://accounts.example.com/logged-out")
                .build(),
            true),
        Arguments.of(
            "default postLogoutRedirectUri is unset",
            OidcConfiguration.builder().postLogoutRedirectUri(null).build(),
            false),
        Arguments.of(
            "userInfoEnabled is set to false",
            OidcConfiguration.builder().userInfoEnabled(false).build(),
            true),
        Arguments.of(
            "default userInfoEnabled is set",
            OidcConfiguration.builder()
                .userInfoEnabled(OidcConfiguration.DEFAULT_USER_INFO_ENABLED)
                .build(),
            false),
        Arguments.of(
            "userInfoRequired is set to true",
            OidcConfiguration.builder().userInfoRequired(true).build(),
            true),
        Arguments.of(
            "default userInfoRequired is set",
            OidcConfiguration.builder()
                .userInfoRequired(OidcConfiguration.DEFAULT_USER_INFO_REQUIRED)
                .build(),
            false),
        Arguments.of(
            "advertise is set to true", OidcConfiguration.builder().advertise(true).build(), true),
        Arguments.of("default", new OidcConfiguration(), false),
        Arguments.of(
            "default authorizeRequestConfiguration is set",
            OidcConfiguration.builder()
                .authorizeRequestConfiguration(new AuthorizeRequestConfiguration())
                .build(),
            false),
        Arguments.of(
            "default grantType is set",
            OidcConfiguration.builder().grantType(DEFAULT_GRANT_TYPE).build(),
            false),
        Arguments.of(
            "default usernameClaim is set",
            OidcConfiguration.builder().usernameClaim(DEFAULT_USERNAME_CLAIM).build(),
            false),
        Arguments.of(
            "default scope is set",
            OidcConfiguration.builder().scope(DEFAULT_SCOPE).build(),
            false),
        Arguments.of(
            "default clientAuthenticationMethod is set",
            OidcConfiguration.builder()
                .clientAuthenticationMethod(CLIENT_AUTHENTICATION_METHOD_CLIENT_SECRET_BASIC)
                .build(),
            false),
        Arguments.of(
            "default clockSkew is set",
            OidcConfiguration.builder().clockSkew(DEFAULT_CLOCK_SKEW).build(),
            false),
        Arguments.of(
            "AssertionConfiguration values are not set",
            OidcConfiguration.builder()
                .assertionConfiguration(AssertionConfiguration.builder().build())
                .build(),
            false),
        Arguments.of(
            "default type is set",
            OidcConfiguration.builder().type(DEFAULT_CLIENT_TYPE).build(),
            false),
        Arguments.of(
            "type is public", OidcConfiguration.builder().type(CLIENT_TYPE_PUBLIC).build(), true),
        Arguments.of(
            "type is hybrid", OidcConfiguration.builder().type(CLIENT_TYPE_HYBRID).build(), true),
        Arguments.of("diagnostics.enabled is set", oidcConfigWithEnabledDiagnostics(), true));
  }

  private static OidcConfiguration oidcConfigWithEnabledDiagnostics() {
    final var diagnostics = new OidcDiagnosticsConfiguration();
    diagnostics.setEnabled(true);
    final var config = new OidcConfiguration();
    config.setDiagnostics(diagnostics);
    return config;
  }

  @Test
  void shouldNotMarkPrincipalClaimsAsSetByDefault() {
    // when
    final var fromConstructor = new OidcConfiguration();
    final var fromBuilder = OidcConfiguration.builder().clientId("client").build();

    // then
    for (final var config : List.of(fromConstructor, fromBuilder)) {
      Assertions.assertThat(config.isUsernameClaimSet()).isFalse();
      Assertions.assertThat(config.isClientIdClaimSet()).isFalse();
      Assertions.assertThat(config.isPreferUsernameClaimSet()).isFalse();
      Assertions.assertThat(config.getUsernameClaim()).isEqualTo(DEFAULT_USERNAME_CLAIM);
    }
  }

  @Test
  void shouldMarkPrincipalClaimsAsSetAlsoForTheDefaultValues() {
    // when
    final var fromSetters = new OidcConfiguration();
    fromSetters.setUsernameClaim(DEFAULT_USERNAME_CLAIM);
    fromSetters.setClientIdClaim(null);
    fromSetters.setPreferUsernameClaim(false);
    final var fromBuilder =
        OidcConfiguration.builder()
            .usernameClaim(DEFAULT_USERNAME_CLAIM)
            .clientIdClaim(null)
            .preferUsernameClaim(false)
            .build();

    // then
    for (final var config : List.of(fromSetters, fromBuilder)) {
      Assertions.assertThat(config.isUsernameClaimSet()).isTrue();
      Assertions.assertThat(config.isClientIdClaimSet()).isTrue();
      Assertions.assertThat(config.isPreferUsernameClaimSet()).isTrue();
    }
  }

  @Test
  void shouldDefaultTypeToConfidential() {
    // when
    final var fromConstructor = new OidcConfiguration();
    final var fromBuilder = OidcConfiguration.builder().clientId("client").build();

    // then
    for (final var config : List.of(fromConstructor, fromBuilder)) {
      Assertions.assertThat(config.getType()).isEqualTo(DEFAULT_CLIENT_TYPE);
    }
    Assertions.assertThat(DEFAULT_CLIENT_TYPE).isEqualTo("confidential");
  }

  @Test
  void shouldCarryTheConfiguredType() {
    // when
    final var fromSetter = new OidcConfiguration();
    fromSetter.setType("PUBLIC");
    final var fromBuilder = OidcConfiguration.builder().type(CLIENT_TYPE_HYBRID).build();

    // then — the value is carried unparsed; the factory reads it case-insensitively
    Assertions.assertThat(fromSetter.getType()).isEqualTo("PUBLIC");
    Assertions.assertThat(fromBuilder.getType()).isEqualTo(CLIENT_TYPE_HYBRID);
  }

  @Test
  void shouldNotMarkClientAuthenticationMethodAsSetByDefault() {
    // when
    final var fromConstructor = new OidcConfiguration();
    final var fromBuilder = OidcConfiguration.builder().clientId("client").build();

    // then
    for (final var config : List.of(fromConstructor, fromBuilder)) {
      Assertions.assertThat(config.isClientAuthenticationMethodSet()).isFalse();
      Assertions.assertThat(config.getClientAuthenticationMethod())
          .isEqualTo(CLIENT_AUTHENTICATION_METHOD_CLIENT_SECRET_BASIC);
    }
  }

  @Test
  void shouldMarkClientAuthenticationMethodAsSetAlsoForTheDefaultValue() {
    // when
    final var fromSetter = new OidcConfiguration();
    fromSetter.setClientAuthenticationMethod(CLIENT_AUTHENTICATION_METHOD_CLIENT_SECRET_BASIC);
    final var fromBuilder =
        OidcConfiguration.builder()
            .clientAuthenticationMethod(CLIENT_AUTHENTICATION_METHOD_CLIENT_SECRET_BASIC)
            .build();

    // then
    for (final var config : List.of(fromSetter, fromBuilder)) {
      Assertions.assertThat(config.isClientAuthenticationMethodSet()).isTrue();
    }
  }

  @Test
  void shouldListNoneAmongTheSupportedClientAuthenticationMethods() {
    Assertions.assertThat(OidcConfiguration.CLIENT_AUTHENTICATION_METHODS)
        .containsExactly(
            CLIENT_AUTHENTICATION_METHOD_CLIENT_SECRET_BASIC,
            OidcConfiguration.CLIENT_AUTHENTICATION_METHOD_PRIVATE_KEY_JWT,
            CLIENT_AUTHENTICATION_METHOD_NONE);
  }

  @Test
  void shouldListTheThreeClientTypes() {
    Assertions.assertThat(OidcConfiguration.CLIENT_TYPES)
        .containsExactly("confidential", "public", "hybrid");
  }
}
