/*
 * Copyright Camunda Services GmbH and/or licensed to Camunda Services GmbH under
 * one or more contributor license agreements. See the NOTICE file distributed
 * with this work for additional information regarding copyright ownership.
 * Licensed under the Camunda License 1.0. You may not use this file
 * except in compliance with the Camunda License 1.0.
 */
package io.camunda.security.api.model.config;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.camunda.security.api.model.config.oidc.OidcConfiguration;
import io.camunda.security.api.model.config.oidc.OidcPrincipalClaims;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

class AuthenticationConfigurationTest {

  private static final String KEYCLOAK = "https://keycloak.example.com/realms/camunda";
  private static final String PARTNER = "https://partner.example.com";

  @Test
  void shouldEnableCamundaGroupsAndUsersInBasicAuth() {
    // given:
    final var config = new AuthenticationConfiguration();
    config.setMethod(AuthenticationMethod.BASIC);

    // expect:
    assertThat(config.isCamundaUsersEnabled()).isTrue();
    assertThat(config.isCamundaGroupsEnabled()).isTrue();
    assertThat(config.isExternalGroupsEnabled()).isFalse();
  }

  @Test
  void shouldEnableOnlyCamundaGroupsInOIDCAuth() {
    // given:
    final var config = new AuthenticationConfiguration();
    config.setMethod(AuthenticationMethod.OIDC);

    // expect:
    assertThat(config.isCamundaUsersEnabled()).isFalse();
    assertThat(config.isCamundaGroupsEnabled()).isTrue();
  }

  @Test
  void shouldDisableCamundaGroupsAndUsersInOIDCAuthWithGroupsClaim() {
    // given:
    final var config = new AuthenticationConfiguration();
    config.setMethod(AuthenticationMethod.OIDC);
    config.getOidc().setGroupsClaim("groups");

    // expect:
    assertThat(config.isCamundaUsersEnabled()).isFalse();
    assertThat(config.isCamundaGroupsEnabled()).isFalse();
    assertThat(config.isExternalGroupsEnabled()).isTrue();
  }

  @Test
  void shouldEnableCamundaGroupsWhenOidcGroupsClaimIsNotConfigured() {
    // given:
    final var config = new AuthenticationConfiguration();
    config.setMethod(AuthenticationMethod.OIDC);
    config.setOidc(null);

    // expect: setOidc(null) is normalised to a fresh OidcConfiguration; with no groups claim
    // configured, Camunda-managed groups remain enabled.
    assertThat(config.getOidc()).isNotNull();
    assertThat(config.isCamundaUsersEnabled()).isFalse();
    assertThat(config.isCamundaGroupsEnabled()).isTrue();
  }

  @Test
  void shouldReadTheGroupsOfANamedProviderFromItsGroupsClaim() {
    // given - only a named provider, which has a groups claim
    final var config = oidc();
    config.getProviders().getOidc().put("keycloak", provider(KEYCLOAK, "groups"));

    // expect
    assertThat(config.isCamundaGroupsEnabled()).isFalse();
    assertThat(config.isExternalGroupsEnabled()).isTrue();
    assertThat(config.getGroupsClaim(KEYCLOAK)).isEqualTo("groups");
  }

  @Test
  void shouldUseBothKindsOfGroupsWhenOnlySomeProvidersHaveAGroupsClaim() {
    // given - one provider with a groups claim and one without
    final var config = oidc();
    config.getProviders().getOidc().put("keycloak", provider(KEYCLOAK, "groups"));
    config.getProviders().getOidc().put("partner", provider(PARTNER, null));

    // expect
    assertThat(config.isCamundaGroupsEnabled()).isTrue();
    assertThat(config.isExternalGroupsEnabled()).isTrue();
    assertThat(config.getGroupsClaim(KEYCLOAK)).isEqualTo("groups");
    assertThat(config.getGroupsClaim(PARTNER)).isNull();
  }

  @Test
  void shouldCountTheOidcBlockAsAProviderWhenItHasAClientId() {
    // given - the oidc block is a provider without a groups claim, beside one with a groups claim
    final var config = oidc();
    config.getOidc().setClientId("partner-client");
    config.getOidc().setIssuerUri(PARTNER);
    config.getProviders().getOidc().put("keycloak", provider(KEYCLOAK, "groups"));

    // expect
    assertThat(config.isCamundaGroupsEnabled()).isTrue();
    assertThat(config.isExternalGroupsEnabled()).isTrue();
    assertThat(config.getGroupsClaim(PARTNER)).isNull();
  }

  @Test
  void shouldUseTheGroupsClaimOfTheOidcBlockForAProviderWithoutOne() {
    // given - the oidc block sets the groups claim for every provider
    final var config = oidc();
    config.getOidc().setGroupsClaim("roles");
    config.getProviders().getOidc().put("keycloak", provider(KEYCLOAK, "groups"));
    config.getProviders().getOidc().put("partner", provider(PARTNER, null));

    // expect
    assertThat(config.isCamundaGroupsEnabled()).isFalse();
    assertThat(config.isExternalGroupsEnabled()).isTrue();
    assertThat(config.getGroupsClaim(KEYCLOAK)).isEqualTo("groups");
    assertThat(config.getGroupsClaim(PARTNER)).isEqualTo("roles");
  }

  @Test
  void shouldReadTheGroupsClaimOfTheFirstProviderOfAnIssuer() {
    // given - two providers declare the same issuer
    final var config = oidc();
    config.getProviders().getOidc().put("first", provider(KEYCLOAK, "groups"));
    config.getProviders().getOidc().put("second", provider(KEYCLOAK, "roles"));

    // expect
    assertThat(config.getGroupsClaim(KEYCLOAK)).isEqualTo("groups");
  }

  @ParameterizedTest
  @ValueSource(strings = {KEYCLOAK, KEYCLOAK + "/"})
  void shouldReadTheGroupsClaimOfAProviderWhoseIssuerUriDiffersByATrailingSlash(
      final String tokenIssuer) {
    // given - the provider's issuer-uri has a trailing slash, its tokens may not (#61896)
    final var config = oidc();
    config.getProviders().getOidc().put("keycloak", provider(KEYCLOAK + "/", "groups"));

    // expect
    assertThat(config.getGroupsClaim(tokenIssuer)).isEqualTo("groups");
  }

  @Test
  void shouldGiveBothFormsOfAnIssuerToTheSlashFormDeclaredFirst() {
    // given - both forms of one issuer, each with its own groups claim
    final var config = oidc();
    config.getProviders().getOidc().put("slash", provider(KEYCLOAK + "/", "groups"));
    config.getProviders().getOidc().put("plain", provider(KEYCLOAK, "roles"));

    // expect - one issuer, owned by the provider declared first, which verifies its tokens
    assertThat(config.getGroupsClaim(KEYCLOAK)).isEqualTo("groups");
    assertThat(config.getGroupsClaim(KEYCLOAK + "/")).isEqualTo("groups");
  }

  @Test
  void shouldGiveBothFormsOfAnIssuerToThePlainFormDeclaredFirst() {
    // given
    final var config = oidc();
    config.getProviders().getOidc().put("plain", provider(KEYCLOAK, "roles"));
    config.getProviders().getOidc().put("slash", provider(KEYCLOAK + "/", "groups"));

    // expect
    assertThat(config.getGroupsClaim(KEYCLOAK)).isEqualTo("roles");
    assertThat(config.getGroupsClaim(KEYCLOAK + "/")).isEqualTo("roles");
  }

  @ParameterizedTest
  @CsvSource({
    KEYCLOAK + "," + KEYCLOAK,
    KEYCLOAK + "/," + KEYCLOAK,
    KEYCLOAK + "," + KEYCLOAK + "/"
  })
  void shouldDeriveTheGroupsModesFromTheProviderThatOwnsAnIssuer(
      final String ownerIssuerUri, final String secondIssuerUri) {
    // given - the provider declared first owns the issuer and has no groups claim; a second
    // provider of the same issuer has one, but never verifies a token
    final var config = oidc();
    config.getProviders().getOidc().put("owner", provider(ownerIssuerUri, null));
    config.getProviders().getOidc().put("second", provider(secondIssuerUri, "groups"));

    // expect - the modes agree with the groups claim that tokens of the issuer are read with
    assertThat(config.getGroupsClaim(KEYCLOAK)).isNull();
    assertThat(config.isCamundaGroupsEnabled()).isTrue();
    assertThat(config.isExternalGroupsEnabled()).isFalse();
  }

  @ParameterizedTest
  @CsvSource({
    KEYCLOAK + "," + KEYCLOAK,
    KEYCLOAK + "/," + KEYCLOAK,
    KEYCLOAK + "," + KEYCLOAK + "/"
  })
  void shouldIgnoreAProviderWithoutAGroupsClaimThatDoesNotOwnItsIssuer(
      final String ownerIssuerUri, final String secondIssuerUri) {
    // given - the owner has a groups claim; the second provider of the same issuer has none
    final var config = oidc();
    config.getProviders().getOidc().put("owner", provider(ownerIssuerUri, "groups"));
    config.getProviders().getOidc().put("second", provider(secondIssuerUri, null));

    // expect
    assertThat(config.getGroupsClaim(KEYCLOAK)).isEqualTo("groups");
    assertThat(config.isCamundaGroupsEnabled()).isFalse();
    assertThat(config.isExternalGroupsEnabled()).isTrue();
  }

  @Test
  void shouldLetANamedProviderReplaceTheOidcBlockWithTheSameRegistrationId() {
    // given - the oidc block, without a groups claim, and a named provider with its registration
    // ID, which replaces it
    final var config = oidc();
    config.getOidc().setClientId("flat-client");
    config.getOidc().setIssuerUri(KEYCLOAK);
    config
        .getProviders()
        .getOidc()
        .put(OidcConfiguration.DEFAULT_REGISTRATION_ID, provider(KEYCLOAK, "groups"));

    // expect - only the named provider is active
    assertThat(config.isCamundaGroupsEnabled()).isFalse();
    assertThat(config.isExternalGroupsEnabled()).isTrue();
    assertThat(config.getGroupsClaim(KEYCLOAK)).isEqualTo("groups");
  }

  @Test
  void shouldLeaveOutTheOidcBlockWhenItsRegistrationIdIsBlank() {
    // given - the oidc block, without a groups claim, has a blank registration ID, which the token
    // decoders leave out, and a named provider of the same issuer has a groups claim
    final var config = oidc();
    config.getOidc().setClientId("flat-client");
    config.getOidc().setIssuerUri(KEYCLOAK);
    config.getOidc().setRegistrationId("");
    config.getProviders().getOidc().put("keycloak", provider(KEYCLOAK, "groups"));

    // expect - only the named provider is active
    assertThat(config.isCamundaGroupsEnabled()).isFalse();
    assertThat(config.isExternalGroupsEnabled()).isTrue();
    assertThat(config.getGroupsClaim(KEYCLOAK)).isEqualTo("groups");
  }

  @Test
  void shouldLeaveOutANamedProviderWithABlankRegistrationId() {
    // given - a named provider without a groups claim under a blank registration ID
    final var config = oidc();
    config.getProviders().getOidc().put(" ", provider(PARTNER, null));
    config.getProviders().getOidc().put("keycloak", provider(KEYCLOAK, "groups"));

    // expect
    assertThat(config.isCamundaGroupsEnabled()).isFalse();
    assertThat(config.isExternalGroupsEnabled()).isTrue();
  }

  @Test
  void shouldUseTheGroupsClaimOfTheOidcBlockForATokenOfNoKnownIssuer() {
    // given - several providers, so a token is matched to one by its issuer
    final var config = oidc();
    config.getOidc().setGroupsClaim("roles");
    config.getProviders().getOidc().put("keycloak", provider(KEYCLOAK, "groups"));
    config.getProviders().getOidc().put("partner", provider(PARTNER, "groups"));

    // expect
    assertThat(config.getGroupsClaim("https://unknown.example.com")).isEqualTo("roles");
    assertThat(config.getGroupsClaim(null)).isEqualTo("roles");
  }

  @Test
  void shouldReadTheGroupsClaimOfTheOnlyProviderForATokenOfAnyIssuer() {
    // given - a single provider without an issuer-uri; it verifies every token
    final var config = oidc();
    config.getProviders().getOidc().put("keycloak", provider(null, "groups"));

    // expect - the modes and the claim agree, so the external groups are read
    assertThat(config.isExternalGroupsEnabled()).isTrue();
    assertThat(config.getGroupsClaim(KEYCLOAK)).isEqualTo("groups");
    assertThat(config.getGroupsClaim(null)).isEqualTo("groups");
  }

  @Test
  void shouldReadTheGroupsClaimOfTheOnlyProviderForATokenOfAnotherIssuer() {
    // given - a single provider whose issuer-uri differs from the token's iss
    final var config = oidc();
    config.getProviders().getOidc().put("keycloak", provider(KEYCLOAK, "groups"));

    // expect
    assertThat(config.getGroupsClaim(PARTNER)).isEqualTo("groups");
  }

  @Test
  void shouldNotReadGroupsFromAClaimWithoutOidc() {
    // given - a groups claim is configured, but the method is basic
    final var config = new AuthenticationConfiguration();
    config.setMethod(AuthenticationMethod.BASIC);
    config.getOidc().setGroupsClaim("groups");

    // expect
    assertThat(config.isCamundaGroupsEnabled()).isTrue();
    assertThat(config.isExternalGroupsEnabled()).isFalse();
    assertThat(config.getGroupsClaim(null)).isNull();
  }

  @Test
  void shouldReadTheDefaultPrincipalClaimsFromTheDefaultSlot() {
    // given
    final var config = oidc();
    config.getOidc().setUsernameClaim("preferred_username");
    config.getOidc().setClientIdClaim("azp");
    config.getOidc().setPreferUsernameClaim(true);

    // expect
    assertThat(config.defaultPrincipalClaims())
        .isEqualTo(new OidcPrincipalClaims("preferred_username", "azp", true));
  }

  @Test
  void shouldGiveTheDefaultsWhenNoPrincipalClaimIsConfigured() {
    // given
    final var config = oidc();

    // expect
    assertThat(config.defaultPrincipalClaims())
        .isEqualTo(new OidcPrincipalClaims(OidcConfiguration.DEFAULT_USERNAME_CLAIM, null, false));
  }

  @Test
  void shouldGiveANamedProviderThePrincipalClaimsOfTheDefaultSlot() {
    // given - the claims are configured only in the default slot
    final var config = oidc();
    config.getOidc().setUsernameClaim("preferred_username");
    config.getOidc().setClientIdClaim("azp");
    config.getOidc().setPreferUsernameClaim(true);
    config.getProviders().getOidc().put("okta", provider(PARTNER, null));

    // expect
    assertThat(config.getPrincipalClaims("okta"))
        .isEqualTo(new OidcPrincipalClaims("preferred_username", "azp", true));
  }

  @Test
  void shouldResolveEachPrincipalClaimOfANamedProviderSeparately() {
    // given - the provider sets only its username claim
    final var config = oidc();
    config.getOidc().setUsernameClaim("preferred_username");
    config.getOidc().setClientIdClaim("azp");
    final var okta = provider(PARTNER, null);
    okta.setUsernameClaim("upn");
    config.getProviders().getOidc().put("okta", okta);

    // expect
    assertThat(config.getPrincipalClaims("okta"))
        .isEqualTo(new OidcPrincipalClaims("upn", "azp", false));
  }

  @Test
  void shouldKeepAPrincipalClaimThatANamedProviderSetsToTheDefault() {
    // given - the provider sets the default values, the default slot sets others
    final var config = oidc();
    config.getOidc().setUsernameClaim("preferred_username");
    config.getOidc().setClientIdClaim("azp");
    config.getOidc().setPreferUsernameClaim(true);
    final var okta = provider(PARTNER, null);
    okta.setUsernameClaim(OidcConfiguration.DEFAULT_USERNAME_CLAIM);
    okta.setClientIdClaim(null);
    okta.setPreferUsernameClaim(false);
    config.getProviders().getOidc().put("okta", okta);

    // expect
    assertThat(config.getPrincipalClaims("okta"))
        .isEqualTo(new OidcPrincipalClaims(OidcConfiguration.DEFAULT_USERNAME_CLAIM, null, false));
  }

  @Test
  void shouldGiveTheDefaultSlotItsOwnPrincipalClaimsByItsRegistrationId() {
    // given
    final var config = oidc();
    config.getOidc().setClientId("camunda");
    config.getOidc().setRegistrationId("keycloak");
    config.getOidc().setUsernameClaim("preferred_username");

    // expect
    assertThat(config.getPrincipalClaims("keycloak")).isEqualTo(config.defaultPrincipalClaims());
  }

  @Test
  void shouldPreferANamedProviderWithTheRegistrationIdOfTheDefaultSlot() {
    // given - a named provider replaces the default slot, as in the client registrations
    final var config = oidc();
    config.getOidc().setUsernameClaim("preferred_username");
    final var replacement = provider(KEYCLOAK, null);
    replacement.setClientIdClaim("azp");
    config.getProviders().getOidc().put(OidcConfiguration.DEFAULT_REGISTRATION_ID, replacement);

    // expect
    assertThat(config.getPrincipalClaims(OidcConfiguration.DEFAULT_REGISTRATION_ID))
        .isEqualTo(new OidcPrincipalClaims("preferred_username", "azp", false));
  }

  @Test
  void shouldRejectAnUnknownRegistrationId() {
    // given
    final var config = oidc();
    config.getProviders().getOidc().put("okta", provider(PARTNER, null));

    // expect
    assertThatThrownBy(() -> config.getPrincipalClaims("unknown"))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("unknown");
  }

  @Test
  void shouldRejectTheRegistrationIdOfADefaultSlotWithoutClientId() {
    // given - the default slot holds only the global claims, so it is not a provider
    final var config = oidc();
    config.getOidc().setUsernameClaim("preferred_username");
    config.getProviders().getOidc().put("okta", provider(PARTNER, null));

    // expect
    assertThatThrownBy(() -> config.getPrincipalClaims(OidcConfiguration.DEFAULT_REGISTRATION_ID))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining(OidcConfiguration.DEFAULT_REGISTRATION_ID);
  }

  @Test
  void shouldRejectARegistrationIdWithoutProvider() {
    // given - a hand-built map can hold a null provider
    final var config = oidc();
    config.getProviders().getOidc().put("okta", null);

    // expect
    assertThatThrownBy(() -> config.getPrincipalClaims("okta"))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("okta");
  }

  private static AuthenticationConfiguration oidc() {
    final var config = new AuthenticationConfiguration();
    config.setMethod(AuthenticationMethod.OIDC);
    return config;
  }

  private static OidcConfiguration provider(final String issuerUri, final String groupsClaim) {
    final var provider = new OidcConfiguration();
    provider.setClientId("client");
    provider.setIssuerUri(issuerUri);
    if (groupsClaim != null) {
      provider.setGroupsClaim(groupsClaim);
    }
    return provider;
  }
}
