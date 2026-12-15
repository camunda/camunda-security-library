/*
 * Copyright Camunda Services GmbH and/or licensed to Camunda Services GmbH under
 * one or more contributor license agreements. See the NOTICE file distributed
 * with this work for additional information regarding copyright ownership.
 * Licensed under the Camunda License 1.0. You may not use this file
 * except in compliance with the Camunda License 1.0.
 */
package io.camunda.security.spring.oidc;

import static org.assertj.core.api.Assertions.assertThat;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import io.camunda.security.api.model.config.AuthenticationConfiguration;
import io.camunda.security.api.model.config.oidc.OidcConfiguration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.UnaryOperator;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.slf4j.LoggerFactory;

/**
 * The rules that select the registrations CSL advertises in the discovery document, and the
 * warnings for an advertised registration that CSL leaves out (ADR-0056, D4).
 */
class ScopedClientRegistrationFactoryAdvertiseTest {

  private final ScopedClientRegistrationFactory factory = new ScopedClientRegistrationFactory();
  private ListAppender<ILoggingEvent> appender;

  @BeforeEach
  void captureLogs() {
    appender = new ListAppender<>();
    appender.start();
    factoryLogger().addAppender(appender);
  }

  @AfterEach
  void releaseLogs() {
    factoryLogger().detachAppender(appender);
    appender.stop();
  }

  @Test
  void shouldKeepTheAdvertiseFlagWhenFlatteningTheFlatSlotAndAProviderEntry() {
    final var authentication = new AuthenticationConfiguration();
    authentication.setOidc(advertised(b -> b.registrationId("flat").clientId("flat-client")));
    authentication.getProviders().getOidc().put("cli", advertised(b -> b.clientId("cli-client")));

    final var flattened = factory.flatten(authentication);

    assertThat(flattened).containsOnlyKeys("flat", "cli");
    assertThat(flattened.values()).allMatch(OidcConfiguration::isAdvertise);
  }

  @Test
  void shouldKeepAnAdvertisedPublicAndAnAdvertisedHybridRegistration() {
    final var providers =
        Map.of(
            "pub", advertised(b -> b.type("public")),
            "hyb", advertised(b -> b.type("hybrid").clientSecret("s3cret")));

    assertThat(ScopedClientRegistrationFactory.advertisableRegistrations(providers))
        .containsOnlyKeys("pub", "hyb");
  }

  @Test
  void shouldKeepTheOrderOfTheConfiguration() {
    final var providers = new LinkedHashMap<String, OidcConfiguration>();
    providers.put("c", advertised(b -> b.type("public")));
    providers.put("a", advertised(b -> b.type("public")));
    providers.put("b", advertised(b -> b.type("public")));

    assertThat(ScopedClientRegistrationFactory.advertisableRegistrations(providers).keySet())
        .containsExactly("c", "a", "b");
  }

  @Test
  void shouldLeaveOutARegistrationThatDoesNotAdvertise() {
    final var providers = Map.of("quiet", configured(b -> b.type("public")));

    assertThat(ScopedClientRegistrationFactory.advertisableRegistrations(providers)).isEmpty();
  }

  @Test
  void shouldWriteNoLogWhenSelectingTheRegistrations() {
    final var providers = Map.of("confidential", advertised(b -> b));

    ScopedClientRegistrationFactory.advertisableRegistrations(providers);

    assertThat(warnings()).isEmpty();
  }

  @Test
  void shouldLeaveOutAnAdvertisedConfidentialRegistrationAndWarn() {
    final var providers = Map.of("conf", advertised(b -> b.type("confidential")));

    assertThat(ScopedClientRegistrationFactory.advertisableRegistrations(providers)).isEmpty();
    factory.validateWithoutLoginRoutes(providers);

    assertThat(warnings())
        .anySatisfy(
            message ->
                assertThat(message)
                    .contains("conf", "advertise", "not advertised")
                    .contains("confidential"));
  }

  @Test
  void shouldTreatAnUnsetTypeAsConfidential() {
    final var providers = Map.of("conf", advertised(b -> b));

    assertThat(ScopedClientRegistrationFactory.advertisableRegistrations(providers)).isEmpty();
  }

  @Test
  void shouldLeaveOutARegistrationThatWithoutUnusableRegistrationsRemovesAndWarn() {
    final var providers =
        Map.of("dropped", advertised(b -> b.type("public").clientSecret("s3cret")));
    assertThat(ScopedClientRegistrationFactory.withoutUnusableRegistrations(providers)).isEmpty();

    assertThat(ScopedClientRegistrationFactory.advertisableRegistrations(providers)).isEmpty();
    factory.validateWithoutLoginRoutes(providers);

    assertThat(advertiseWarnings())
        .singleElement()
        .satisfies(
            message ->
                assertThat(message).contains("dropped", "not advertised", "does not use it"));
  }

  @Test
  void shouldLeaveOutAnAdvertisedRegistrationWithABlankRegistrationIdAndWarn() {
    final var providers = Map.of(" ", advertised(b -> b.type("public")));

    assertThat(ScopedClientRegistrationFactory.advertisableRegistrations(providers)).isEmpty();
    factory.validateWithoutLoginRoutes(providers);

    assertThat(advertiseWarnings())
        .singleElement()
        .satisfies(message -> assertThat(message).contains("not advertised", "registration ID"));
  }

  @ParameterizedTest
  @ValueSource(strings = {"", "  "})
  void shouldLeaveOutAnAdvertisedRegistrationWithoutAnIssuerUriAndWarn(final String issuerUri) {
    final var providers =
        Map.of("no-issuer", advertised(b -> b.type("public").issuerUri(issuerUri)));

    assertThat(ScopedClientRegistrationFactory.advertisableRegistrations(providers)).isEmpty();
    factory.validateWithoutLoginRoutes(providers);

    assertThat(advertiseWarnings())
        .singleElement()
        .satisfies(
            message -> assertThat(message).contains("no-issuer", "not advertised", "issuer-uri"));
  }

  @Test
  void shouldLeaveOutAnAdvertisedRegistrationWithoutAClientIdAndWarn() {
    final var providers = Map.of("no-client", advertised(b -> b.type("public").clientId("")));

    assertThat(ScopedClientRegistrationFactory.advertisableRegistrations(providers)).isEmpty();
    factory.validateWithoutLoginRoutes(providers);

    assertThat(advertiseWarnings())
        .singleElement()
        .satisfies(
            message -> assertThat(message).contains("no-client", "not advertised", "client-id"));
  }

  @ParameterizedTest
  @ValueSource(
      strings = {
        "api.example.com",
        "/relative/path",
        "",
        "not a uri",
        "https://api.example.com#frag",
        "https://api.example.com#"
      })
  void shouldLeaveOutAnAdvertisedRegistrationWithAResourceThatIsNotAnAbsoluteUriAndWarn(
      final String resource) {
    final var oidc = advertised(b -> b.type("public"));
    oidc.setResource(List.of("https://api.example.com", resource));
    final var providers = Map.of("bad-resource", oidc);

    assertThat(ScopedClientRegistrationFactory.advertisableRegistrations(providers)).isEmpty();
    factory.validateWithoutLoginRoutes(providers);

    assertThat(advertiseWarnings())
        .singleElement()
        .satisfies(
            message -> assertThat(message).contains("bad-resource", "not advertised", "resource"));
  }

  @Test
  void shouldReportEveryReasonInOneWarnAndNameTheOffendingResourceIndexes() {
    final var oidc = advertised(b -> b.type("confidential").issuerUri("").clientId(""));
    oidc.setResource(List.of("https://ok.example.com", "bad one", "https://x.example.com#f"));
    final var providers = Map.of("many", oidc);

    assertThat(ScopedClientRegistrationFactory.advertisableRegistrations(providers)).isEmpty();
    factory.validateWithoutLoginRoutes(providers);

    assertThat(advertiseWarnings())
        .singleElement()
        .satisfies(
            message ->
                assertThat(message)
                    .contains("many", "confidential", "no issuer-uri", "no client-id")
                    .contains("resource value 1", "resource value 2")
                    .doesNotContain("bad one", "#f", "resource value 0"));
  }

  @Test
  void shouldNameBothTheUnusedAndTheOtherReasonsInOneWarn() {
    final var providers =
        Map.of("both", advertised(b -> b.type("public").clientSecret("s3cret").issuerUri("")));

    factory.validateWithoutLoginRoutes(providers);

    assertThat(advertiseWarnings())
        .singleElement()
        .satisfies(message -> assertThat(message).contains("does not use it", "no issuer-uri"));
  }

  private static OidcConfiguration withResourceKey(final @Nullable Object value) {
    final var oidc = advertised(b -> b.type("public"));
    final var parameters = new java.util.HashMap<String, Object>();
    parameters.put("resource", value);
    oidc.getAuthorizeRequest().setAdditionalParameters(parameters);
    return oidc;
  }

  @ParameterizedTest
  @ValueSource(strings = {"", "camunda-api", "https://a.example.com#f"})
  void shouldLeaveOutAStringResourceKeyThatIsNotAnAbsoluteUriWithNoFragment(final String value) {
    final var providers = Map.of("key", withResourceKey(value));

    assertThat(ScopedClientRegistrationFactory.advertisableRegistrations(providers)).isEmpty();
    factory.validateWithoutLoginRoutes(providers);

    assertThat(advertiseWarnings())
        .singleElement()
        .satisfies(message -> assertThat(message).contains("key", "resource value 0"));
  }

  @Test
  void shouldLeaveOutANumberAsResourceKey() {
    final var providers = Map.of("key", withResourceKey(5));

    assertThat(ScopedClientRegistrationFactory.advertisableRegistrations(providers)).isEmpty();
  }

  @Test
  void shouldLeaveOutAMapAsResourceKeyAndWarnWithoutTheValue() {
    final var providers = Map.of("key", withResourceKey(Map.of("secret-key", "secret-value")));

    assertThat(ScopedClientRegistrationFactory.advertisableRegistrations(providers)).isEmpty();
    factory.validateWithoutLoginRoutes(providers);

    assertThat(advertiseWarnings())
        .singleElement()
        .satisfies(
            message ->
                assertThat(message)
                    .contains("authorize-request.additional-parameters", "cannot be converted")
                    .doesNotContain("secret-key", "secret-value"));
  }

  @Test
  void shouldKeepAGoodResourceKey() {
    final var providers =
        Map.of("key", withResourceKey(List.of("https://a.example.com", "urn:x:y")));

    assertThat(ScopedClientRegistrationFactory.advertisableRegistrations(providers))
        .containsOnlyKeys("key");
  }

  @Test
  void shouldLetANonEmptyPropertyWinOverABadResourceKey() {
    final var oidc = withResourceKey(Map.of("a", "b"));
    oidc.setResource(List.of("https://api.example.com"));

    assertThat(ScopedClientRegistrationFactory.advertisableRegistrations(Map.of("key", oidc)))
        .containsOnlyKeys("key");
    factory.validateWithoutLoginRoutes(Map.of("key", oidc));
    assertThat(advertiseWarnings()).isEmpty();
  }

  @ParameterizedTest
  @ValueSource(strings = {"idp.example.com/realms/camunda", "https://idp example.com"})
  void shouldLeaveOutAnIssuerUriThatIsNotAnAbsoluteUriAndWarn(final String issuerUri) {
    final var providers = Map.of("iss", advertised(b -> b.type("public").issuerUri(issuerUri)));

    assertThat(ScopedClientRegistrationFactory.advertisableRegistrations(providers)).isEmpty();
    factory.validateWithoutLoginRoutes(providers);

    assertThat(advertiseWarnings())
        .singleElement()
        .satisfies(
            message ->
                assertThat(message)
                    .contains("iss", "issuer-uri is not an absolute URI")
                    .doesNotContain("no issuer-uri"));
  }

  @Test
  void shouldKeepAnIssuerUriWithAPortAndAnHttpScheme() {
    final var oidc = advertised(b -> b.type("public").issuerUri("http://localhost:8080/realms/x"));

    assertThat(ScopedClientRegistrationFactory.advertisableRegistrations(Map.of("local", oidc)))
        .containsOnlyKeys("local");
    factory.validateWithoutLoginRoutes(Map.of("local", oidc));

    assertThat(advertiseWarnings()).isEmpty();
  }

  @ParameterizedTest
  @ValueSource(
      strings = {
        "https://operator:secret@idp.example/realm",
        "https://operator@idp.example/realm",
        "https://:secret@idp.example/realm"
      })
  void shouldLeaveOutAnIssuerUriWithUserInformationAndNotLogIt(final String issuerUri) {
    final var providers = Map.of("iss", advertised(b -> b.type("public").issuerUri(issuerUri)));

    assertThat(ScopedClientRegistrationFactory.advertisableRegistrations(providers)).isEmpty();
    factory.validateWithoutLoginRoutes(providers);

    assertThat(advertiseWarnings())
        .singleElement()
        .satisfies(
            message ->
                assertThat(message)
                    .contains("iss", "issuer-uri has user information")
                    .doesNotContain("operator", "secret"));
  }

  @Test
  void shouldKeepARegistrationWithAnIssuerUriWithUserInformationUsable() {
    final var providers =
        Map.of(
            "iss",
            advertised(b -> b.type("public").issuerUri("https://operator:secret@idp.example/r")));

    assertThat(ScopedClientRegistrationFactory.withoutUnusableRegistrations(providers))
        .containsOnlyKeys("iss");
    factory.validateWithoutLoginRoutes(providers);

    assertThat(advertiseWarnings())
        .singleElement()
        .satisfies(
            message ->
                assertThat(message)
                    .contains("It stays usable for the login and the token check.")
                    .doesNotContain("secret"));
  }

  @Test
  void shouldLeaveOutAnIssuerUriWithAQueryAndNotLogIt() {
    final var providers =
        Map.of(
            "iss", advertised(b -> b.type("public").issuerUri("https://idp.example/r?k=q-s3cr3t")));

    assertThat(ScopedClientRegistrationFactory.advertisableRegistrations(providers)).isEmpty();
    factory.validateWithoutLoginRoutes(providers);

    assertThat(advertiseWarnings())
        .singleElement()
        .satisfies(
            message ->
                assertThat(message).contains("issuer-uri has a query").doesNotContain("q-s3cr3t"));
  }

  @ParameterizedTest
  @ValueSource(strings = {"https://idp.example/r#frag", "https://idp.example/r#"})
  void shouldLeaveOutAnIssuerUriWithAFragment(final String issuerUri) {
    final var providers = Map.of("iss", advertised(b -> b.type("public").issuerUri(issuerUri)));

    assertThat(ScopedClientRegistrationFactory.advertisableRegistrations(providers)).isEmpty();
    factory.validateWithoutLoginRoutes(providers);

    assertThat(advertiseWarnings())
        .singleElement()
        .satisfies(message -> assertThat(message).contains("issuer-uri has a fragment"));
  }

  @ParameterizedTest
  @ValueSource(strings = {"https:///realm", "urn:x"})
  void shouldLeaveOutAnIssuerUriWithoutAHost(final String issuerUri) {
    final var providers = Map.of("iss", advertised(b -> b.type("public").issuerUri(issuerUri)));

    assertThat(ScopedClientRegistrationFactory.advertisableRegistrations(providers)).isEmpty();
    factory.validateWithoutLoginRoutes(providers);

    assertThat(advertiseWarnings())
        .singleElement()
        .satisfies(
            message ->
                assertThat(message)
                    .contains("issuer-uri has no host")
                    .doesNotContain("not an absolute URI"));
  }

  @ParameterizedTest
  @ValueSource(strings = {"ftp://idp.example.com/s3cr3t-realm", "urn+x://idp.example.com/r"})
  void shouldLeaveOutAnIssuerUriWithASchemeThatIsNotHttpAndNotLogIt(final String issuerUri) {
    final var providers = Map.of("iss", advertised(b -> b.type("public").issuerUri(issuerUri)));

    assertThat(ScopedClientRegistrationFactory.advertisableRegistrations(providers)).isEmpty();
    factory.validateWithoutLoginRoutes(providers);

    assertThat(advertiseWarnings())
        .singleElement()
        .satisfies(
            message ->
                assertThat(message)
                    .contains("iss", "issuer-uri has a scheme that is not http or https")
                    .doesNotContain("ftp", "s3cr3t", "idp.example.com"));
  }

  @ParameterizedTest
  @ValueSource(
      strings = {
        "https://idp.example.com:0/realm",
        "https://idp.example.com:65536/realm",
        "https://idp.example.com:99999/realm"
      })
  void shouldLeaveOutAnIssuerUriWithAPortOutsideTheTcpRange(final String issuerUri) {
    final var providers = Map.of("iss", advertised(b -> b.type("public").issuerUri(issuerUri)));

    assertThat(ScopedClientRegistrationFactory.advertisableRegistrations(providers)).isEmpty();
    factory.validateWithoutLoginRoutes(providers);

    assertThat(advertiseWarnings())
        .singleElement()
        .satisfies(
            message ->
                assertThat(message)
                    .contains("iss", "issuer-uri has a port outside 1-65535")
                    .doesNotContain("65536", "99999", "idp.example.com"));
  }

  @ParameterizedTest
  @ValueSource(
      strings = {
        "HTTP://idp.example.com/realm",
        "HTTPS://idp.example.com:8443/realm",
        "https://idp.example.com:1/realm",
        "https://idp.example.com:65535/realm"
      })
  void shouldKeepAnIssuerUriWithAnUppercaseSchemeOrAPortInTheTcpRange(final String issuerUri) {
    final var providers = Map.of("iss", advertised(b -> b.type("public").issuerUri(issuerUri)));

    assertThat(ScopedClientRegistrationFactory.advertisableRegistrations(providers))
        .containsOnlyKeys("iss");
    factory.validateWithoutLoginRoutes(providers);

    assertThat(advertiseWarnings()).isEmpty();
  }

  @Test
  void shouldLeaveOutAnIssuerUriWithANonAsciiCharacterAndNotLogIt() {
    final var providers =
        Map.of(
            "iss", advertised(b -> b.type("public").issuerUri("https://idp.example/s\u00e9cr3t")));

    assertThat(ScopedClientRegistrationFactory.advertisableRegistrations(providers)).isEmpty();
    factory.validateWithoutLoginRoutes(providers);

    assertThat(advertiseWarnings())
        .singleElement()
        .satisfies(
            message ->
                assertThat(message)
                    .contains("iss", "issuer-uri has a character that is not ASCII")
                    .doesNotContain("s\u00e9cr3t", "cr3t"));
  }

  @Test
  void shouldLeaveOutAResourceValueWithANonAsciiCharacterAndNotLogIt() {
    final var oidc = advertised(b -> b.type("public"));
    oidc.setResource(List.of("https://api.example.com", "https://api.example.com/s\u00e9cr3t"));
    final var providers = Map.of("res", oidc);

    assertThat(ScopedClientRegistrationFactory.advertisableRegistrations(providers)).isEmpty();
    factory.validateWithoutLoginRoutes(providers);

    assertThat(advertiseWarnings())
        .singleElement()
        .satisfies(
            message ->
                assertThat(message)
                    .contains("res", "resource value 1")
                    .doesNotContain("resource value 0", "cr3t"));
  }

  @Test
  void shouldReportEveryIssuerUriReasonInOneWarn() {
    final var providers =
        Map.of(
            "iss",
            advertised(
                b -> b.type("public").issuerUri("https://operator:secret@idp.example/r?q#f")));

    factory.validateWithoutLoginRoutes(providers);

    assertThat(advertiseWarnings())
        .singleElement()
        .satisfies(
            message ->
                assertThat(message)
                    .contains("user information", "a query", "a fragment")
                    .doesNotContain("secret", "operator"));
  }

  @Test
  void shouldReportAllNewReasonsInOneWarn() {
    final var oidc = withResourceKey("camunda-api");
    oidc.setIssuerUri("idp.example.com");

    factory.validateWithoutLoginRoutes(Map.of("all", oidc));

    assertThat(advertiseWarnings())
        .singleElement()
        .satisfies(
            message ->
                assertThat(message)
                    .contains("issuer-uri is not an absolute URI", "resource value 0"));
  }

  @Test
  void shouldNotClaimUsabilityInTheWarnOfARegistrationThatCslDoesNotUse() {
    factory.validateWithoutLoginRoutes(
        Map.of("dropped", advertised(b -> b.type("public").clientSecret("s3cret"))));

    assertThat(advertiseWarnings())
        .singleElement()
        .satisfies(message -> assertThat(message).doesNotContain("stays usable"));
  }

  @Test
  void shouldStateUsabilityInTheWarnOfARegistrationThatCslUses() {
    factory.validateWithoutLoginRoutes(Map.of("conf", advertised(b -> b)));

    assertThat(advertiseWarnings())
        .singleElement()
        .satisfies(
            message ->
                assertThat(message).contains("It stays usable for the login and the token check."));
  }

  @Test
  void shouldWarnAndNotFailForAResourceKeyArrayWithANullElement() {
    final var providers =
        Map.of("key", withResourceKey(new Object[] {"https://a.example.com", null}));

    factory.validateWithoutLoginRoutes(providers);

    assertThat(advertiseWarnings())
        .singleElement()
        .satisfies(message -> assertThat(message).contains("cannot be converted"));
  }

  @Test
  void shouldKeepAnAdvertisedRegistrationWhoseResourcesAreAbsoluteUris() {
    final var oidc = advertised(b -> b.type("public"));
    oidc.setResource(List.of("https://api.example.com", "urn:camunda:cluster"));

    assertThat(ScopedClientRegistrationFactory.advertisableRegistrations(Map.of("ok", oidc)))
        .containsOnlyKeys("ok");
    factory.validateWithoutLoginRoutes(Map.of("ok", oidc));

    assertThat(advertiseWarnings()).isEmpty();
  }

  @Test
  void shouldNotWarnAboutARegistrationThatDoesNotAdvertise() {
    final var providers =
        Map.of(
            "conf", configured(b -> b.type("confidential")),
            "no-issuer", configured(b -> b.type("public").issuerUri("")),
            "dropped", configured(b -> b.type("public").clientSecret("s3cret")));

    factory.validateWithoutLoginRoutes(providers);

    assertThat(advertiseWarnings()).isEmpty();
  }

  @Test
  void shouldNotWarnAboutAnAdvertisedRegistrationThatCslAdvertises() {
    factory.validateWithoutLoginRoutes(Map.of("ok", advertised(b -> b.type("public"))));

    assertThat(advertiseWarnings()).isEmpty();
  }

  @Test
  void shouldWarnOnceInEachValidationPassForEachRegistrationThatIsLeftOut() {
    final var providers =
        Map.of(
            "conf", advertised(b -> b),
            "ok", advertised(b -> b.type("public")));

    factory.validateWithoutLoginRoutes(providers);

    assertThat(advertiseWarnings()).singleElement().satisfies(m -> assertThat(m).contains("conf"));
  }

  @Test
  void shouldWarnFromTheLoginRouteEnforcedValidationEntryPoint() {
    final var providers = Map.of("conf", advertised(b -> b));

    factory.validateWithoutNetwork(providers, null);

    assertThat(advertiseWarnings()).singleElement().satisfies(m -> assertThat(m).contains("conf"));
  }

  @Test
  void shouldStillBuildARegistrationWhoseResourceIsNotAnAbsoluteUri() {
    // explicit endpoints and no issuer-uri, so the build needs no network
    final var oidc = advertised(b -> b.type("public").issuerUri(null));
    oidc.setResource(List.of("not-an-absolute-uri"));
    final var providers = Map.of("bad-resource", oidc);

    assertThat(factory.createFromProviderMap(providers))
        .singleElement()
        .satisfies(
            registration -> assertThat(registration.getRegistrationId()).isEqualTo("bad-resource"));
    assertThat(ScopedClientRegistrationFactory.withoutUnusableRegistrations(providers))
        .containsOnlyKeys("bad-resource");
  }

  @Test
  void shouldNotNameAnySecretInTheWarning() {
    final var providers =
        Map.of("conf", advertised(b -> b.clientSecret("super-secret-value").issuerUri("")));

    factory.validateWithoutLoginRoutes(providers);

    assertThat(advertiseWarnings())
        .allSatisfy(message -> assertThat(message).doesNotContain("super-secret-value"));
  }

  // ---------------------------------------------------------------------------

  /** A registration with explicit endpoints and everything the discovery rules need. */
  private static OidcConfiguration configured(
      final UnaryOperator<OidcConfiguration.Builder> tweak) {
    return tweak
        .apply(
            OidcConfiguration.builder()
                .clientId("my-client")
                .issuerUri("https://idp.example.com")
                .redirectUri("{baseUrl}/sso-callback")
                .authorizationUri("https://idp.example.com/auth")
                .tokenUri("https://idp.example.com/token")
                .jwkSetUri("https://idp.example.com/jwks"))
        .build();
  }

  private static OidcConfiguration advertised(
      final UnaryOperator<OidcConfiguration.Builder> tweak) {
    return configured(b -> tweak.apply(b).advertise(true));
  }

  private static Logger factoryLogger() {
    return (Logger) LoggerFactory.getLogger(ScopedClientRegistrationFactory.class);
  }

  private List<String> warnings() {
    return appender.list.stream()
        .filter(event -> event.getLevel() == Level.WARN)
        .map(ILoggingEvent::getFormattedMessage)
        .toList();
  }

  private List<String> advertiseWarnings() {
    return warnings().stream().filter(message -> message.contains("not advertised")).toList();
  }
}
