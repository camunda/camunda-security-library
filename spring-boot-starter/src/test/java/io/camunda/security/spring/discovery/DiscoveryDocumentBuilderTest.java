/*
 * Copyright Camunda Services GmbH and/or licensed to Camunda Services GmbH under
 * one or more contributor license agreements. See the NOTICE file distributed
 * with this work for additional information regarding copyright ownership.
 * Licensed under the Camunda License 1.0. You may not use this file
 * except in compliance with the Camunda License 1.0.
 */
package io.camunda.security.spring.discovery;

import static org.assertj.core.api.Assertions.assertThat;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.camunda.security.api.model.config.AuthenticationConfiguration;
import io.camunda.security.api.model.config.AuthenticationMethod;
import io.camunda.security.api.model.config.oidc.AuthorizeRequestConfiguration;
import io.camunda.security.api.model.config.oidc.OidcConfiguration;
import io.camunda.security.spring.oidc.ScopedClientRegistrationFactory;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.UnaryOperator;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;

/** Makes the discovery document from the configuration (ADR-0056, D5 and D7). */
class DiscoveryDocumentBuilderTest {

  private static final ObjectMapper MAPPER = new ObjectMapper();

  private final DiscoveryDocumentBuilder builder =
      new DiscoveryDocumentBuilder(new ScopedClientRegistrationFactory());
  private ListAppender<ILoggingEvent> appender;

  @BeforeEach
  void captureLogs() {
    appender = new ListAppender<>();
    appender.start();
    builderLogger().addAppender(appender);
  }

  @AfterEach
  void releaseLogs() {
    builderLogger().detachAppender(appender);
    appender.stop();
  }

  // --- the method of the configuration ---------------------------------------------------------

  @Test
  void shouldGiveNoClientsForBasicAuthentication() {
    final var authentication = oidcAuthentication(Map.of("cli", advertised(b -> b)));
    authentication.setMethod(AuthenticationMethod.BASIC);

    final var json = json(authentication);

    assertThat(json.get("version").intValue()).isEqualTo(1);
    assertThat(json.get("clients").isArray()).isTrue();
    assertThat(json.get("clients")).isEmpty();
  }

  @Test
  void shouldGiveNoClientsWhenNoMethodIsSet() {
    final var authentication = new AuthenticationConfiguration();
    authentication.getProviders().getOidc().put("cli", advertised(b -> b));

    assertThat(json(authentication).get("clients")).isEmpty();
  }

  @Test
  void shouldGiveNoClientsWhenNoRegistrationAdvertises() {
    final var authentication =
        oidcAuthentication(Map.of("quiet", configured(b -> b.type("public"))));

    assertThat(json(authentication).get("clients")).isEmpty();
  }

  // --- the members -----------------------------------------------------------------------------

  @Test
  void shouldMapEveryMemberOfAnAdvertisedPublicClient() {
    final var pub =
        advertised(
            b ->
                b.type("public")
                    .clientName("Command line")
                    .issuerUri("https://idp.example.com/realms/camunda")
                    .clientId("c8ctl")
                    .scope(List.of("openid", "offline_access", "camunda-api"))
                    .audiences(Set.of("camunda-api")));
    pub.setResource(List.of("https://api.camunda.example.com"));

    final var client = onlyClient(json(oidcAuthentication(Map.of("cli", pub))));

    assertThat(client.get("id").textValue()).isEqualTo("cli");
    assertThat(client.get("name").textValue()).isEqualTo("Command line");
    assertThat(client.get("issuer").textValue())
        .isEqualTo("https://idp.example.com/realms/camunda");
    assertThat(client.get("client_id").textValue()).isEqualTo("c8ctl");
    assertThat(client.get("authorization_request").get("scope").textValue())
        .isEqualTo("openid offline_access camunda-api");
    assertThat(texts(client.get("authorization_request").get("resource")))
        .containsExactly("https://api.camunda.example.com");
    assertThat(texts(client.get("accepted_audiences"))).containsExactly("camunda-api");
  }

  @Test
  void shouldMapEveryMemberOfAnAdvertisedHybridClient() {
    final var hybrid =
        advertised(
            b ->
                b.type("hybrid")
                    .clientSecret("s3cret")
                    .clientName("Hybrid")
                    .clientId("hybrid-client")
                    .scope(List.of("openid"))
                    .audiences(Set.of("camunda-api")));

    final var client = onlyClient(json(oidcAuthentication(Map.of("hyb", hybrid))));

    assertThat(client.get("id").textValue()).isEqualTo("hyb");
    assertThat(client.get("name").textValue()).isEqualTo("Hybrid");
    assertThat(client.get("client_id").textValue()).isEqualTo("hybrid-client");
    assertThat(client.get("authorization_request").get("scope").textValue()).isEqualTo("openid");
    assertThat(texts(client.get("accepted_audiences"))).containsExactly("camunda-api");
  }

  @Test
  void shouldNotWriteTheSecretOfAHybridClient() {
    final var hybrid = advertised(b -> b.type("hybrid").clientSecret("s3cret-value"));

    assertThat(jsonText(oidcAuthentication(Map.of("hyb", hybrid)))).doesNotContain("s3cret-value");
  }

  @Test
  void shouldKeepTheOrderOfTheConfigurationAndLeaveOutWhatIsNotAdvertised() {
    final var providers = new LinkedHashMap<String, OidcConfiguration>();
    providers.put("c", advertised(b -> b.clientId("c-client")));
    providers.put("quiet", configured(b -> b.type("public").clientId("q-client")));
    providers.put("a", advertised(b -> b.clientId("a-client")));

    final var clients = json(oidcAuthentication(providers)).get("clients");

    assertThat(clients).hasSize(2);
    assertThat(clients.get(0).get("id").textValue()).isEqualTo("c");
    assertThat(clients.get(1).get("id").textValue()).isEqualTo("a");
  }

  @Test
  void shouldTakeTheFlatRegistrationFirst() {
    final var authentication = new AuthenticationConfiguration();
    authentication.setMethod(AuthenticationMethod.OIDC);
    authentication.setOidc(advertised(b -> b.registrationId("flat").clientId("flat-client")));
    authentication.getProviders().getOidc().put("cli", advertised(b -> b.clientId("cli-client")));

    final var clients = json(authentication).get("clients");

    assertThat(clients.get(0).get("id").textValue()).isEqualTo("flat");
    assertThat(clients.get(1).get("id").textValue()).isEqualTo("cli");
  }

  @Test
  void shouldLeaveOutAnOptionalMemberThatHasNoValue() {
    final var bare = advertised(b -> b.clientName(null).scope(List.of()).audiences(null));

    final var client = onlyClient(json(oidcAuthentication(Map.of("bare", bare))));

    assertThat(client.fieldNames()).toIterable().containsExactly("id", "issuer", "client_id");
    assertThat(jsonText(oidcAuthentication(Map.of("bare", bare)))).doesNotContain("null");
  }

  @Test
  void shouldLeaveOutAnEmptyAudienceSet() {
    final var client =
        onlyClient(json(oidcAuthentication(Map.of("pub", advertised(b -> b.audiences(Set.of()))))));

    assertThat(client.has("accepted_audiences")).isFalse();
  }

  // --- scope and resource: the precedence of the login of the host -----------------------------

  @Test
  void shouldTakeTheScopeKeyOfTheMapBeforeTheScopeProperty() {
    final var oidc =
        advertised(
            b ->
                b.scope(List.of("openid", "profile"))
                    .authorizeRequestConfiguration(
                        parameters(Map.of("scope", "openid camunda-api"))));

    final var request = authorizationRequest(oidc);

    assertThat(request.get("scope").textValue()).isEqualTo("openid camunda-api");
  }

  @Test
  void shouldLeaveOutTheScopeWhenThePropertyIsNull() {
    final var oidc = advertised(b -> b.scope(null));

    assertThat(authorizationRequestOrNull(oidc)).isNull();
  }

  @Test
  void shouldBuildTheRequestFromTheScopePropertyWhenTheAuthorizeRequestBlockIsNull() {
    final var oidc =
        advertised(b -> b.scope(List.of("openid")).authorizeRequestConfiguration(null));

    assertThat(authorizationRequest(oidc).get("scope").textValue()).isEqualTo("openid");
  }

  @Test
  void shouldWriteEachScopeOfThePropertyOnce() {
    final var oidc = advertised(b -> b.scope(List.of("openid", "profile", "openid")));

    assertThat(authorizationRequest(oidc).get("scope").textValue()).isEqualTo("openid profile");
  }

  @Test
  void shouldJoinAScopeArrayOfTheMapIntoOneString() {
    final var strings =
        advertised(
            b ->
                b.authorizeRequestConfiguration(
                    parameters(Map.of("scope", new String[] {"a", "b"}))));
    final var mixed =
        advertised(
            b ->
                b.authorizeRequestConfiguration(
                    parameters(Map.of("scope", new Object[] {"a", 2, true}))));

    assertThat(authorizationRequest(strings).get("scope").isTextual()).isTrue();
    assertThat(authorizationRequest(strings).get("scope").textValue()).isEqualTo("a b");
    assertThat(authorizationRequest(mixed).get("scope").textValue()).isEqualTo("a 2 true");
  }

  @Test
  void shouldLeaveOutAnArrayWithANullElementAndWarn() {
    final var parameters = new LinkedHashMap<String, Object>();
    parameters.put("scope", new String[] {"a", null});
    parameters.put("acr_values", new Object[] {null});
    final var oidc = advertised(b -> b.authorizeRequestConfiguration(parameters(parameters)));

    assertThat(authorizationRequestOrNull(oidc)).isNull();
    assertThat(warnings()).hasSize(2);
    assertThat(warnings()).anySatisfy(m -> assertThat(m).contains("pub", "scope"));
    assertThat(warnings()).anySatisfy(m -> assertThat(m).contains("pub", "acr_values"));
  }

  @Test
  void shouldNotRemoveTheDuplicatesOfAScopeListOfTheMap() {
    // The login of the host does not remove them either: Spring sends the list as it is.
    final var oidc =
        advertised(
            b -> b.authorizeRequestConfiguration(parameters(Map.of("scope", List.of("a", "a")))));

    assertThat(authorizationRequest(oidc).get("scope").textValue()).isEqualTo("a a");
  }

  @Test
  void shouldLeaveOutAScopeValueOfTheMapThatDoesNotConvertAndWarnWithoutTheValue() {
    final var oidc =
        advertised(
            b ->
                b.scope(List.of("from-the-property"))
                    .authorizeRequestConfiguration(
                        parameters(Map.of("scope", Map.of("secret-name", "secret-value")))));

    assertThat(authorizationRequestOrNull(oidc)).isNull();
    assertThat(warnings())
        .singleElement()
        .satisfies(
            message -> {
              assertThat(message).contains("pub", "scope");
              assertThat(message).doesNotContain("secret-name", "secret-value");
            });
  }

  @Test
  void shouldJoinAScopeListOfTheMapWithOneSpace() {
    final var oidc =
        advertised(
            b ->
                b.authorizeRequestConfiguration(
                    parameters(Map.of("scope", List.of("openid", "a")))));

    assertThat(authorizationRequest(oidc).get("scope").textValue()).isEqualTo("openid a");
  }

  @Test
  void shouldTakeTheResourcePropertyBeforeTheResourceKeyOfTheMap() {
    final var oidc =
        advertised(
            b ->
                b.authorizeRequestConfiguration(
                    parameters(Map.of("resource", "https://key.example.com"))));
    oidc.setResource(List.of("https://property.example.com"));

    assertThat(texts(authorizationRequest(oidc).get("resource")))
        .containsExactly("https://property.example.com");
  }

  @Test
  void shouldTakeTheResourceKeyOfTheMapWhenThePropertyIsEmpty() {
    final var oidc =
        advertised(
            b ->
                b.authorizeRequestConfiguration(
                    parameters(Map.of("resource", "https://key.example.com"))));
    oidc.setResource(List.of());

    assertThat(texts(authorizationRequest(oidc).get("resource")))
        .containsExactly("https://key.example.com");
  }

  @Test
  void shouldWriteAResourceListOfTheMapAsAnArray() {
    final var oidc =
        advertised(
            b ->
                b.authorizeRequestConfiguration(
                    parameters(
                        Map.of(
                            "resource",
                            List.of("https://a.example.com", "https://b.example.com")))));

    assertThat(texts(authorizationRequest(oidc).get("resource")))
        .containsExactly("https://a.example.com", "https://b.example.com");
  }

  @Test
  void shouldLeaveOutAnEmptyResourceListOfTheMap() {
    final var oidc =
        advertised(b -> b.authorizeRequestConfiguration(parameters(Map.of("resource", List.of()))));

    assertThat(authorizationRequest(oidc).has("resource")).isFalse();
  }

  // --- the other keys of the map ----------------------------------------------------------------

  @Test
  void shouldPassEveryOtherKeyOfTheMapThroughIncludingPrompt() {
    final var parameters = new LinkedHashMap<String, Object>();
    parameters.put("audience", "cloud.dev");
    parameters.put("prompt", "login");
    parameters.put("login_hint", "someone");
    final var oidc = advertised(b -> b.authorizeRequestConfiguration(parameters(parameters)));

    final var request = authorizationRequest(oidc);

    assertThat(request.get("audience").textValue()).isEqualTo("cloud.dev");
    assertThat(request.get("prompt").textValue()).isEqualTo("login");
    assertThat(request.get("login_hint").textValue()).isEqualTo("someone");
  }

  @Test
  void shouldPassMaxAgeThroughOnlyWhenTheMapHasIt() {
    final var withKey =
        advertised(b -> b.authorizeRequestConfiguration(parameters(Map.of("max_age", 300))));
    final var without = advertised(b -> b);

    assertThat(authorizationRequest(withKey).get("max_age").textValue()).isEqualTo("300");
    assertThat(jsonText(oidcAuthentication(Map.of("pub", without)))).doesNotContain("max_age");
  }

  @Test
  void shouldLeaveOutAClientWhoseResourceDoesNotPassTheAdvertiseRulesAndStayValid() {
    final var bad = new LinkedHashMap<String, OidcConfiguration>();
    bad.put(
        "empty-string",
        advertised(b -> b.authorizeRequestConfiguration(parameters(Map.of("resource", "")))));
    bad.put(
        "no-uri",
        advertised(
            b -> b.authorizeRequestConfiguration(parameters(Map.of("resource", "camunda-api")))));
    bad.put(
        "number",
        advertised(b -> b.authorizeRequestConfiguration(parameters(Map.of("resource", 5)))));
    bad.put(
        "fragment",
        advertised(
            b -> b.authorizeRequestConfiguration(parameters(Map.of("resource", "https://a#f")))));
    bad.put("issuer", advertised(b -> b.issuerUri("idp.example.com/realms/camunda")));
    final var property = advertised(b -> b);
    property.setResource(List.of("camunda-api"));
    bad.put("property", property);

    bad.forEach(
        (id, oidc) -> {
          final var advertisable =
              ScopedClientRegistrationFactory.advertisableRegistrations(Map.of(id, oidc));
          // the document is valid for every input, and has a client only if the rules keep it
          final var clients = json(oidcAuthentication(Map.of(id, oidc))).get("clients");
          assertThat(clients).hasSize(advertisable.size());
          assertThat(advertisable).as(id).isEmpty();
        });
  }

  @Test
  void shouldConvertNumbersAndBooleansToStrings() {
    final var parameters = new LinkedHashMap<String, Object>();
    parameters.put("max_age", 300);
    parameters.put("long_value", 4_000_000_000L);
    parameters.put("ratio", 1.5);
    parameters.put("flag", true);
    final var request =
        authorizationRequest(
            advertised(b -> b.authorizeRequestConfiguration(parameters(parameters))));

    assertThat(request.get("max_age").isTextual()).isTrue();
    assertThat(request.get("max_age").textValue()).isEqualTo("300");
    assertThat(request.get("long_value").textValue()).isEqualTo("4000000000");
    assertThat(request.get("ratio").textValue()).isEqualTo("1.5");
    assertThat(request.get("flag").textValue()).isEqualTo("true");
  }

  @Test
  void shouldConvertListsAndArraysToArraysOfStrings() {
    final var parameters = new LinkedHashMap<String, Object>();
    parameters.put("acr_values", List.of("a", "b"));
    parameters.put("numbers", List.of(1, 2));
    parameters.put("array", new String[] {"x", "y"});
    final var request =
        authorizationRequest(
            advertised(b -> b.authorizeRequestConfiguration(parameters(parameters))));

    assertThat(texts(request.get("acr_values"))).containsExactly("a", "b");
    assertThat(texts(request.get("numbers"))).containsExactly("1", "2");
    assertThat(texts(request.get("array"))).containsExactly("x", "y");
  }

  @Test
  void shouldLeaveOutAMapValueAndWarnWithoutTheValue() {
    final var parameters = new LinkedHashMap<String, Object>();
    parameters.put("claims", Map.of("id_token", Map.of("secret-claim-name", "secret-claim-value")));
    parameters.put("prompt", "login");
    final var oidc = advertised(b -> b.authorizeRequestConfiguration(parameters(parameters)));

    final var request = authorizationRequest(oidc);

    assertThat(request.has("claims")).isFalse();
    assertThat(request.get("prompt").textValue()).isEqualTo("login");
    assertThat(warnings())
        .singleElement()
        .satisfies(
            message -> {
              assertThat(message).contains("pub", "claims");
              assertThat(message).doesNotContain("secret-claim-name", "secret-claim-value");
            });
  }

  @Test
  void shouldLeaveOutANullValueAndAListThatHoldsAMapAndWarn() {
    final var parameters = new LinkedHashMap<String, Object>();
    parameters.put("empty", null);
    parameters.put("nested", List.of(Map.of("k", "v")));
    final var oidc = advertised(b -> b.authorizeRequestConfiguration(parameters(parameters)));

    final var request = authorizationRequest(oidc);

    assertThat(request.has("empty")).isFalse();
    assertThat(request.has("nested")).isFalse();
    assertThat(warnings()).hasSize(2);
  }

  @Test
  void shouldNotWarnWhenEveryValueConverts() {
    final var oidc =
        advertised(b -> b.authorizeRequestConfiguration(parameters(Map.of("prompt", "login"))));

    authorizationRequest(oidc);

    assertThat(warnings()).isEmpty();
  }

  // --- the shared issuer -------------------------------------------------------------------------

  @Test
  void shouldGiveBothEntriesTheAudiencesOfTheFirstRegistrationOfASharedIssuer() {
    final var providers = new LinkedHashMap<String, OidcConfiguration>();
    providers.put("cli", advertised(b -> b.type("public").audiences(Set.of("first"))));
    providers.put(
        "modeler",
        advertised(b -> b.type("public").clientId("modeler").audiences(Set.of("first"))));

    final var clients = json(oidcAuthentication(providers)).get("clients");

    assertThat(texts(clients.get(0).get("accepted_audiences"))).containsExactly("first");
    assertThat(texts(clients.get(1).get("accepted_audiences"))).containsExactly("first");
    assertThat(warnings()).isEmpty();
  }

  @Test
  void shouldGiveBothEntriesTheAudiencesOfTheFirstRegistrationAndWarnWhenTheyDiffer() {
    final var providers = new LinkedHashMap<String, OidcConfiguration>();
    providers.put("cli", advertised(b -> b.type("public").audiences(Set.of("first"))));
    providers.put(
        "modeler",
        advertised(b -> b.type("public").clientId("modeler").audiences(Set.of("second-value"))));

    final var clients = json(oidcAuthentication(providers)).get("clients");

    assertThat(texts(clients.get(0).get("accepted_audiences"))).containsExactly("first");
    assertThat(texts(clients.get(1).get("accepted_audiences"))).containsExactly("first");
    assertThat(warnings())
        .singleElement()
        .satisfies(
            message -> {
              assertThat(message).contains("cli", "modeler");
              assertThat(message).doesNotContain("first", "second-value");
            });
  }

  @Test
  void shouldWarnOnceForEachPairOfARegistrationThatDiffersFromTheFirst() {
    final var providers = new LinkedHashMap<String, OidcConfiguration>();
    providers.put("one", advertised(b -> b.audiences(Set.of("a")).type("public")));
    providers.put("two", advertised(b -> b.audiences(Set.of("b")).type("public").clientId("two")));
    providers.put("three", advertised(b -> b.audiences(Set.of("c")).type("public").clientId("3")));

    json(oidcAuthentication(providers));

    assertThat(warnings()).hasSize(2);
    assertThat(warnings().get(0)).contains("one", "two");
    assertThat(warnings().get(1)).contains("one", "three");
  }

  @Test
  void shouldNotWarnWhenTheAudiencesAreEqualInAnotherOrder() {
    final var providers = new LinkedHashMap<String, OidcConfiguration>();
    providers.put("cli", advertised(b -> b.audiences(new LinkedHashSet<>(List.of("a", "b")))));
    providers.put(
        "modeler",
        advertised(b -> b.clientId("modeler").audiences(new LinkedHashSet<>(List.of("b", "a")))));

    json(oidcAuthentication(providers));

    assertThat(warnings()).isEmpty();
  }

  @Test
  void shouldTakeTheAudiencesOfAFirstRegistrationThatIsNotAdvertised() {
    final var providers = new LinkedHashMap<String, OidcConfiguration>();
    providers.put(
        "login",
        configured(b -> b.type("confidential").clientSecret("s").audiences(Set.of("api"))));
    providers.put(
        "cli", advertised(b -> b.type("public").clientId("cli").audiences(Set.of("other"))));

    final var clients = json(oidcAuthentication(providers)).get("clients");

    assertThat(clients).hasSize(1);
    assertThat(texts(clients.get(0).get("accepted_audiences"))).containsExactly("api");
    assertThat(warnings()).singleElement().satisfies(m -> assertThat(m).contains("login", "cli"));
  }

  @Test
  void shouldLeaveOutTheAudiencesWhenTheFirstRegistrationHasNone() {
    final var providers = new LinkedHashMap<String, OidcConfiguration>();
    providers.put(
        "login", configured(b -> b.type("confidential").clientSecret("s").audiences(null)));
    providers.put("cli", advertised(b -> b.type("public").clientId("cli").audiences(Set.of("x"))));

    final var client = onlyClient(json(oidcAuthentication(providers)));

    assertThat(client.has("accepted_audiences")).isFalse();
  }

  @Test
  void shouldTreatIssuersThatDifferOnlyByATrailingSlashAsOneIssuer() {
    final var providers = new LinkedHashMap<String, OidcConfiguration>();
    providers.put(
        "login",
        configured(
            b ->
                b.type("confidential")
                    .clientSecret("s")
                    .issuerUri("https://idp.example.com/")
                    .audiences(Set.of("api"))));
    providers.put(
        "cli",
        advertised(
            b ->
                b.type("public")
                    .clientId("cli")
                    .issuerUri("https://idp.example.com")
                    .audiences(Set.of("other"))));

    final var client = onlyClient(json(oidcAuthentication(providers)));

    assertThat(client.get("issuer").textValue()).isEqualTo("https://idp.example.com");
    assertThat(texts(client.get("accepted_audiences"))).containsExactly("api");
    assertThat(warnings()).hasSize(1);
  }

  @Test
  void shouldNotShareAudiencesBetweenDifferentIssuers() {
    final var providers = new LinkedHashMap<String, OidcConfiguration>();
    providers.put(
        "one", advertised(b -> b.issuerUri("https://one.example.com").audiences(Set.of("a"))));
    providers.put(
        "two",
        advertised(
            b -> b.issuerUri("https://two.example.com").clientId("two").audiences(Set.of("b"))));

    final var clients = json(oidcAuthentication(providers)).get("clients");

    assertThat(texts(clients.get(0).get("accepted_audiences"))).containsExactly("a");
    assertThat(texts(clients.get(1).get("accepted_audiences"))).containsExactly("b");
    assertThat(warnings()).isEmpty();
  }

  @Test
  void shouldIgnoreAnUnusableRegistrationWhenChoosingTheFirstRegistrationOfAnIssuer() {
    // a public client with a secret contradicts its type, so CSL drops it before it owns an issuer
    final var providers = new LinkedHashMap<String, OidcConfiguration>();
    providers.put(
        "dropped",
        configured(b -> b.type("public").clientSecret("s").audiences(Set.of("dropped-audience"))));
    providers.put("cli", advertised(b -> b.type("public").clientId("cli").audiences(Set.of("x"))));

    final var client = onlyClient(json(oidcAuthentication(providers)));

    assertThat(texts(client.get("accepted_audiences"))).containsExactly("x");
    assertThat(warnings()).isEmpty();
  }

  // --- helpers
  // ------------------------------------------------------------------------------------

  private static AuthorizeRequestConfiguration parameters(final Map<String, Object> parameters) {
    return AuthorizeRequestConfiguration.builder().additionalParameters(parameters).build();
  }

  private JsonNode authorizationRequest(final OidcConfiguration oidc) {
    final var authentication = oidcAuthentication(Map.of("pub", oidc));
    return onlyClient(json(authentication)).get("authorization_request");
  }

  private @Nullable JsonNode authorizationRequestOrNull(final OidcConfiguration oidc) {
    final var request = onlyClient(json(oidcAuthentication(Map.of("pub", oidc))));
    return request.get("authorization_request");
  }

  private static JsonNode onlyClient(final JsonNode document) {
    assertThat(document.get("clients")).hasSize(1);
    return document.get("clients").get(0);
  }

  private static List<String> texts(final JsonNode array) {
    assertThat(array.isArray()).isTrue();
    return java.util.stream.StreamSupport.stream(array.spliterator(), false)
        .map(JsonNode::textValue)
        .toList();
  }

  private static AuthenticationConfiguration oidcAuthentication(
      final Map<String, OidcConfiguration> providers) {
    final var authentication = new AuthenticationConfiguration();
    authentication.setMethod(AuthenticationMethod.OIDC);
    authentication.getProviders().getOidc().putAll(providers);
    return authentication;
  }

  private String jsonText(final AuthenticationConfiguration authentication) {
    final var text = builder.build(authentication).toJson();
    DiscoveryDocumentSchema.assertValid(text);
    return text;
  }

  private JsonNode json(final AuthenticationConfiguration authentication) {
    try {
      return MAPPER.readTree(jsonText(authentication));
    } catch (final com.fasterxml.jackson.core.JsonProcessingException e) {
      throw new AssertionError(e);
    }
  }

  /** A public client that the discovery rules advertise, unless the test changes it. */
  private static OidcConfiguration advertised(
      final UnaryOperator<OidcConfiguration.Builder> tweak) {
    return configured(b -> tweak.apply(b.type("public")).advertise(true));
  }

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

  private List<String> warnings() {
    return appender.list.stream()
        .filter(event -> event.getLevel() == Level.WARN)
        .map(ILoggingEvent::getFormattedMessage)
        .toList();
  }

  private static Logger builderLogger() {
    return (Logger) LoggerFactory.getLogger(DiscoveryDocumentBuilder.class);
  }
}
