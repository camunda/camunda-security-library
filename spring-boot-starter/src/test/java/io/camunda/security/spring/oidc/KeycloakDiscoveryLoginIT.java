/*
 * Copyright Camunda Services GmbH and/or licensed to Camunda Services GmbH under
 * one or more contributor license agreements. See the NOTICE file distributed
 * with this work for additional information regarding copyright ownership.
 * Licensed under the Camunda License 1.0. You may not use this file
 * except in compliance with the Camunda License 1.0.
 */
package io.camunda.security.spring.oidc;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.camunda.security.core.port.out.MembershipPort;
import io.camunda.security.core.port.out.MembershipQuery;
import io.camunda.security.core.port.out.SecurityPathPort;
import io.camunda.security.spring.CamundaSecurityConfiguration;
import io.camunda.security.spring.context.CamundaAuthenticationBeansConfiguration;
import io.camunda.security.spring.discovery.DiscoveryDocumentSchema;
import io.camunda.security.spring.handler.AuthFailureHandlerConfiguration;
import io.camunda.security.spring.security.BaseSecurityConfiguration;
import io.camunda.security.spring.security.OidcApiSecurityConfiguration;
import io.camunda.security.spring.testsupport.StubSecurityPaths;
import jakarta.servlet.Filter;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpResponse.BodyHandlers;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.assertj.AssertableWebApplicationContext;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpHeaders;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

/**
 * A client application that knows only the base URL of the application, against a real Keycloak
 * (ADR-0056). It reads the discovery document, reads the OpenID configuration of the advertised
 * issuer, signs in with PKCE, and calls the API chain with the access token. The client takes the
 * issuer, the client ID, the request parameters and the accepted audiences from the document, and
 * the endpoints from the OpenID configuration. It takes nothing from the configuration of the
 * application or from the realm file. Only the negative test knows the name of the scope that it
 * removes.
 *
 * <p>The application runs the real filter chains of CSL: the discovery chain and the API chain. The
 * client calls it in process, with mock requests. It calls Keycloak over HTTP. The loopback
 * redirect of the login needs no listener, because the client reads the {@code Location} header
 * that Keycloak sends.
 *
 * <p>The realm {@code csl-discovery} declares its own client scopes, so Keycloak adds none of its
 * built-in scopes. The realm declares {@code basic}, {@code profile} and {@code email}. It leaves
 * out {@code roles}, {@code web-origins} and {@code acr} on purpose: they add role, origin and
 * authentication level claims, and no test here reads those claims. The realm holds the public
 * client {@code c8ctl} with the optional client scope {@code camunda-api}, and that scope adds the
 * audience {@code camunda-api} to the access token.
 *
 * <p>This test needs Docker. {@code ./mvnw verify} runs it, and {@code ./mvnw verify -DskipITs}
 * leaves it out.
 */
class KeycloakDiscoveryLoginIT {

  private static final ObjectMapper MAPPER = new ObjectMapper();
  private static final String DISCOVERY_PATH = "/.well-known/camunda-auth";
  private static final String API_PATH = "/api/process-instances";
  private static final String LOOPBACK_REDIRECT = "http://127.0.0.1:38123/callback";
  private static final String CLIENT_ID = "c8ctl";
  private static final String API_SCOPE = "camunda-api";
  private static final String RESOURCE = "https://api.example.com/";

  @Test
  void aClientLogsInWithOnlyTheDiscoveryDocumentAndTheApiChainAcceptsTheToken() {
    runner()
        .run(
            ctx -> {
              final var discovered = discover(ctx);

              final var tokens = loginWith(discovered, discovered.scope());

              assertThat(audiencesOf(tokens.accessToken()))
                  .as("aud of the access token must hold an accepted audience")
                  .containsAnyElementsOf(discovered.acceptedAudiences());
              final var response = callApi(ctx, tokens.accessToken());
              assertThat(response.getStatus())
                  .as("the API chain refused the token: %s", response.getHeader("WWW-Authenticate"))
                  .isEqualTo(200);
            });
  }

  @Test
  void withoutTheApiScopeTheTokenHasNoAcceptedAudienceAndTheApiChainAnswers401() {
    runner()
        .run(
            ctx -> {
              final var discovered = discover(ctx);
              final var withoutApiScope =
                  Arrays.stream(discovered.scope().split(" "))
                      .filter(scope -> !API_SCOPE.equals(scope))
                      .collect(Collectors.joining(" "));

              final var tokens = loginWith(discovered, withoutApiScope);

              assertThat(audiencesOf(tokens.accessToken()))
                  .doesNotContainAnyElementsOf(discovered.acceptedAudiences());
              final var response = callApi(ctx, tokens.accessToken());
              assertThat(response.getStatus()).isEqualTo(401);
              assertThat(response.getHeader(HttpHeaders.WWW_AUTHENTICATE))
                  .as("the audience check must be the reason")
                  .contains("error=\"invalid_token\"")
                  .contains("Token audiences are");
            });
  }

  @Test
  void theTokenEndpointRefusesTheCodeWithoutTheCodeVerifier() {
    runner()
        .run(
            ctx -> {
              final var discovered = discover(ctx);
              final var verifier = randomVerifier();
              final var code = authorizationCode(discovered, discovered.scope(), verifier, "n");

              final var response = exchangeCode(discovered, code, null);

              assertThat(response.statusCode()).isEqualTo(400);
              assertThat(response.body()).contains("invalid_grant");
            });
  }

  /**
   * The discovery path is public. A request that carries a bearer token the API chain rejects gets
   * the document, and the request creates no session. The same token gets 401 on an API path.
   *
   * <p>The token is a real token of another realm. The API chain trusts only the signing keys of
   * its own realm, so the signature check refuses the token before the issuer check runs. The
   * reason is always the same, and no randomness decides it. The test needs only a token that the
   * API chain refuses. It does not test the issuer check. The stub API chain also matches the
   * discovery path, so only the discovery chain keeps the bearer token filter away from that path.
   */
  @Test
  void theDiscoveryEndpointIgnoresABearerTokenThatTheApiChainRejects() {
    runner()
        .run(
            ctx -> {
              final var discovered = discover(ctx);
              final var validToken = loginWith(discovered, discovered.scope()).accessToken();
              final var wrongRealmToken =
                  KeycloakTestServer.clientCredentialsToken(
                      KeycloakTestServer.PUBLIC_REALM, "csl-hybrid", "csl-hybrid-secret");
              assertThat(callApi(ctx, validToken).getStatus()).isEqualTo(200);

              final var discovery = bearerRequest(DISCOVERY_PATH, wrongRealmToken);
              final var discoveryResponse = send(ctx, discovery);
              final var apiResponse = callApi(ctx, wrongRealmToken);

              assertThat(apiResponse.getStatus()).isEqualTo(401);
              assertThat(discoveryResponse.getStatus()).isEqualTo(200);
              DiscoveryDocumentSchema.assertValid(discoveryResponse.getContentAsString());
              assertThat(discovery.getSession(false)).isNull();
              assertThat(discoveryResponse.getHeaders("Set-Cookie")).isEmpty();
            });
  }

  // --- the client application --------------------------------------------------------------------

  /** Reads the document and the OpenID configuration of its one client. */
  private static Discovered discover(final AssertableWebApplicationContext ctx) throws Exception {
    assertThat(ctx).hasNotFailed();
    final var response = send(ctx, new MockHttpServletRequest("GET", DISCOVERY_PATH));
    assertThat(response.getStatus()).isEqualTo(200);
    final var body = response.getContentAsString();
    DiscoveryDocumentSchema.assertValid(body);
    final var clients = MAPPER.readTree(body).get("clients");
    assertThat(clients).as("the document must advertise one client: %s", body).hasSize(1);
    final var client = clients.get(0);

    final var issuer = client.get("issuer").asText();
    final var openIdConfiguration =
        MAPPER.readTree(httpGet(issuer.replaceAll("/$", "") + "/.well-known/openid-configuration"));
    assertThat(openIdConfiguration.get("issuer").asText()).isEqualTo(issuer);
    assertThat(openIdConfiguration.get("code_challenge_methods_supported").toString())
        .contains("S256");
    return new Discovered(client, openIdConfiguration);
  }

  /** The login of a client: the authorization request with PKCE, then the code exchange. */
  private static Tokens loginWith(final Discovered discovered, final String scope)
      throws Exception {
    final var verifier = randomVerifier();
    final var nonce = UUID.randomUUID().toString();
    final var code = authorizationCode(discovered, scope, verifier, nonce);

    final var response = exchangeCode(discovered, code, verifier);

    assertThat(response.statusCode()).as("token endpoint: %s", response.body()).isEqualTo(200);
    final var json = MAPPER.readTree(response.body());
    final var idToken = json.get("id_token").asText();
    assertThat(payloadOf(idToken).get("nonce").asText()).isEqualTo(nonce);
    return new Tokens(json.get("access_token").asText(), idToken);
  }

  /**
   * Signs in at the authorization endpoint and returns the code of the loopback redirect. The
   * request holds {@code client_id} and the {@code authorization_request} parameters of the
   * document, with the scope replaced by {@code scope}, and the values that belong to the request.
   */
  private static String authorizationCode(
      final Discovered discovered, final String scope, final String verifier, final String nonce)
      throws Exception {
    final var state = UUID.randomUUID().toString();
    final var parameters = new ArrayList<Map.Entry<String, String>>();
    parameters.add(Map.entry("response_type", "code"));
    parameters.add(Map.entry("client_id", discovered.client().get("client_id").asText()));
    discovered
        .client()
        .get("authorization_request")
        .fields()
        .forEachRemaining(
            entry -> {
              if ("scope".equals(entry.getKey())) {
                return;
              }
              // A list value, as the key resource has, is one parameter for each element.
              final var value = entry.getValue();
              if (value.isArray()) {
                value.forEach(
                    element -> parameters.add(Map.entry(entry.getKey(), element.asText())));
              } else {
                parameters.add(Map.entry(entry.getKey(), value.asText()));
              }
            });
    parameters.add(Map.entry("scope", scope));
    parameters.add(Map.entry("state", state));
    parameters.add(Map.entry("nonce", nonce));
    parameters.add(Map.entry("redirect_uri", LOOPBACK_REDIRECT));
    parameters.add(Map.entry("code_challenge", challengeOf(verifier)));
    parameters.add(Map.entry("code_challenge_method", "S256"));

    final var endpoint = discovered.openIdConfiguration().get("authorization_endpoint").asText();
    final var callback = KeycloakTestServer.signIn(endpoint + "?" + encode(parameters));

    assertThat(callback.toString()).startsWith(LOOPBACK_REDIRECT);
    final var returned = KeycloakTestServer.queryParameters(callback);
    assertThat(returned.get("state")).isEqualTo(state);
    assertThat(returned).as("Keycloak returned no code").containsKey("code");
    return returned.get("code");
  }

  /** Exchanges the code at the token endpoint. A {@code null} verifier leaves the proof out. */
  private static HttpResponse<String> exchangeCode(
      final Discovered discovered, final String code, final String verifier) throws Exception {
    final var form = new ArrayList<Map.Entry<String, String>>();
    form.add(Map.entry("grant_type", "authorization_code"));
    form.add(Map.entry("client_id", discovered.client().get("client_id").asText()));
    form.add(Map.entry("redirect_uri", LOOPBACK_REDIRECT));
    form.add(Map.entry("code", code));
    if (verifier != null) {
      form.add(Map.entry("code_verifier", verifier));
    }
    return httpClient()
        .send(
            HttpRequest.newBuilder(
                    URI.create(discovered.openIdConfiguration().get("token_endpoint").asText()))
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString(encode(form)))
                .build(),
            BodyHandlers.ofString());
  }

  private static JsonNode payloadOf(final String jwt) throws Exception {
    return MAPPER.readTree(Base64.getUrlDecoder().decode(jwt.split("\\.")[1]));
  }

  private static List<String> audiencesOf(final String token) throws Exception {
    final var audiences = new ArrayList<String>();
    final var aud = payloadOf(token).get("aud");
    if (aud != null) {
      if (aud.isArray()) {
        aud.forEach(audience -> audiences.add(audience.asText()));
      } else {
        audiences.add(aud.asText());
      }
    }
    return audiences;
  }

  // --- the application ---------------------------------------------------------------------------

  private static MockHttpServletResponse callApi(
      final AssertableWebApplicationContext ctx, final String token) throws Exception {
    return send(ctx, bearerRequest(API_PATH, token));
  }

  private static MockHttpServletRequest bearerRequest(final String path, final String token) {
    final var request = new MockHttpServletRequest("GET", path);
    request.setServletPath(path);
    request.addHeader(HttpHeaders.AUTHORIZATION, "Bearer " + token);
    return request;
  }

  private static MockHttpServletResponse send(
      final AssertableWebApplicationContext ctx, final MockHttpServletRequest request)
      throws Exception {
    final var response = new MockHttpServletResponse();
    ctx.getBean("springSecurityFilterChain", Filter.class)
        .doFilter(request, response, new MockFilterChain());
    return response;
  }

  /**
   * The application. The registration {@code c8ctl} is a public client that the document
   * advertises. Its scope holds {@code camunda-api}, and the API chain accepts that audience only.
   */
  private static WebApplicationContextRunner runner() {
    final var prefix = "camunda.security.authentication.providers.oidc.c8ctl.";
    return new WebApplicationContextRunner()
        .withUserConfiguration(ObjectMapperConfig.class, StubPaths.class, StubMemberships.class)
        .withConfiguration(
            AutoConfigurations.of(
                CamundaSecurityConfiguration.class,
                BaseSecurityConfiguration.class,
                OidcApiSecurityConfiguration.class,
                AuthFailureHandlerConfiguration.class,
                CamundaAuthenticationBeansConfiguration.class,
                OidcBeansConfiguration.class,
                OidcWebappClientBeansConfiguration.class,
                ScopedOidcInfrastructureConfiguration.class))
        .withPropertyValues(
            "camunda.security.authentication.method=oidc",
            prefix + "type=public",
            prefix + "advertise=true",
            prefix + "client-id=" + CLIENT_ID,
            prefix
                + "issuer-uri="
                + KeycloakTestServer.realmUrl(KeycloakTestServer.DISCOVERY_REALM),
            prefix + "redirect-uri={baseUrl}/sso-callback",
            prefix + "scope=openid,profile,email," + API_SCOPE,
            prefix + "resource=" + RESOURCE,
            prefix + "audiences=" + API_SCOPE,
            prefix + "user-info-enabled=false");
  }

  // --- HTTP and encoding -------------------------------------------------------------------------

  private static String httpGet(final String uri) throws Exception {
    final var response =
        httpClient()
            .send(HttpRequest.newBuilder(URI.create(uri)).GET().build(), BodyHandlers.ofString());
    assertThat(response.statusCode()).as("GET %s: %s", uri, response.body()).isEqualTo(200);
    return response.body();
  }

  private static HttpClient httpClient() {
    return HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10)).build();
  }

  private static String encode(final List<Map.Entry<String, String>> parameters) {
    return parameters.stream()
        .map(
            e ->
                URLEncoder.encode(e.getKey(), UTF_8) + "=" + URLEncoder.encode(e.getValue(), UTF_8))
        .collect(Collectors.joining("&"));
  }

  private static String randomVerifier() {
    final var bytes = new byte[32];
    new SecureRandom().nextBytes(bytes);
    return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
  }

  private static String challengeOf(final String verifier) throws Exception {
    final var digest = MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(UTF_8));
    return Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
  }

  @Configuration
  static class ObjectMapperConfig {

    @Bean
    ObjectMapper objectMapper() {
      return new ObjectMapper();
    }
  }

  @Configuration
  static class StubPaths {

    @Bean
    SecurityPathPort securityPathPort() {
      return StubSecurityPaths.builder().apiPaths("/api/**", "/.well-known/**").build();
    }
  }

  @Configuration
  static class StubMemberships {

    @Bean
    MembershipPort membershipPort() {
      return new MembershipPort() {

        @Override
        public List<String> mappingRuleIds(final MembershipQuery query) {
          return List.of();
        }

        @Override
        public List<String> groupIds(final MembershipQuery query) {
          return List.of();
        }

        @Override
        public List<String> roleIds(final MembershipQuery query) {
          return List.of();
        }

        @Override
        public List<String> tenantIds(final MembershipQuery query) {
          return List.of();
        }
      };
    }
  }

  /** The tokens of one login. */
  private record Tokens(String accessToken, String idToken) {}

  /** What a client reads before it starts: one client of the document, and its issuer metadata. */
  private record Discovered(JsonNode client, JsonNode openIdConfiguration) {

    String scope() {
      return client.get("authorization_request").get("scope").asText();
    }

    List<String> acceptedAudiences() {
      final var audiences = new ArrayList<String>();
      client.get("accepted_audiences").forEach(audience -> audiences.add(audience.asText()));
      return audiences;
    }
  }
}
