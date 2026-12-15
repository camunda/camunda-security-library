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
import io.camunda.security.api.model.config.ScopedSecurityDescriptor;
import io.camunda.security.api.model.config.oidc.OidcConfiguration;
import io.camunda.security.core.port.out.SecurityPathPort;
import io.camunda.security.spring.CamundaSecurityConfiguration;
import io.camunda.security.spring.scope.ScopedSecurityDescriptors;
import io.camunda.security.spring.security.BaseSecurityConfiguration;
import io.camunda.security.spring.security.HttpsRedirectCustomizer;
import io.camunda.security.spring.security.SecurityHeadersCustomizer;
import io.camunda.security.spring.testsupport.StubSecurityPaths;
import jakarta.servlet.Filter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.assertj.AssertableWebApplicationContext;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.oauth2.jwt.BadJwtException;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.server.resource.web.authentication.BearerTokenAuthenticationFilter;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.context.SecurityContextHolderFilter;
import org.springframework.security.web.header.HeaderWriterFilter;
import org.springframework.security.web.header.writers.StaticHeadersWriter;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * The discovery chain in the whole filter chain proxy of Spring Security (ADR-0056). Each request
 * goes through all the chains of the context, so the tests also show that no other chain claims the
 * path first.
 */
class DiscoveryChainTest {

  private static final ObjectMapper MAPPER = new ObjectMapper();
  private static final String DOC = "/.well-known/camunda-auth";

  private static final String[] ROOT_OIDC = {
    "camunda.security.authentication.method=oidc",
    "camunda.security.authentication.providers.oidc.root-cli.type=public",
    "camunda.security.authentication.providers.oidc.root-cli.advertise=true",
    "camunda.security.authentication.providers.oidc.root-cli.client-id=root-client",
    "camunda.security.authentication.providers.oidc.root-cli.issuer-uri=https://root.example.com",
    "camunda.security.authentication.providers.oidc.root-cli.jwk-set-uri=https://root.example.com/jwks",
    "camunda.security.authentication.providers.oidc.root-cli.authorization-uri=https://root.example.com/auth",
    "camunda.security.authentication.providers.oidc.root-cli.token-uri=https://root.example.com/token",
    "camunda.security.authentication.providers.oidc.root-cli.redirect-uri={baseUrl}/sso-callback"
  };

  private final WebApplicationContextRunner runner =
      new WebApplicationContextRunner()
          .withUserConfiguration(Paths.class)
          .withConfiguration(
              AutoConfigurations.of(
                  CamundaSecurityConfiguration.class, BaseSecurityConfiguration.class));

  private final WebApplicationContextRunner withScopes =
      runner.withUserConfiguration(Scopes.class).withPropertyValues(ROOT_OIDC);

  // --- the documents -----------------------------------------------------------------------------

  @Test
  void rootAndTwoScopesEachServeTheirOwnDocument() {
    withScopes.run(
        ctx -> {
          assertThat(clientId(get(ctx, "GET", DOC))).isEqualTo("root-client");
          assertThat(clientId(get(ctx, "GET", "/scopes/a" + DOC))).isEqualTo("client-a");
          assertThat(clientId(get(ctx, "GET", "/scopes/b" + DOC))).isEqualTo("client-b");
          assertThat(issuer(get(ctx, "GET", "/scopes/a" + DOC))).isEqualTo("https://a.example.com");
          assertThat(issuer(get(ctx, "GET", "/scopes/b" + DOC))).isEqualTo("https://b.example.com");
          for (final var path : List.of(DOC, "/scopes/a" + DOC, "/scopes/b" + DOC)) {
            DiscoveryDocumentSchema.assertValid(get(ctx, "GET", path).getContentAsString());
          }
        });
  }

  @Test
  void servesBelowTheServletContextPath() {
    withScopes.run(
        ctx -> {
          final var root = get(ctx, "GET", "/orchestration", DOC);
          final var scope = get(ctx, "GET", "/orchestration", "/scopes/a" + DOC);

          assertThat(root.getStatus()).isEqualTo(200);
          assertThat(clientId(root)).isEqualTo("root-client");
          assertThat(clientId(scope)).isEqualTo("client-a");
        });
  }

  @Test
  void unknownBasePathAnswers404EvenWithTheCatchAllOff() {
    withScopes
        .withPropertyValues(
            "camunda.security.authentication.catch-all-unhandled-paths-enabled=false")
        .run(
            ctx -> {
              assertThat(get(ctx, "GET", "/scopes/zzz" + DOC).getStatus()).isEqualTo(404);
              assertThat(get(ctx, "GET", "/other/deeper" + DOC).getStatus()).isEqualTo(404);
              assertThat(get(ctx, "GET", DOC).getStatus()).isEqualTo(200);
            });
  }

  @Test
  void unknownBasePathAnswers404WithTheCatchAllOn() {
    withScopes.run(
        ctx -> assertThat(get(ctx, "GET", "/scopes/zzz" + DOC).getStatus()).isEqualTo(404));
  }

  @Test
  void onlyTheRootHasADocumentWhenThereIsNoScopesBean() {
    runner
        .withPropertyValues(ROOT_OIDC)
        .run(
            ctx -> {
              assertThat(clientId(get(ctx, "GET", DOC))).isEqualTo("root-client");
              assertThat(get(ctx, "GET", "/scopes/a" + DOC).getStatus()).isEqualTo(404);
            });
  }

  // --- the matching ------------------------------------------------------------------------------

  @Test
  void postTrailingSlashAndOtherCaseDoNotMatchTheChain() {
    withScopes.run(
        ctx -> {
          assertThat(get(ctx, "POST", DOC).getContentAsString()).doesNotContain("root-client");
          assertThat(get(ctx, "GET", DOC + "/").getContentAsString()).doesNotContain("root-client");
          assertThat(get(ctx, "GET", "/.Well-Known/camunda-auth").getContentAsString())
              .doesNotContain("root-client");
          assertThat(get(ctx, "GET", "/.well-known/Camunda-Auth").getContentAsString())
              .doesNotContain("root-client");
          assertThat(get(ctx, "POST", DOC).getStatus()).isNotEqualTo(200);
          assertThat(get(ctx, "GET", DOC + "/").getStatus()).isNotEqualTo(200);
        });
  }

  // --- the response ------------------------------------------------------------------------------

  @Test
  void responseHasTheStatusAndTheHeaders() {
    withScopes.run(
        ctx -> {
          final var response = get(ctx, "GET", DOC);

          assertThat(response.getStatus()).isEqualTo(200);
          assertThat(response.getHeader("Content-Type")).isEqualTo("application/json");
          assertThat(response.getHeaders("Cache-Control")).containsExactly("public, max-age=300");
          DiscoveryDocumentSchema.assertValid(response.getContentAsString());
        });
  }

  @Test
  void headHasTheHeadersAndNoBody() {
    withScopes.run(
        ctx -> {
          final var response = get(ctx, "HEAD", DOC);

          assertThat(response.getStatus()).isEqualTo(200);
          assertThat(response.getHeader("Content-Type")).isEqualTo("application/json");
          assertThat(response.getHeaders("Cache-Control")).containsExactly("public, max-age=300");
          assertThat(response.getContentAsByteArray()).isEmpty();
        });
  }

  // --- no authentication, no session -------------------------------------------------------------

  @Test
  void answersWithNoAuthorizationHeader() {
    withScopes.run(ctx -> assertThat(get(ctx, "GET", DOC).getStatus()).isEqualTo(200));
  }

  @Test
  void answersWithAnExpiredBearerTokenWhileAHostCustomizerReadsBearerTokens() {
    withScopes
        .withUserConfiguration(HostCustomizers.class)
        .run(
            ctx -> {
              final var discovery = withBearer("GET", DOC);
              final var control = withBearer("GET", "/other");

              final var response = send(ctx, discovery);

              assertThat(response.getStatus()).isEqualTo(200);
              assertThat(clientId(response)).isEqualTo("root-client");
              assertThat(send(ctx, control).getStatus()).isEqualTo(401);
            });
  }

  @Test
  void filterSitsBeforeTheBearerTokenFilter() {
    withScopes
        .withUserConfiguration(HostCustomizers.class)
        .run(
            ctx -> {
              final var chain =
                  ctx.getBean("discoverySecurityFilterChain", SecurityFilterChain.class);
              final var filters = chain.getFilters().stream().map(Object::getClass).toList();

              assertThat(filters).contains(BearerTokenAuthenticationFilter.class);
              assertThat(filters.indexOf(DiscoveryFilter.class))
                  .isLessThan(filters.indexOf(BearerTokenAuthenticationFilter.class));
            });
  }

  @Test
  void createsNoSessionWhileAHostCustomizerCreatesSessionsForOtherRequests() {
    withScopes
        .withUserConfiguration(HostCustomizers.class)
        .run(
            ctx -> {
              final var discovery = new MockHttpServletRequest("GET", DOC);
              final var control = new MockHttpServletRequest("GET", "/other");

              final var response = send(ctx, discovery);
              send(ctx, control);

              assertThat(control.getSession(false)).as("control request has a session").isNotNull();
              assertThat(discovery.getSession(false)).isNull();
              assertThat(response.getHeaders("Set-Cookie")).isEmpty();
            });
  }

  // --- the host settings -------------------------------------------------------------------------

  @Test
  void httpsRedirectCustomizerAppliesToTheDiscoveryPath() {
    withScopes
        .withUserConfiguration(HostHttpsRedirect.class)
        .run(
            ctx -> {
              final var response = get(ctx, "GET", DOC);

              assertThat(response.getStatus()).isEqualTo(302);
              assertThat(response.getHeader("Location")).startsWith("https://");
            });
  }

  @Test
  void headerSettingAndHeadersCustomizerApplyToTheDiscoveryPath() {
    withScopes
        .withUserConfiguration(HostHeaders.class)
        .withPropertyValues("camunda.security.http-headers.frame-options.mode=SAMEORIGIN")
        .run(
            ctx -> {
              final var response = get(ctx, "GET", DOC);

              assertThat(response.getStatus()).isEqualTo(200);
              assertThat(response.getHeader("X-Frame-Options")).isEqualTo("SAMEORIGIN");
              assertThat(response.getHeader("X-Test")).isEqualTo("1");
              assertThat(response.getHeader("X-Content-Type-Options")).isEqualTo("nosniff");
              assertThat(response.getHeaders("Cache-Control"))
                  .containsExactly("public, max-age=300");
            });
  }

  @Test
  void hostCustomizerThatTurnsTheHeadersOffKeepsThemOffOnTheDiscoveryPath() {
    withScopes
        .withUserConfiguration(HostHeadersOff.class)
        .run(
            ctx -> {
              final var response = get(ctx, "GET", DOC);

              assertThat(response.getStatus()).isEqualTo(200);
              assertThat(response.getHeader("X-Content-Type-Options")).isNull();
              assertThat(response.getHeader("X-Frame-Options")).isNull();
              assertThat(response.getHeaders("Cache-Control"))
                  .containsExactly("public, max-age=300");
            });
  }

  @Test
  void headersApplyToTheNotFoundAndHeadResponsesToo() {
    withScopes
        .withUserConfiguration(HostHeaders.class)
        .withPropertyValues("camunda.security.http-headers.frame-options.mode=SAMEORIGIN")
        .run(
            ctx -> {
              final var notFound = get(ctx, "GET", "/scopes/zzz" + DOC);
              final var head = get(ctx, "HEAD", DOC);

              assertThat(notFound.getStatus()).isEqualTo(404);
              assertThat(notFound.getHeader("X-Frame-Options")).isEqualTo("SAMEORIGIN");
              assertThat(notFound.getHeader("X-Test")).isEqualTo("1");
              assertThat(notFound.getHeader("X-Content-Type-Options")).isEqualTo("nosniff");
              assertThat(notFound.getHeaders("Cache-Control")).containsExactly("no-store");
              assertThat(head.getStatus()).isEqualTo(200);
              assertThat(head.getHeader("X-Frame-Options")).isEqualTo("SAMEORIGIN");
              assertThat(head.getHeader("X-Content-Type-Options")).isEqualTo("nosniff");
              assertThat(head.getHeaders("Cache-Control")).containsExactly("public, max-age=300");
            });
  }

  @Test
  void headerWriterAndHostRedirectFiltersSitBeforeTheDiscoveryFilter() {
    withScopes
        .withUserConfiguration(HostHttpsRedirect.class)
        .run(
            ctx -> {
              final var filters = filterClasses(ctx, "discoverySecurityFilterChain");

              assertThat(filters.indexOf(HeaderWriterFilter.class))
                  .isGreaterThanOrEqualTo(0)
                  .isLessThan(filters.indexOf(DiscoveryFilter.class));
              assertThat(filters.indexOf(RedirectToHttps.class))
                  .isGreaterThanOrEqualTo(0)
                  .isLessThan(filters.indexOf(DiscoveryFilter.class));
            });
  }

  // --- the methods -------------------------------------------------------------------------------

  @Test
  void oidcMethodServesTheClients() {
    withScopes.run(ctx -> assertThat(clients(get(ctx, "GET", DOC))).hasSize(1));
  }

  @Test
  void basicMethodServesNoClients() {
    runner
        .withUserConfiguration(Scopes.class)
        .withPropertyValues(ROOT_OIDC)
        .withPropertyValues("camunda.security.authentication.method=basic")
        .run(
            ctx -> {
              final var response = get(ctx, "GET", DOC);
              assertThat(response.getStatus()).isEqualTo(200);
              assertThat(clients(response)).isEmpty();
              DiscoveryDocumentSchema.assertValid(response.getContentAsString());
            });
  }

  @Test
  void noMethodServesNoClients() {
    runner.run(
        ctx -> {
          final var response = get(ctx, "GET", DOC);
          assertThat(response.getStatus()).isEqualTo(200);
          assertThat(clients(response)).isEmpty();
          DiscoveryDocumentSchema.assertValid(response.getContentAsString());
        });
  }

  // --- the host chains ---------------------------------------------------------------------------

  @Test
  void chainIsActiveWhenTheHostDefinesItsOwnChains() {
    withScopes
        .withUserConfiguration(HostChains.class)
        .run(
            ctx -> {
              assertThat(clientId(get(ctx, "GET", DOC))).isEqualTo("root-client");
              assertThat(clientId(get(ctx, "GET", "/scopes/a" + DOC))).isEqualTo("client-a");
              assertThat(get(ctx, "GET", "/other").getStatus()).isEqualTo(403);
            });
  }

  @Test
  void chainIsAlwaysThereAndCannotBeReplaced() {
    runner.run(ctx -> assertThat(ctx).hasBean("discoverySecurityFilterChain"));
  }

  // --- helpers -----------------------------------------------------------------------------------

  private static MockHttpServletResponse get(
      final AssertableWebApplicationContext ctx, final String method, final String path)
      throws Exception {
    return get(ctx, method, "", path);
  }

  private static MockHttpServletResponse get(
      final AssertableWebApplicationContext ctx,
      final String method,
      final String contextPath,
      final String path)
      throws Exception {
    final var request = new MockHttpServletRequest(method, contextPath + path);
    request.setContextPath(contextPath);
    return send(ctx, request);
  }

  private static MockHttpServletResponse send(
      final AssertableWebApplicationContext ctx, final MockHttpServletRequest request)
      throws Exception {
    final var response = new MockHttpServletResponse();
    ctx.getBean("springSecurityFilterChain", Filter.class)
        .doFilter(request, response, new MockFilterChain());
    return response;
  }

  private static List<Class<?>> filterClasses(
      final AssertableWebApplicationContext ctx, final String chainBean) {
    return ctx.getBean(chainBean, SecurityFilterChain.class).getFilters().stream()
        .<Class<?>>map(Object::getClass)
        .toList();
  }

  private static MockHttpServletRequest withBearer(final String method, final String path) {
    final var request = new MockHttpServletRequest(method, path);
    request.addHeader("Authorization", "Bearer expired.token.value");
    return request;
  }

  private static JsonNode json(final MockHttpServletResponse response) throws Exception {
    return MAPPER.readTree(response.getContentAsString());
  }

  private static JsonNode clients(final MockHttpServletResponse response) throws Exception {
    return json(response).get("clients");
  }

  private static String clientId(final MockHttpServletResponse response) throws Exception {
    return clients(response).get(0).get("client_id").textValue();
  }

  private static String issuer(final MockHttpServletResponse response) throws Exception {
    return clients(response).get(0).get("issuer").textValue();
  }

  private static ScopedSecurityDescriptor scope(final String basePath, final String name) {
    final var authentication = new AuthenticationConfiguration();
    authentication.setMethod(AuthenticationMethod.OIDC);
    authentication
        .getProviders()
        .getOidc()
        .put(
            "cli-" + name,
            OidcConfiguration.builder()
                .type("public")
                .advertise(true)
                .clientId("client-" + name)
                .issuerUri("https://" + name + ".example.com")
                .jwkSetUri("https://" + name + ".example.com/jwks")
                .authorizationUri("https://" + name + ".example.com/auth")
                .tokenUri("https://" + name + ".example.com/token")
                .redirectUri("{baseUrl}/sso-callback")
                .build());
    return new ScopedSecurityDescriptor(basePath, authentication);
  }

  @Configuration
  static class Paths {

    @Bean
    SecurityPathPort securityPathPort() {
      return StubSecurityPaths.builder().build();
    }
  }

  @Configuration
  static class Scopes {

    @Bean
    ScopedSecurityDescriptors scopedSecurityDescriptors() {
      return ScopedSecurityDescriptors.of(
          List.of(scope("/scopes/a", "a"), scope("/scopes/b", "b")));
    }
  }

  /** Customizers that apply to every chain, as a host app can register them. */
  @Configuration
  static class HostCustomizers {

    @Bean
    Customizer<HttpSecurity> hostHttpSecurityCustomizer() {
      return http -> {
        try {
          http.oauth2ResourceServer(oauth -> oauth.jwt(Customizer.withDefaults()))
              .sessionManagement(
                  session -> session.sessionCreationPolicy(SessionCreationPolicy.ALWAYS));
        } catch (final Exception e) {
          throw new IllegalStateException(e);
        }
      };
    }

    @Bean
    JwtDecoder expiredTokenDecoder() {
      return token -> {
        throw new BadJwtException("Jwt expired");
      };
    }
  }

  @Configuration
  static class HostHttpsRedirect {

    @Bean
    HttpsRedirectCustomizer httpsRedirectCustomizer() {
      return http -> http.addFilterBefore(new RedirectToHttps(), SecurityContextHolderFilter.class);
    }
  }

  /** Redirects each request that is not secure, as the example of the adopter guide does. */
  static final class RedirectToHttps extends OncePerRequestFilter {

    @Override
    protected void doFilterInternal(
        final HttpServletRequest request,
        final HttpServletResponse response,
        final FilterChain chain)
        throws ServletException, IOException {
      if (request.isSecure()) {
        chain.doFilter(request, response);
        return;
      }
      response.sendRedirect("https://localhost" + request.getRequestURI());
    }
  }

  @Configuration
  static class HostHeaders {

    @Bean
    SecurityHeadersCustomizer extraHeader() {
      return http ->
          http.headers(headers -> headers.addHeaderWriter(new StaticHeadersWriter("X-Test", "1")));
    }
  }

  @Configuration
  static class HostHeadersOff {

    @Bean
    SecurityHeadersCustomizer headersOff() {
      return http -> http.headers(AbstractHttpConfigurer::disable);
    }
  }

  @Configuration
  static class HostChains {

    @Bean
    SecurityFilterChain hostCatchAll(final HttpSecurity http) throws Exception {
      return http.securityMatcher("/host/**")
          .authorizeHttpRequests(auth -> auth.anyRequest().denyAll())
          .build();
    }

    @Bean
    @org.springframework.core.annotation.Order(0)
    SecurityFilterChain hostOrderedFirst(final HttpSecurity http) throws Exception {
      return http.securityMatcher("/**")
          .authorizeHttpRequests(auth -> auth.anyRequest().denyAll())
          .build();
    }
  }
}
