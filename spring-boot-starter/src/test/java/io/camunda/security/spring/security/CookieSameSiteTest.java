/*
 * Copyright Camunda Services GmbH and/or licensed to Camunda Services GmbH under
 * one or more contributor license agreements. See the NOTICE file distributed
 * with this work for additional information regarding copyright ownership.
 * Licensed under the Camunda License 1.0. You may not use this file
 * except in compliance with the Camunda License 1.0.
 */
package io.camunda.security.spring.security;

import static org.assertj.core.api.Assertions.assertThat;

import com.fasterxml.jackson.databind.ObjectMapper;
import io.camunda.security.api.context.CamundaAuthenticationProvider;
import io.camunda.security.api.context.CamundaSecurityScopeProvider;
import io.camunda.security.api.model.CamundaAuthentication;
import io.camunda.security.api.model.config.AuthenticationConfiguration;
import io.camunda.security.api.model.config.AuthenticationMethod;
import io.camunda.security.api.model.config.ScopedSecurityDescriptor;
import io.camunda.security.core.port.out.BasicAuthUserDetailsPort;
import io.camunda.security.core.port.out.SecurityPathPort;
import io.camunda.security.spring.CamundaSecurityConfiguration;
import io.camunda.security.spring.filter.OAuth2RefreshTokenFilter;
import io.camunda.security.spring.handler.AuthFailureHandlerConfiguration;
import io.camunda.security.spring.oidc.OidcBeansConfiguration;
import io.camunda.security.spring.oidc.OidcClaimsProviderConfiguration;
import io.camunda.security.spring.oidc.OidcTestServer;
import io.camunda.security.spring.oidc.OidcWebappClientBeansConfiguration;
import io.camunda.security.spring.oidc.ScopedOidcInfrastructureConfiguration;
import io.camunda.security.spring.scope.ScopedSecurityChainConfiguration;
import io.camunda.security.spring.testsupport.StubSecurityPaths;
import io.camunda.security.spring.user.UserConfiguration;
import java.util.Arrays;
import java.util.List;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.assertj.AssertableWebApplicationContext;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.context.ApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.web.FilterChainProxy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.logout.LogoutHandler;
import org.springframework.test.util.ReflectionTestUtils;

/**
 * The CSRF cookie and the cookies that logout clears get the {@code SameSite} value of {@code
 * server.servlet.session.cookie.same-site}. The default is {@code Lax}.
 */
class CookieSameSiteTest {

  private static final String BASE_PT = "/physical-tenants/a";
  private static final String SESSION_COOKIE = CamundaSecurityFilterChainConstants.SESSION_COOKIE;
  private static final String CSRF_COOKIE = CamundaSecurityFilterChainConstants.X_CSRF_TOKEN;
  private static final String SCOPED_SESSION_COOKIE = "camunda-session-physical-tenants-a";
  private static final String SCOPED_CSRF_COOKIE = "X-CSRF-TOKEN-physical-tenants-a";

  private static OidcTestServer oidcServer;

  @BeforeAll
  static void startOidcServer() throws Exception {
    oidcServer = OidcTestServer.startRsa("key-same-site");
  }

  @AfterAll
  static void stopOidcServer() {
    if (oidcServer != null) {
      oidcServer.stop();
    }
  }

  @Test
  void shouldSetLaxOnBasicChainCookiesByDefault() {
    basicRunner().run(ctx -> assertBasicChainCookies(ctx, "Lax"));
  }

  @Test
  void shouldSetConfiguredSameSiteOnBasicChainCookies() {
    basicRunner()
        .withPropertyValues("server.servlet.session.cookie.same-site=Strict")
        .run(ctx -> assertBasicChainCookies(ctx, "Strict"));
  }

  @Test
  void shouldSetConfiguredSameSiteOnOidcLogoutCookies() {
    oidcRunner()
        .withPropertyValues("server.servlet.session.cookie.same-site=Strict")
        .run(
            ctx -> {
              assertThat(ctx).hasNotFailed();
              final var proxy =
                  new FilterChainProxy(
                      List.of(
                          ctx.getBean("oidcWebappSecurityFilterChain", SecurityFilterChain.class),
                          ctx.getBean("oidcApiSecurityFilterChain", SecurityFilterChain.class)));

              final var logout = perform(proxy, "POST", "/logout");

              assertSameSite(logout, SESSION_COOKIE, "Strict");
              assertSameSite(logout, CSRF_COOKIE, "Strict");
            });
  }

  @Test
  void shouldSetConfiguredSameSiteOnOidcForcedLogoutCookies() {
    oidcRunner()
        .withPropertyValues("server.servlet.session.cookie.same-site=Strict")
        .run(
            ctx -> {
              assertThat(ctx).hasNotFailed();
              for (final var chainName :
                  List.of("oidcWebappSecurityFilterChain", "oidcApiSecurityFilterChain")) {
                // given
                final var refreshFilter =
                    ctx.getBean(chainName, SecurityFilterChain.class).getFilters().stream()
                        .filter(OAuth2RefreshTokenFilter.class::isInstance)
                        .findFirst()
                        .orElseThrow();
                final var logoutHandler =
                    (LogoutHandler) ReflectionTestUtils.getField(refreshFilter, "logoutHandler");
                final var response = new MockHttpServletResponse();

                // when
                logoutHandler.logout(new MockHttpServletRequest(), response, null);

                // then
                assertSameSite(response, SESSION_COOKIE, "Strict");
                assertSameSite(response, CSRF_COOKIE, "Strict");
              }
            });
  }

  @Test
  void shouldSetConfiguredSameSiteOnScopedOidcWebappLogoutCookies() {
    oidcRunner()
        .withConfiguration(AutoConfigurations.of(ScopedSecurityChainConfiguration.class))
        .withUserConfiguration(SingleOidcScopeProvider.class)
        .withPropertyValues("server.servlet.session.cookie.same-site=Strict")
        .run(
            ctx -> {
              assertThat(ctx).hasNotFailed();
              final var scopedWebappChain = scopedChain(ctx, "scopedWebappSecurityFilterChain-");
              final var refreshFilter =
                  scopedWebappChain.getFilters().stream()
                      .filter(OAuth2RefreshTokenFilter.class::isInstance)
                      .findFirst()
                      .orElseThrow();
              final var forcedLogoutHandler =
                  (LogoutHandler) ReflectionTestUtils.getField(refreshFilter, "logoutHandler");
              final var forcedLogout = new MockHttpServletResponse();

              // when
              final var logout =
                  perform(new FilterChainProxy(scopedWebappChain), "POST", BASE_PT + "/logout");
              forcedLogoutHandler.logout(new MockHttpServletRequest(), forcedLogout, null);

              // then
              assertSameSite(logout, SCOPED_SESSION_COOKIE, "Strict");
              assertSameSite(logout, SCOPED_CSRF_COOKIE, "Strict");
              assertSameSite(forcedLogout, SCOPED_SESSION_COOKIE, "Strict");
              assertSameSite(forcedLogout, SCOPED_CSRF_COOKIE, "Strict");
            });
  }

  @Test
  void shouldHonorConfiguredSecureOnCookiesBehindTlsTerminatingProxy() {
    basicRunner()
        .withPropertyValues(
            "server.servlet.session.cookie.same-site=None",
            "server.servlet.session.cookie.secure=true")
        .run(
            ctx -> {
              assertThat(ctx).hasNotFailed();
              final var proxy =
                  new FilterChainProxy(
                      List.of(
                          ctx.getBean(
                              "basicAuthWebappSecurityFilterChain", SecurityFilterChain.class),
                          scopedChain(ctx, "scopedWebappSecurityFilterChain-")));

              // when
              final var responses =
                  List.of(
                      perform(proxy, "GET", "/login"),
                      perform(proxy, "POST", "/logout"),
                      perform(proxy, "GET", BASE_PT + "/login"),
                      perform(proxy, "POST", BASE_PT + "/logout"));

              // then
              assertThat(responses)
                  .flatExtracting(response -> Arrays.asList(response.getCookies()))
                  .filteredOn(cookie -> !cookie.getName().startsWith("camunda-session"))
                  .isNotEmpty()
                  .allSatisfy(
                      cookie -> {
                        assertThat(cookie.getSecure()).as(cookie.getName()).isTrue();
                        assertThat(cookie.getAttribute("SameSite"))
                            .as(cookie.getName())
                            .isEqualTo("None");
                      });
              assertThat(responses.get(1).getCookie(SESSION_COOKIE).getSecure()).isTrue();
              assertThat(responses.get(3).getCookie(SCOPED_SESSION_COOKIE).getSecure()).isTrue();
            });
  }

  private static void assertBasicChainCookies(
      final AssertableWebApplicationContext ctx, final String expectedSameSite) throws Exception {
    assertThat(ctx).hasNotFailed();
    final var proxy =
        new FilterChainProxy(
            List.of(
                ctx.getBean("basicAuthWebappSecurityFilterChain", SecurityFilterChain.class),
                ctx.getBean("basicAuthApiSecurityFilterChain", SecurityFilterChain.class),
                scopedChain(ctx, "scopedWebappSecurityFilterChain-"),
                scopedChain(ctx, "scopedApiSecurityFilterChain-")));

    assertSameSite(perform(proxy, "GET", "/login"), CSRF_COOKIE, expectedSameSite);
    final var logout = perform(proxy, "POST", "/logout");
    assertSameSite(logout, SESSION_COOKIE, expectedSameSite);
    assertSameSite(logout, CSRF_COOKIE, expectedSameSite);

    assertSameSite(perform(proxy, "GET", BASE_PT + "/login"), SCOPED_CSRF_COOKIE, expectedSameSite);
    final var scopedLogout = perform(proxy, "POST", BASE_PT + "/logout");
    assertSameSite(scopedLogout, SCOPED_SESSION_COOKIE, expectedSameSite);
    assertSameSite(scopedLogout, SCOPED_CSRF_COOKIE, expectedSameSite);
  }

  private static MockHttpServletResponse perform(
      final FilterChainProxy proxy, final String method, final String path) throws Exception {
    final var request = new MockHttpServletRequest(method, path);
    final var response = new MockHttpServletResponse();
    proxy.doFilter(request, response, new MockFilterChain());
    return response;
  }

  private static void assertSameSite(
      final MockHttpServletResponse response,
      final String cookieName,
      final String expectedSameSite) {
    final var cookies =
        Arrays.stream(response.getCookies())
            .filter(cookie -> cookie.getName().equals(cookieName))
            .toList();
    assertThat(cookies).as("cookies named " + cookieName).isNotEmpty();
    assertThat(cookies)
        .as("cookies named " + cookieName)
        .allSatisfy(
            cookie -> assertThat(cookie.getAttribute("SameSite")).isEqualTo(expectedSameSite));
  }

  private static SecurityFilterChain scopedChain(
      final ApplicationContext ctx, final String beanNamePrefix) {
    final var name =
        Arrays.stream(ctx.getBeanNamesForType(SecurityFilterChain.class))
            .filter(n -> n.startsWith(beanNamePrefix))
            .findFirst()
            .orElseThrow();
    return ctx.getBean(name, SecurityFilterChain.class);
  }

  private static WebApplicationContextRunner basicRunner() {
    return new WebApplicationContextRunner()
        .withUserConfiguration(
            ObjectMapperConfig.class,
            StubPaths.class,
            StubUserDetailsPort.class,
            SingleBasicScopeProvider.class)
        .withConfiguration(
            AutoConfigurations.of(
                CamundaSecurityConfiguration.class,
                BaseSecurityConfiguration.class,
                BasicAuthWebappSecurityConfiguration.class,
                BasicAuthApiSecurityConfiguration.class,
                AuthFailureHandlerConfiguration.class,
                UserConfiguration.class,
                ScopedSecurityChainConfiguration.class))
        .withPropertyValues("camunda.security.authentication.method=basic");
  }

  private static WebApplicationContextRunner oidcRunner() {
    return new WebApplicationContextRunner()
        .withUserConfiguration(ObjectMapperConfig.class, StubPaths.class, StubAuthProvider.class)
        .withConfiguration(
            AutoConfigurations.of(
                CamundaSecurityConfiguration.class,
                BaseSecurityConfiguration.class,
                OidcWebappSecurityConfiguration.class,
                OidcApiSecurityConfiguration.class,
                AuthFailureHandlerConfiguration.class,
                OidcBeansConfiguration.class,
                OidcWebappClientBeansConfiguration.class,
                OidcClaimsProviderConfiguration.class,
                ScopedOidcInfrastructureConfiguration.class,
                UserConfiguration.class))
        .withPropertyValues(
            "camunda.security.authentication.method=oidc",
            "camunda.security.authentication.oidc.issuer-uri=" + oidcServer.issuerUri(),
            "camunda.security.authentication.oidc.client-id=test-client",
            "camunda.security.authentication.oidc.client-secret=secret",
            "camunda.security.authentication.oidc.redirect-uri=http://localhost/sso-callback");
  }

  @Configuration
  static class SingleBasicScopeProvider {

    @Bean
    CamundaSecurityScopeProvider singleBasicScope() {
      return () ->
          List.of(new ScopedSecurityDescriptor(BASE_PT, new AuthenticationConfiguration()));
    }
  }

  @Configuration
  static class SingleOidcScopeProvider {

    @Bean
    CamundaSecurityScopeProvider singleOidcScope() {
      final var authentication = new AuthenticationConfiguration();
      authentication.setMethod(AuthenticationMethod.OIDC);
      authentication.setOidc(oidcServer.oidcConfiguration("scoped-client"));
      return () -> List.of(new ScopedSecurityDescriptor(BASE_PT, authentication));
    }
  }

  @Configuration
  static class StubPaths {

    @Bean
    SecurityPathPort securityPathPort() {
      return StubSecurityPaths.builder().build();
    }
  }

  @Configuration
  static class StubUserDetailsPort {

    @Bean
    BasicAuthUserDetailsPort userDetailsPort() {
      return username -> null;
    }
  }

  @Configuration
  static class StubAuthProvider {

    @Bean
    CamundaAuthenticationProvider camundaAuthenticationProvider() {
      return CamundaAuthentication::anonymous;
    }
  }

  @Configuration
  static class ObjectMapperConfig {

    @Bean
    ObjectMapper objectMapper() {
      return new ObjectMapper();
    }
  }
}
