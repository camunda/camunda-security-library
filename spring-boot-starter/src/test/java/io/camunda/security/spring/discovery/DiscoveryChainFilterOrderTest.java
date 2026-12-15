/*
 * Copyright Camunda Services GmbH and/or licensed to Camunda Services GmbH under
 * one or more contributor license agreements. See the NOTICE file distributed
 * with this work for additional information regarding copyright ownership.
 * Licensed under the Camunda License 1.0. You may not use this file
 * except in compliance with the Camunda License 1.0.
 */
package io.camunda.security.spring.discovery;

import static org.assertj.core.api.Assertions.assertThat;

import io.camunda.security.core.port.out.SecurityPathPort;
import io.camunda.security.spring.CamundaSecurityConfiguration;
import io.camunda.security.spring.security.BaseSecurityConfiguration;
import io.camunda.security.spring.testsupport.StubSecurityPaths;
import jakarta.servlet.Filter;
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
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.oauth2.jwt.BadJwtException;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.access.ExceptionTranslationFilter;
import org.springframework.security.web.access.intercept.AuthorizationFilter;
import org.springframework.security.web.authentication.AnonymousAuthenticationFilter;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.security.web.authentication.logout.LogoutFilter;
import org.springframework.security.web.authentication.ui.DefaultLoginPageGeneratingFilter;
import org.springframework.security.web.authentication.www.BasicAuthenticationFilter;
import org.springframework.security.web.context.SecurityContextHolderFilter;
import org.springframework.security.web.csrf.CsrfFilter;
import org.springframework.security.web.savedrequest.RequestCacheAwareFilter;
import org.springframework.security.web.session.ForceEagerSessionCreationFilter;
import org.springframework.security.web.session.SessionManagementFilter;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.CorsConfigurationSource;
import org.springframework.web.filter.CorsFilter;

/**
 * The order of the discovery filter among the other filters of its chain (ADR-0056, D3). A host can
 * add features to every chain with a {@code Customizer<HttpSecurity>} bean. The tests turn on each
 * feature that reads credentials, creates a session, saves a request or checks CSRF. They show that
 * the discovery chain has none of these filters in front of the discovery filter.
 *
 * <p>The effect of the header writer, of a host redirect filter and of the bearer token filter is
 * in {@link DiscoveryChainTest}. The methods that the matcher accepts are in {@link
 * DiscoveryRequestMatcherTest}: a {@code POST} never reaches the chain.
 */
class DiscoveryChainFilterOrderTest {

  private static final String DOC = "/.well-known/camunda-auth";
  private static final String CATCH_ALL_CHAIN = "protectedUnhandledPathsSecurityFilterChain";

  /** Each filter that can reject, change or save a request before the discovery filter. */
  private static final List<Class<? extends Filter>> MUST_NOT_PRECEDE =
      List.of(
          SecurityContextHolderFilter.class,
          ForceEagerSessionCreationFilter.class,
          CorsFilter.class,
          CsrfFilter.class,
          LogoutFilter.class,
          UsernamePasswordAuthenticationFilter.class,
          DefaultLoginPageGeneratingFilter.class,
          BasicAuthenticationFilter.class,
          org.springframework.security.oauth2.server.resource.web.authentication
              .BearerTokenAuthenticationFilter.class,
          RequestCacheAwareFilter.class,
          AnonymousAuthenticationFilter.class,
          SessionManagementFilter.class,
          ExceptionTranslationFilter.class,
          AuthorizationFilter.class);

  private final WebApplicationContextRunner runner =
      new WebApplicationContextRunner()
          .withUserConfiguration(Paths.class, HostFeatures.class)
          .withConfiguration(
              AutoConfigurations.of(
                  CamundaSecurityConfiguration.class, BaseSecurityConfiguration.class));

  @Test
  void hostFeaturesAreActiveInTheControlChain() {
    runner.run(
        ctx -> {
          final var control = filterClasses(ctx, CATCH_ALL_CHAIN);

          assertThat(control)
              .as("the customizer turns these features on, so the control chain has them")
              .contains(
                  org.springframework.security.oauth2.server.resource.web.authentication
                      .BearerTokenAuthenticationFilter.class,
                  BasicAuthenticationFilter.class,
                  ForceEagerSessionCreationFilter.class,
                  CorsFilter.class);
        });
  }

  @Test
  void noCredentialSessionRequestCacheOrCsrfFilterSitsBeforeTheDiscoveryFilter() {
    runner.run(
        ctx -> {
          final var filters = filterClasses(ctx, "discoverySecurityFilterChain");
          final var discovery = filters.indexOf(DiscoveryFilter.class);

          assertThat(discovery).as("the chain has the discovery filter").isGreaterThanOrEqualTo(0);
          for (final var forbidden : MUST_NOT_PRECEDE) {
            final var position = filters.indexOf(forbidden);
            assertThat(position < 0 || position > discovery)
                .as(
                    "%s must be absent or after the discovery filter, filters: %s",
                    forbidden.getSimpleName(), filters)
                .isTrue();
          }
        });
  }

  @Test
  void csrfFilterIsNotInTheDiscoveryChainAndGetAndHeadNeedNoToken() {
    runner.run(
        ctx -> {
          assertThat(filterClasses(ctx, "discoverySecurityFilterChain"))
              .doesNotContain(CsrfFilter.class);
          assertThat(send(ctx, "GET").getStatus()).isEqualTo(200);
          assertThat(send(ctx, "HEAD").getStatus()).isEqualTo(200);
        });
  }

  @Test
  void expiredBearerTokenWithAllHostFeaturesOnStillGetsTheDocumentWithNoSession() {
    runner.run(
        ctx -> {
          final var request = new MockHttpServletRequest("GET", DOC);
          request.addHeader("Authorization", "Bearer expired.token.value");

          final var response = new MockHttpServletResponse();
          filterChainProxy(ctx).doFilter(request, response, new MockFilterChain());

          assertThat(response.getStatus()).isEqualTo(200);
          assertThat(response.getHeader("Location")).isNull();
          assertThat(request.getSession(false)).isNull();
        });
  }

  // --- helpers -----------------------------------------------------------------------------------

  private static MockHttpServletResponse send(
      final AssertableWebApplicationContext ctx, final String method) throws Exception {
    final var response = new MockHttpServletResponse();
    filterChainProxy(ctx)
        .doFilter(new MockHttpServletRequest(method, DOC), response, new MockFilterChain());
    return response;
  }

  private static Filter filterChainProxy(final AssertableWebApplicationContext ctx) {
    return ctx.getBean("springSecurityFilterChain", Filter.class);
  }

  private static List<Class<?>> filterClasses(
      final AssertableWebApplicationContext ctx, final String chainBean) {
    return ctx.getBean(chainBean, SecurityFilterChain.class).getFilters().stream()
        .<Class<?>>map(Object::getClass)
        .toList();
  }

  @Configuration
  static class Paths {

    @Bean
    SecurityPathPort securityPathPort() {
      return StubSecurityPaths.builder().build();
    }
  }

  /** A host that turns on every feature that could stand in front of the discovery filter. */
  @Configuration
  static class HostFeatures {

    @Bean
    Customizer<HttpSecurity> hostHttpSecurityCustomizer() {
      return http -> {
        try {
          http.oauth2ResourceServer(oauth -> oauth.jwt(Customizer.withDefaults()))
              .httpBasic(Customizer.withDefaults())
              .formLogin(Customizer.withDefaults())
              .csrf(Customizer.withDefaults())
              .cors(Customizer.withDefaults())
              .requestCache(Customizer.withDefaults())
              .anonymous(Customizer.withDefaults())
              .logout(Customizer.withDefaults())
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

    @Bean
    CorsConfigurationSource corsConfigurationSource() {
      final var source = new org.springframework.web.cors.UrlBasedCorsConfigurationSource();
      source.registerCorsConfiguration("/**", new CorsConfiguration().applyPermitDefaultValues());
      return source;
    }
  }
}
