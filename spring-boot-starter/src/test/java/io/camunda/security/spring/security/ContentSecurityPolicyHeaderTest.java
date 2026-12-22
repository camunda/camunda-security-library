/*
 * Copyright Camunda Services GmbH and/or licensed to Camunda Services GmbH under
 * one or more contributor license agreements. See the NOTICE file distributed
 * with this work for additional information regarding copyright ownership.
 * Licensed under the Camunda License 1.0. You may not use this file
 * except in compliance with the Camunda License 1.0.
 */
package io.camunda.security.spring.security;

import static org.assertj.core.api.Assertions.assertThat;

import io.camunda.security.api.model.config.headers.CspDirective;
import io.camunda.security.api.model.config.headers.HeaderConfiguration;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;
import java.io.IOException;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.mock.web.MockServletContext;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.web.FilterChainProxy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.web.context.support.AnnotationConfigWebApplicationContext;

/** Checks that additional CSP sources reach the response header of a real security chain. */
class ContentSecurityPolicyHeaderTest {

  @Test
  void shouldSendTheMergedPolicyInTheResponseHeader() throws Exception {
    final var headerConfig = new HeaderConfiguration();
    headerConfig
        .getContentSecurityPolicy()
        .setAdditionalSources(Map.of(CspDirective.CONNECT_SRC, List.of("https://a.example")));

    try (var context = new AnnotationConfigWebApplicationContext()) {
      context.setServletContext(new MockServletContext());
      context.addBeanFactoryPostProcessor(
          beanFactory -> beanFactory.registerSingleton("headerConfiguration", headerConfig));
      context.register(HeaderChainConfig.class);
      context.refresh();
      final var proxy = context.getBean(FilterChainProxy.class);
      final var request = new MockHttpServletRequest(context.getServletContext(), "GET", "/");
      final var response = new MockHttpServletResponse();

      proxy.doFilter(
          request,
          response,
          new MockFilterChain() {
            @Override
            public void doFilter(final ServletRequest req, final ServletResponse res)
                throws IOException {
              res.flushBuffer();
            }
          });

      assertThat(response.getHeader("Content-Security-Policy").split(";"))
          .anySatisfy(
              directive ->
                  assertThat(directive.trim())
                      .startsWith("connect-src ")
                      .contains("https://a.example"));
    }
  }

  @Configuration
  @EnableWebSecurity
  static class HeaderChainConfig {

    @Bean
    SecurityFilterChain chain(final HttpSecurity http, final HeaderConfiguration headerConfig)
        throws Exception {
      SecurityFilterChainSupport.setupSecureHeaders(http, headerConfig);
      return http.build();
    }
  }
}
