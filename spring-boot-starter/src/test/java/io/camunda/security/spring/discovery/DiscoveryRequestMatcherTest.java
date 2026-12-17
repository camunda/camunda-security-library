/*
 * Copyright Camunda Services GmbH and/or licensed to Camunda Services GmbH under
 * one or more contributor license agreements. See the NOTICE file distributed
 * with this work for additional information regarding copyright ownership.
 * Licensed under the Camunda License 1.0. You may not use this file
 * except in compliance with the Camunda License 1.0.
 */
package io.camunda.security.spring.discovery;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;

/** Matches the requests for the discovery document (ADR-0056, D3). */
class DiscoveryRequestMatcherTest {

  private final DiscoveryRequestMatcher matcher =
      new DiscoveryRequestMatcher(PathPatternRequestMatcher.withDefaults());

  static Stream<Arguments> matching() {
    return Stream.of(
        Arguments.of("GET", "/.well-known/camunda-auth", ""),
        Arguments.of("HEAD", "/.well-known/camunda-auth", ""),
        Arguments.of(
            "GET", "/physical-tenants/t1/.well-known/camunda-auth", "/physical-tenants/t1"),
        Arguments.of("GET", "/a/b/c/.well-known/camunda-auth", "/a/b/c"),
        Arguments.of("GET", "/scopes/%61/.well-known/camunda-auth", "/scopes/a"));
  }

  @ParameterizedTest
  @MethodSource("matching")
  void shouldMatchAndGiveTheBasePath(
      final String method, final String path, final String expectedBasePath) {
    final var request = new MockHttpServletRequest(method, path);

    assertThat(matcher.matches(request)).isTrue();
    assertThat(matcher.basePath(request)).contains(expectedBasePath);
  }

  static Stream<Arguments> notMatching() {
    return Stream.of(
        Arguments.of("POST", "/.well-known/camunda-auth"),
        Arguments.of("PUT", "/.well-known/camunda-auth"),
        Arguments.of("OPTIONS", "/.well-known/camunda-auth"),
        Arguments.of("get", "/.well-known/camunda-auth"),
        Arguments.of("GET", "/.well-known/camunda-auth/"),
        Arguments.of("GET", "/.Well-Known/camunda-auth"),
        Arguments.of("GET", "/.well-known/Camunda-Auth"),
        Arguments.of("GET", "/x.well-known/camunda-auth"),
        Arguments.of("GET", "//.well-known/camunda-auth"),
        Arguments.of("GET", "/a//.well-known/camunda-auth"),
        Arguments.of("GET", "/.well-known/camunda-auth%2F"),
        Arguments.of("GET", "/.well-known/camunda-auth/extra"),
        Arguments.of("GET", "/.well-known/openid-configuration"),
        Arguments.of("GET", "/"));
  }

  @ParameterizedTest
  @MethodSource("notMatching")
  void shouldNotMatch(final String method, final String path) {
    final var request = new MockHttpServletRequest(method, path);

    assertThat(matcher.matches(request)).isFalse();
    assertThat(matcher.basePath(request)).isEmpty();
  }

  @Test
  void shouldIgnoreTheServletContextPath() {
    final var request =
        new MockHttpServletRequest(
            "GET", "/orchestration/physical-tenants/t1/.well-known/camunda-auth");
    request.setContextPath("/orchestration");

    assertThat(matcher.basePath(request)).contains("/physical-tenants/t1");
  }

  @Test
  void shouldIgnoreTheServletPathOfTheBuilder() {
    final var withBasePath =
        new DiscoveryRequestMatcher(PathPatternRequestMatcher.withDefaults().basePath("/api"));
    final var request = new MockHttpServletRequest("GET", "/api/t1/.well-known/camunda-auth");

    assertThat(withBasePath.basePath(request)).contains("/t1");
  }
}
