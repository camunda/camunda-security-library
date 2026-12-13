/*
 * Copyright Camunda Services GmbH and/or licensed to Camunda Services GmbH under
 * one or more contributor license agreements. See the NOTICE file distributed
 * with this work for additional information regarding copyright ownership.
 * Licensed under the Camunda License 1.0. You may not use this file
 * except in compliance with the Camunda License 1.0.
 */
package io.camunda.security.spring.discovery;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import jakarta.servlet.FilterChain;
import java.nio.charset.StandardCharsets;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;

/** Writes the discovery document (ADR-0056, D3). */
@ExtendWith(MockitoExtension.class)
class DiscoveryFilterTest {

  @Mock private FilterChain filterChain;
  @Mock private DiscoveryDocuments documents;

  private DiscoveryFilter filter() {
    return new DiscoveryFilter(
        new DiscoveryRequestMatcher(PathPatternRequestMatcher.withDefaults()), documents);
  }

  @Test
  void shouldFallThroughForAnotherPath() throws Exception {
    final var request = new MockHttpServletRequest("GET", "/other");
    final var response = new MockHttpServletResponse();

    filter().doFilter(request, response, filterChain);

    verify(filterChain).doFilter(request, response);
  }

  @Test
  void shouldWriteTheDocumentWithTheHeaders() throws Exception {
    when(documents.find("")).thenReturn(Optional.of("{}".getBytes(StandardCharsets.UTF_8)));
    final var request = new MockHttpServletRequest("GET", "/.well-known/camunda-auth");
    final var response = new MockHttpServletResponse();

    filter().doFilter(request, response, filterChain);

    assertThat(response.getStatus()).isEqualTo(200);
    assertThat(response.getHeader("Content-Type")).isEqualTo("application/json");
    assertThat(response.getHeader("Cache-Control")).isEqualTo("public, max-age=300");
    assertThat(response.getContentLength()).isEqualTo(2);
    assertThat(response.getContentAsString()).isEqualTo("{}");
    verify(filterChain, never()).doFilter(request, response);
  }

  @Test
  void shouldWriteNoBodyForHead() throws Exception {
    when(documents.find("")).thenReturn(Optional.of("{}".getBytes(StandardCharsets.UTF_8)));
    final var request = new MockHttpServletRequest("HEAD", "/.well-known/camunda-auth");
    final var response = new MockHttpServletResponse();

    filter().doFilter(request, response, filterChain);

    assertThat(response.getStatus()).isEqualTo(200);
    assertThat(response.getHeader("Cache-Control")).isEqualTo("public, max-age=300");
    assertThat(response.getContentLength()).isEqualTo(2);
    assertThat(response.getContentAsByteArray()).isEmpty();
  }

  @Test
  void shouldAnswer404ForAnUnknownBasePath() throws Exception {
    when(documents.find("/nope")).thenReturn(Optional.empty());
    final var request = new MockHttpServletRequest("GET", "/nope/.well-known/camunda-auth");
    final var response = new MockHttpServletResponse();

    filter().doFilter(request, response, filterChain);

    assertThat(response.getStatus()).isEqualTo(404);
    assertThat(response.getHeader("Cache-Control")).isEqualTo("no-store");
    assertThat(response.getContentAsByteArray()).isEmpty();
    verify(filterChain, never()).doFilter(request, response);
  }
}
