/*
 * Copyright Camunda Services GmbH and/or licensed to Camunda Services GmbH under
 * one or more contributor license agreements. See the NOTICE file distributed
 * with this work for additional information regarding copyright ownership.
 * Licensed under the Camunda License 1.0. You may not use this file
 * except in compliance with the Camunda License 1.0.
 */
package io.camunda.security.spring.discovery;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Writes the discovery document (ADR-0056). The filter is the only filter with a task in the
 * discovery chain. It answers the request itself and does not call the rest of the chain.
 *
 * <p>The filter answers 404 for a base path that has no document. It writes the status itself, so
 * the answer is the same when the catch-all chain is off.
 *
 * <p>A request rewrite filter, for example the default-tenant rewrite of issue 213, must not change
 * the discovery path. The base path of the request selects the document. A rewrite of the path
 * gives the document of the wrong scope, or no document.
 */
public final class DiscoveryFilter extends OncePerRequestFilter {

  private static final String JSON = "application/json";
  private static final String CACHE_CONTROL_VALUE = "public, max-age=300";

  private final DiscoveryRequestMatcher matcher;
  private final DiscoveryDocuments documents;

  /**
   * @param matcher recognizes a request for the discovery document and gives its base path
   * @param documents the documents that the filter serves
   */
  public DiscoveryFilter(
      final DiscoveryRequestMatcher matcher, final DiscoveryDocuments documents) {
    this.matcher = matcher;
    this.documents = documents;
  }

  @Override
  protected void doFilterInternal(
      final HttpServletRequest request,
      final HttpServletResponse response,
      final FilterChain filterChain)
      throws ServletException, IOException {
    final var basePath = matcher.basePath(request);
    if (basePath.isEmpty()) {
      filterChain.doFilter(request, response);
      return;
    }
    final var document = documents.find(basePath.get());
    if (document.isEmpty()) {
      response.setStatus(HttpServletResponse.SC_NOT_FOUND);
      response.setHeader("Cache-Control", "no-store");
      return;
    }
    write(request, response, document.get());
  }

  private static void write(
      final HttpServletRequest request, final HttpServletResponse response, final byte[] body)
      throws IOException {
    response.setStatus(HttpServletResponse.SC_OK);
    response.setContentType(JSON);
    response.setHeader("Cache-Control", CACHE_CONTROL_VALUE);
    response.setContentLength(body.length);
    if (!"HEAD".equals(request.getMethod())) {
      response.getOutputStream().write(body);
    }
  }
}
