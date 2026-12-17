/*
 * Copyright Camunda Services GmbH and/or licensed to Camunda Services GmbH under
 * one or more contributor license agreements. See the NOTICE file distributed
 * with this work for additional information regarding copyright ownership.
 * Licensed under the Camunda License 1.0. You may not use this file
 * except in compliance with the Camunda License 1.0.
 */
package io.camunda.security.spring.discovery;

import jakarta.servlet.http.HttpServletRequest;
import java.util.Map;
import java.util.Optional;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.security.web.util.matcher.RequestMatcher;

/**
 * Matches the requests for the discovery document (ADR-0056). A request matches when its method is
 * {@code GET} or {@code HEAD} and its path ends with {@value #SUFFIX}. The match is case-sensitive
 * and a trailing slash is not allowed.
 *
 * <p>The matcher reads the path as the other chains of CSL read it: it uses the {@link
 * PathPatternRequestMatcher.Builder} of the host, so the servlet context path and a servlet path
 * are not part of the base path. A pattern with {@code **} in the middle is not possible in {@link
 * PathPatternRequestMatcher}, so the matcher takes the rest of the path and checks the end itself.
 * The matcher reads the path as {@link PathPatternRequestMatcher} reads it: it is decoded, and it
 * has no path parameters (for example {@code ;jsessionid=x}). So {@code /scopes/%61} is the base
 * path {@code /scopes/a}. The request firewall of Spring Security rejects an encoded slash, an
 * encoded dot and a semicolon by default, before the chain sees the request.
 */
public final class DiscoveryRequestMatcher implements RequestMatcher {

  /** The end of each path that the discovery chain serves. */
  public static final String SUFFIX = "/.well-known/camunda-auth";

  private static final String REST = "rest";

  private final PathPatternRequestMatcher restOfPath;

  /**
   * @param builder the builder that the other chains of the host use, so that the servlet context
   *     path and a servlet path apply in the same way
   */
  public DiscoveryRequestMatcher(final PathPatternRequestMatcher.Builder builder) {
    this.restOfPath = builder.matcher("/{*" + REST + "}");
  }

  @Override
  public boolean matches(final HttpServletRequest request) {
    return basePath(request).isPresent();
  }

  /**
   * Returns the base path of a request for the discovery document.
   *
   * @param request the request to examine
   * @return the part of the path before {@value #SUFFIX}. It is empty for the root and has no
   *     trailing slash. The result is an empty {@link Optional} when the request is not a request
   *     for the discovery document.
   */
  public Optional<String> basePath(final HttpServletRequest request) {
    if (!isGetOrHead(request.getMethod())) {
      return Optional.empty();
    }
    final var result = restOfPath.matcher(request);
    if (!result.isMatch()) {
      return Optional.empty();
    }
    final var rest = result.getVariables().get(REST);
    if (rest == null || !rest.endsWith(SUFFIX)) {
      return Optional.empty();
    }
    final var basePath = rest.substring(0, rest.length() - SUFFIX.length());
    return basePath.endsWith("/") ? Optional.empty() : Optional.of(basePath);
  }

  private static boolean isGetOrHead(final String method) {
    return "GET".equals(method) || "HEAD".equals(method);
  }

  @Override
  public MatchResult matcher(final HttpServletRequest request) {
    return basePath(request).isPresent() ? MatchResult.match(Map.of()) : MatchResult.notMatch();
  }
}
