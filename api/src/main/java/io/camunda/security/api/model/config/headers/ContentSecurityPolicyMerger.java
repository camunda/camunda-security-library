/*
 * Copyright Camunda Services GmbH and/or licensed to Camunda Services GmbH under
 * one or more contributor license agreements. See the NOTICE file distributed
 * with this work for additional information regarding copyright ownership.
 * Licensed under the Camunda License 1.0. You may not use this file
 * except in compliance with the Camunda License 1.0.
 */
package io.camunda.security.api.model.config.headers;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.stream.Collectors;

/** Adds host-supplied sources to a Content-Security-Policy string. */
final class ContentSecurityPolicyMerger {

  private static final String NONE = "'none'";

  private ContentSecurityPolicyMerger() {}

  /**
   * Adds the sources to the policy. A comma separates policies. A browser enforces each policy, so
   * a load must pass every policy. For this reason the method adds the sources to each policy
   * separately, and each policy uses its own fallback directives. If a later policy has {@code
   * connect-src 'none'} and the host adds a {@code connect-src} source, that policy allows the
   * source. This is the same rule as in a single policy.
   *
   * <p>In each policy, if a directive is in the policy, the method appends the sources and drops
   * duplicates. If the value of the directive is empty or only {@code 'none'}, the added sources
   * replace it.
   *
   * <p>If a directive is not in the policy, the method adds it at the end. A browser stops the
   * fallback for a directive that the policy has. So the new directive starts with the sources of
   * the first fallback directive that the policy has (see {@link CspDirective#fallbacks()}), and
   * the added sources follow. If the host also adds sources to that fallback, the new directive
   * gets them too, because the method handles a fallback before the directives that use it. If that
   * fallback is empty or only {@code 'none'}, the new directive starts empty. If the policy has no
   * fallback directive, the new directive holds only the added sources.
   *
   * <p>If there are no additions, or the policy has no directive text, the method returns the
   * policy unchanged.
   */
  static String merge(final String policy, final Map<CspDirective, List<String>> additions) {
    if (additions.values().stream().allMatch(List::isEmpty)) {
      return policy;
    }
    final List<String> policies = splitPolicies(policy);
    if (policies.isEmpty()) {
      return policy;
    }
    return policies.stream()
        .map(single -> mergePolicy(single, additions))
        .collect(Collectors.joining(", "));
  }

  /** Splits a policy list at the commas. The method trims each policy and skips blank ones. */
  static List<String> splitPolicies(final String policyList) {
    final List<String> policies = new ArrayList<>();
    for (final String part : policyList.split(",")) {
      final String trimmed = part.trim();
      if (!trimmed.isEmpty()) {
        policies.add(trimmed);
      }
    }
    return policies;
  }

  private static String mergePolicy(
      final String policy, final Map<CspDirective, List<String>> additions) {
    final Map<String, List<String>> directives = parse(policy);
    // declaration order puts each fallback first, whatever the order of the caller's map
    for (final CspDirective directive : CspDirective.values()) {
      final List<String> sources = additions.getOrDefault(directive, List.of());
      if (!sources.isEmpty()) {
        final String name = directive.directiveName();
        final List<String> base =
            directives.containsKey(name) ? directives.get(name) : seedFor(directive, directives);
        final var merged = new LinkedHashSet<String>();
        if (!isEmptyOrNone(base)) {
          merged.addAll(base);
        }
        merged.addAll(sources);
        directives.put(name, new ArrayList<>(merged));
      }
    }
    return directives.entrySet().stream()
        .map(
            entry ->
                entry.getValue().isEmpty()
                    ? entry.getKey()
                    : entry.getKey() + " " + String.join(" ", entry.getValue()))
        .collect(Collectors.joining("; "));
  }

  /** Returns the sources of the first fallback directive that the policy has, or no sources. */
  private static List<String> seedFor(
      final CspDirective directive, final Map<String, List<String>> directives) {
    for (final CspDirective fallback : directive.fallbacks()) {
      final List<String> sources = directives.get(fallback.directiveName());
      if (sources != null) {
        return sources;
      }
    }
    return List.of();
  }

  private static boolean isEmptyOrNone(final List<String> sources) {
    return sources.isEmpty() || (sources.size() == 1 && NONE.equals(sources.get(0)));
  }

  /**
   * Parses one policy into directives, in order. The key is the directive name in lower case,
   * because browsers ignore the case of directive names. The value is its list of sources. The
   * method skips empty segments.
   */
  static Map<String, List<String>> parse(final String policy) {
    final Map<String, List<String>> directives = new LinkedHashMap<>();
    for (final String segment : policy.split(";")) {
      final String trimmed = segment.trim();
      if (trimmed.isEmpty()) {
        continue;
      }
      final String[] tokens = trimmed.split("\\s+");
      final List<String> sources = new ArrayList<>();
      for (int i = 1; i < tokens.length; i++) {
        sources.add(tokens[i]);
      }
      directives.putIfAbsent(tokens[0].toLowerCase(Locale.ROOT), sources);
    }
    return directives;
  }
}
