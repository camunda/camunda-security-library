/*
 * Copyright Camunda Services GmbH and/or licensed to Camunda Services GmbH under
 * one or more contributor license agreements. See the NOTICE file distributed
 * with this work for additional information regarding copyright ownership.
 * Licensed under the Camunda License 1.0. You may not use this file
 * except in compliance with the Camunda License 1.0.
 */
package io.camunda.security.core.authz;

import java.util.List;
import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * The result of evaluating whether a principal has access to a specific tenant.
 *
 * <p>Mirrors the structure of {@link ResourceAccess} for the tenant dimension: carries the verdict
 * ({@link #allowed()}), whether it was granted via a wildcard scope ({@link #wildcard()}), and the
 * tenant IDs that were resolved.
 *
 * <p>{@link #tenantIds()} is never {@code null}. A {@code null} list given to the constructor or a
 * factory method is stored as an empty list.
 *
 * <p>Produced by {@link TenantAccessProvider} implementations and consumed by search backends to
 * add tenant-scoping filters to queries.
 */
public record TenantAccess(boolean allowed, boolean wildcard, List<String> tenantIds) {

  // Explicit canonical constructor, not a compact one: only an explicit one can declare the
  // parameter @Nullable while the component and accessor stay non-null.
  public TenantAccess(
      final boolean allowed, final boolean wildcard, final @Nullable List<String> tenantIds) {
    this.allowed = allowed;
    this.wildcard = wildcard;
    this.tenantIds = Objects.requireNonNullElse(tenantIds, List.of());
  }

  /** Returns {@code true} when the principal does not have access to the tenant. */
  public boolean denied() {
    return !allowed;
  }

  /**
   * Returns {@code true} when this verdict authorizes access to {@code tenantId} — either because
   * it is a wildcard grant, or because it is an allowed grant whose resolved tenant IDs contain
   * {@code tenantId}. A {@code null} {@code tenantId} and a {@link #denied()} verdict never
   * authorize (fail-closed on malformed input), even if {@code tenantId} appears among the listed
   * IDs.
   */
  public boolean isAuthorizedForTenantId(final @Nullable String tenantId) {
    if (tenantId == null) {
      return false;
    }
    return allowed && (wildcard || tenantIds.contains(tenantId));
  }

  /**
   * Returns {@code true} when this verdict authorizes access to every tenant in {@code
   * requestedTenantIds} — either because it is a wildcard grant, or because it is an allowed grant
   * whose resolved tenant IDs contain all of them. An empty request is vacuously authorized for any
   * allowed or wildcard grant; a {@code null} request, a request containing a {@code null} element,
   * and a {@link #denied()} verdict never authorize (fail-closed on malformed input).
   */
  public boolean isAuthorizedForTenantIds(
      final @Nullable List<? extends @Nullable String> requestedTenantIds) {
    if (requestedTenantIds == null || requestedTenantIds.stream().anyMatch(Objects::isNull)) {
      return false;
    }
    return allowed && (wildcard || tenantIds.containsAll(requestedTenantIds));
  }

  /**
   * Creates an access result indicating the principal is permitted to access the given tenants
   * (non-wildcard grant).
   */
  public static TenantAccess allowed(final @Nullable List<String> tenantIds) {
    return new TenantAccess(true, false, tenantIds);
  }

  /** Creates an access result indicating the principal is not permitted to access the tenants. */
  public static TenantAccess denied(final @Nullable List<String> tenantIds) {
    return new TenantAccess(false, false, tenantIds);
  }

  /**
   * Creates an access result indicating the principal holds a wildcard grant covering all tenants.
   */
  public static TenantAccess wildcard(final @Nullable List<String> tenantIds) {
    return new TenantAccess(true, true, tenantIds);
  }
}
