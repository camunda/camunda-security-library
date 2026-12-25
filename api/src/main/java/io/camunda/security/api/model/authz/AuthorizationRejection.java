/*
 * Copyright Camunda Services GmbH and/or licensed to Camunda Services GmbH under
 * one or more contributor license agreements. See the NOTICE file distributed
 * with this work for additional information regarding copyright ownership.
 * Licensed under the Camunda License 1.0. You may not use this file
 * except in compliance with the Camunda License 1.0.
 */
package io.camunda.security.api.model.authz;

import java.util.Collections;
import java.util.Objects;
import java.util.Set;
import java.util.TreeSet;
import org.jspecify.annotations.Nullable;

/**
 * Describes why an authorization check was rejected.
 *
 * <p>Three subtypes:
 *
 * <ul>
 *   <li>{@link Tenant} — the principal does not have access to the required tenant
 *   <li>{@link Permission} — the principal lacks the required permission on the resource
 *   <li>{@link Property} — the principal lacks a stored property-scoped grant (or a matching
 *       evaluator) for any of the declared resource properties
 * </ul>
 */
public sealed interface AuthorizationRejection
    permits AuthorizationRejection.Tenant,
        AuthorizationRejection.Permission,
        AuthorizationRejection.Property {

  /**
   * The principal does not have access to the tenant.
   *
   * @param tenantId the denied tenant ID. {@code "*"} means that the check needs a grant on all
   *     tenants. {@code null} means that the check had a resource with no tenant ID, so the
   *     rejection names no tenant. Do not show {@code null} as an ID.
   */
  record Tenant(@Nullable String tenantId) implements AuthorizationRejection {}

  /**
   * The principal does not have the permission on the resource.
   *
   * @param resourceType the resource type of the check
   * @param permissionType the permission type of the check
   * @param resourceId the denied resource ID. {@code "*"} means that the check needs a grant on all
   *     resources of the type. {@code null} means that the check had a resource with no ID, so the
   *     rejection names no resource. Do not show {@code null} as an ID.
   */
  record Permission(
      AuthorizationResourceType resourceType,
      PermissionType permissionType,
      @Nullable String resourceId)
      implements AuthorizationRejection {}

  record Property(
      AuthorizationResourceType resourceType,
      PermissionType permissionType,
      Set<String> propertyNames)
      implements AuthorizationRejection {

    public Property {
      Objects.requireNonNull(propertyNames, "propertyNames");
      // defensively copy into an unmodifiable, deterministically-ordered set so callers can't
      // mutate the rejection after construction and toString()/equals() stay stable for logging
      propertyNames = Collections.unmodifiableSet(new TreeSet<>(propertyNames));
    }
  }
}
