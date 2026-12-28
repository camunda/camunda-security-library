/*
 * Copyright Camunda Services GmbH and/or licensed to Camunda Services GmbH under
 * one or more contributor license agreements. See the NOTICE file distributed
 * with this work for additional information regarding copyright ownership.
 * Licensed under the Camunda License 1.0. You may not use this file
 * except in compliance with the Camunda License 1.0.
 */
package io.camunda.security.core.auth;

import static io.camunda.security.api.model.authz.AuthorizationResourceType.AUDIT_LOG;
import static io.camunda.security.api.model.authz.AuthorizationResourceType.AUTHORIZATION;
import static io.camunda.security.api.model.authz.AuthorizationResourceType.BATCH;
import static io.camunda.security.api.model.authz.AuthorizationResourceType.CLUSTER_VARIABLE;
import static io.camunda.security.api.model.authz.AuthorizationResourceType.DECISION_DEFINITION;
import static io.camunda.security.api.model.authz.AuthorizationResourceType.DECISION_REQUIREMENTS_DEFINITION;
import static io.camunda.security.api.model.authz.AuthorizationResourceType.DOCUMENT;
import static io.camunda.security.api.model.authz.AuthorizationResourceType.GLOBAL_LISTENER;
import static io.camunda.security.api.model.authz.AuthorizationResourceType.GROUP;
import static io.camunda.security.api.model.authz.AuthorizationResourceType.MAPPING_RULE;
import static io.camunda.security.api.model.authz.AuthorizationResourceType.PROCESS_DEFINITION;
import static io.camunda.security.api.model.authz.AuthorizationResourceType.RESOURCE;
import static io.camunda.security.api.model.authz.AuthorizationResourceType.ROLE;
import static io.camunda.security.api.model.authz.AuthorizationResourceType.SYSTEM;
import static io.camunda.security.api.model.authz.AuthorizationResourceType.TENANT;
import static io.camunda.security.api.model.authz.AuthorizationResourceType.USER;
import static io.camunda.security.api.model.authz.AuthorizationResourceType.USER_TASK;
import static io.camunda.security.api.model.authz.AuthorizationScope.WILDCARD_CHAR;
import static io.camunda.security.api.model.authz.PermissionType.CREATE_PROCESS_INSTANCE;
import static io.camunda.security.api.model.authz.PermissionType.DELETE_DECISION_INSTANCE;
import static io.camunda.security.api.model.authz.PermissionType.DELETE_PROCESS_INSTANCE;
import static io.camunda.security.api.model.authz.PermissionType.READ;
import static io.camunda.security.api.model.authz.PermissionType.READ_CASE;
import static io.camunda.security.api.model.authz.PermissionType.READ_DECISION_DEFINITION;
import static io.camunda.security.api.model.authz.PermissionType.READ_DECISION_INSTANCE;
import static io.camunda.security.api.model.authz.PermissionType.READ_JOB_METRIC;
import static io.camunda.security.api.model.authz.PermissionType.READ_PROCESS_DEFINITION;
import static io.camunda.security.api.model.authz.PermissionType.READ_PROCESS_INSTANCE;
import static io.camunda.security.api.model.authz.PermissionType.READ_USAGE_METRIC;
import static io.camunda.security.api.model.authz.PermissionType.READ_USER_TASK;
import static io.camunda.security.api.model.authz.PermissionType.UPDATE_PROCESS_INSTANCE;
import static io.camunda.security.api.model.authz.PermissionType.UPDATE_USER_TASK;

import io.camunda.security.api.model.authz.AuthorizationResourceType;
import io.camunda.security.api.model.authz.PermissionType;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.function.Function;
import java.util.function.Predicate;
import org.jspecify.annotations.Nullable;

/**
 * The authorization a caller is required to have for an operation to be allowed.
 *
 * <p>A {@code RequiredAuthorization<T>} pairs an {@link AuthorizationResourceType} with a {@link
 * PermissionType}, scopes the requirement to one or more resource IDs (statically via {@link
 * #resourceIds()}, or per-document via {@link #resourceIdSupplier()}), optionally constrains it to
 * documents matching a {@link #condition()}, and flags whether the requirement propagates
 * transitively across resource hierarchies.
 *
 * <p>This record only <em>describes</em> what is required; evaluating the requirement against a
 * principal's granted authorizations (CSL's {@link
 * io.camunda.security.api.model.authz.Authorization}) is the checker's job. In OC, {@code
 * AuthorizationChecker} wraps one or more specs in an {@code AuthorizationCondition}, gates them
 * via an {@code AuthorizationCheck}, and resolves them against the runtime context.
 *
 * <p>The pair {@link io.camunda.security.api.model.authz.Authorization Authorization} (granted) ↔
 * {@code RequiredAuthorization} (required) is the project-wide vocabulary for the two sides of any
 * authorization decision.
 *
 * <h2>Legacy</h2>
 *
 * <p>This class was previously {@code io.camunda.security.auth.Authorization<T>} in OC's {@code
 * security-core} module. Issue #351 (Increment 14a) migrated it into CSL and renamed it to {@code
 * RequiredAuthorization<T>} to avoid the collision with CSL's existing granted-record {@link
 * io.camunda.security.api.model.authz.Authorization}. See ADR-0014 for the naming rationale.
 *
 * <h2>Serialization</h2>
 *
 * <p>The record carries no Jackson annotations — CSL's domain is Jackson-free per ADR-0014 and the
 * tightened guardrail. OC serializes instances on {@code
 * BatchOperationCreationRecord.authorizationCheck} via {@code MsgPackConverter}, which registers a
 * {@code RequiredAuthorizationMixin} that supplies snake-case property names and marks the
 * non-serializable {@link #resourceIdSupplier()} and {@link #condition()} as ignored. The mixin
 * lives in OC; hosts that need a different JSON shape register their own mixin on their own {@code
 * ObjectMapper}.
 *
 * @param <T> the runtime document type the check evaluates against (used by the optional {@link
 *     #resourceIdSupplier()} and {@link #condition()})
 * @param resourceType the resource type; required. A {@code null} value throws a {@link
 *     NullPointerException} when the requirement is built.
 */
public record RequiredAuthorization<T>(
    AuthorizationResourceType resourceType,
    @Nullable PermissionType permissionType,
    @Nullable List<String> resourceIds,
    @Nullable Function<T, String> resourceIdSupplier,
    @Nullable Set<String> resourcePropertyNames,
    @Nullable Predicate<T> condition,
    boolean transitive) {

  // USER TASK property names
  public static final String PROP_ASSIGNEE = "assignee";
  public static final String PROP_CANDIDATE_USERS = "candidateUsers";
  public static final String PROP_CANDIDATE_GROUPS = "candidateGroups";

  public RequiredAuthorization {
    Objects.requireNonNull(resourceType, "resourceType must be set");
    resourceIds = resourceIds == null ? null : List.copyOf(resourceIds);
    resourcePropertyNames =
        resourcePropertyNames == null ? null : Set.copyOf(resourcePropertyNames);
  }

  public boolean hasAnyResourceIds() {
    return resourceIds != null && !resourceIds.isEmpty();
  }

  public boolean hasAnyResourcePropertyNames() {
    return resourcePropertyNames != null && !resourcePropertyNames.isEmpty();
  }

  public boolean hasAnyResourceAccess() {
    return hasAnyResourceIds() || hasAnyResourcePropertyNames();
  }

  public static <T> RequiredAuthorization<T> withRequiredAuthorization(
      final RequiredAuthorization<T> authorization, final String resourceId) {
    return authorization.withResourceId(resourceId);
  }

  public static <T> RequiredAuthorization<T> withRequiredAuthorization(
      final RequiredAuthorization<T> authorization, final Function<T, String> resourceIdSupplier) {
    return authorization.withResourceIdSupplier(resourceIdSupplier);
  }

  public RequiredAuthorization<T> withResourceId(final String resourceId) {
    return withResourceIds(List.of(resourceId));
  }

  public RequiredAuthorization<T> withResourceIds(final List<String> resourceIds) {
    return new RequiredAuthorization<>(
        resourceType(),
        permissionType(),
        resourceIds,
        resourceIdSupplier(),
        resourcePropertyNames(),
        condition(),
        transitive());
  }

  public RequiredAuthorization<T> withResourceIdSupplier(
      final Function<T, String> resourceIdSupplier) {
    return new RequiredAuthorization<>(
        resourceType(),
        permissionType(),
        resourceIds(),
        resourceIdSupplier,
        resourcePropertyNames(),
        condition(),
        transitive());
  }

  public RequiredAuthorization<T> withResourcePropertyNames(
      final Set<String> resourcePropertyNames) {
    return new RequiredAuthorization<>(
        resourceType(),
        permissionType(),
        resourceIds(),
        resourceIdSupplier(),
        resourcePropertyNames,
        condition(),
        transitive());
  }

  public RequiredAuthorization<T> withCondition(final Predicate<T> condition) {
    return new RequiredAuthorization<>(
        resourceType(),
        permissionType(),
        resourceIds(),
        resourceIdSupplier(),
        resourcePropertyNames(),
        condition,
        transitive());
  }

  public static <T> RequiredAuthorization<T> of(
      final Function<Builder<T>, Builder<T>> builderFunction) {
    return builderFunction.apply(new Builder<>()).build();
  }

  public boolean appliesTo(final T document) {
    return condition == null || condition.test(document);
  }

  public boolean isWildcard() {
    return resourceIds != null && resourceIds.stream().anyMatch(WILDCARD_CHAR::equals);
  }

  public static final class Builder<T> {
    private @Nullable AuthorizationResourceType resourceType;
    private @Nullable PermissionType permissionType;
    private @Nullable List<String> resourceIds;
    private @Nullable Function<T, String> resourceIdSupplier;
    private @Nullable Set<String> resourcePropertyNames;
    private @Nullable Predicate<T> condition = null;
    private boolean transitive = false;

    public Builder<T> resourceType(final AuthorizationResourceType resourceType) {
      this.resourceType = resourceType;
      return this;
    }

    public Builder<T> permissionType(final PermissionType permissionType) {
      this.permissionType = permissionType;
      return this;
    }

    public Builder<T> condition(final Predicate<T> condition) {
      this.condition = condition;
      return this;
    }

    public Builder<T> transitive() {
      transitive = true;
      return this;
    }

    public Builder<T> processDefinition() {
      return resourceType(PROCESS_DEFINITION);
    }

    public Builder<T> decisionDefinition() {
      return resourceType(DECISION_DEFINITION);
    }

    public Builder<T> decisionRequirementsDefinition() {
      return resourceType(DECISION_REQUIREMENTS_DEFINITION);
    }

    public Builder<T> mappingRule() {
      return resourceType(MAPPING_RULE);
    }

    public Builder<T> role() {
      return resourceType(ROLE);
    }

    public Builder<T> group() {
      return resourceType(GROUP);
    }

    public Builder<T> tenant() {
      return resourceType(TENANT);
    }

    public Builder<T> authorization() {
      return resourceType(AUTHORIZATION);
    }

    public Builder<T> user() {
      return resourceType(USER);
    }

    public Builder<T> userTask() {
      return resourceType(USER_TASK);
    }

    public Builder<T> system() {
      return resourceType(SYSTEM);
    }

    public Builder<T> read() {
      return permissionType(READ);
    }

    public Builder<T> readProcessDefinition() {
      return permissionType(READ_PROCESS_DEFINITION);
    }

    public Builder<T> readDecisionDefinition() {
      return permissionType(READ_DECISION_DEFINITION);
    }

    public Builder<T> readProcessInstance() {
      return permissionType(READ_PROCESS_INSTANCE);
    }

    public Builder<T> createProcessInstance() {
      return permissionType(CREATE_PROCESS_INSTANCE);
    }

    public Builder<T> updateProcessInstance() {
      return permissionType(UPDATE_PROCESS_INSTANCE);
    }

    public Builder<T> readUserTask() {
      return permissionType(READ_USER_TASK);
    }

    public Builder<T> readCase() {
      return permissionType(READ_CASE);
    }

    public Builder<T> updateUserTask() {
      return permissionType(UPDATE_USER_TASK);
    }

    public Builder<T> readDecisionInstance() {
      return permissionType(READ_DECISION_INSTANCE);
    }

    public Builder<T> readUsageMetric() {
      return permissionType(READ_USAGE_METRIC);
    }

    public Builder<T> readJobMetric() {
      return permissionType(READ_JOB_METRIC);
    }

    public Builder<T> deleteProcessInstance() {
      return permissionType(DELETE_PROCESS_INSTANCE);
    }

    public Builder<T> deleteDecisionInstance() {
      return permissionType(DELETE_DECISION_INSTANCE);
    }

    public Builder<T> batchOperation() {
      return resourceType(BATCH);
    }

    public Builder<T> document() {
      return resourceType(DOCUMENT);
    }

    public Builder<T> auditLog() {
      return resourceType(AUDIT_LOG);
    }

    public Builder<T> clusterVariable() {
      return resourceType(CLUSTER_VARIABLE);
    }

    public Builder<T> globalListener() {
      return resourceType(GLOBAL_LISTENER);
    }

    public Builder<T> resource() {
      return resourceType(RESOURCE);
    }

    public Builder<T> resourceId(final String resourceId) {
      return resourceIds(List.of(resourceId));
    }

    public Builder<T> resourceIds(final List<String> resourceIds) {
      this.resourceIds = resourceIds;
      return this;
    }

    public Builder<T> resourceIdSupplier(final Function<T, String> resourceIdSupplier) {
      this.resourceIdSupplier = resourceIdSupplier;
      return this;
    }

    public Builder<T> resourcePropertyNames(final Set<String> resourcePropertyNames) {
      this.resourcePropertyNames = resourcePropertyNames;
      return this;
    }

    public Builder<T> authorizedByProperty(final String propertyName) {
      if (resourcePropertyNames == null) {
        resourcePropertyNames = new HashSet<>();
      }
      resourcePropertyNames.add(propertyName);
      return this;
    }

    public Builder<T> authorizedByAssignee() {
      return authorizedByProperty(PROP_ASSIGNEE);
    }

    public Builder<T> authorizedByCandidateUsers() {
      return authorizedByProperty(PROP_CANDIDATE_USERS);
    }

    public Builder<T> authorizedByCandidateGroups() {
      return authorizedByProperty(PROP_CANDIDATE_GROUPS);
    }

    /**
     * No-op fluent connector for readability only. This method does <strong>not</strong> compose
     * conditions: {@link #condition(Predicate)} is set-only, so a subsequent {@code condition(y)}
     * call <em>overwrites</em> any prior {@code condition(x)} regardless of an {@code or()} call in
     * between. The actual OR-composition of multiple {@code RequiredAuthorization} specs lives in
     * {@link io.camunda.security.core.auth.condition.AuthorizationCondition}, not in this class
     * (see ADR-0014).
     */
    public Builder<T> or() {
      return this;
    }

    public RequiredAuthorization<T> build() {
      return new RequiredAuthorization<>(
          Objects.requireNonNull(resourceType, "resourceType must be set"),
          permissionType,
          resourceIds,
          resourceIdSupplier,
          resourcePropertyNames,
          condition,
          transitive);
    }
  }
}
