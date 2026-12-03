/*
 * Copyright Camunda Services GmbH and/or licensed to Camunda Services GmbH under
 * one or more contributor license agreements. See the NOTICE file distributed
 * with this work for additional information regarding copyright ownership.
 * Licensed under the Camunda License 1.0. You may not use this file
 * except in compliance with the Camunda License 1.0.
 */
package io.camunda.security.core.authz;

import static io.camunda.security.api.model.authz.AuthorizationResourceType.DECISION_DEFINITION;
import static io.camunda.security.api.model.authz.AuthorizationResourceType.PROCESS_DEFINITION;
import static io.camunda.security.api.model.authz.AuthorizationResourceType.TENANT;
import static io.camunda.security.api.model.authz.AuthorizationResourceType.USER_TASK;
import static io.camunda.security.api.model.authz.PermissionType.CREATE_PROCESS_INSTANCE;
import static io.camunda.security.api.model.authz.PermissionType.READ_PROCESS_DEFINITION;
import static io.camunda.security.api.model.authz.PermissionType.READ_USER_TASK;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.camunda.security.api.model.CamundaAuthentication;
import io.camunda.security.api.model.authz.AuthorizationRejection;
import io.camunda.security.api.model.authz.AuthorizationScope;
import io.camunda.security.api.model.authz.PermissionType;
import io.camunda.security.core.auth.RequiredAuthorization;
import io.camunda.security.core.port.out.AuthorizationCheckLatencyRecorder;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;

/**
 * A check that names no resource needs a grant on all resources ({@code *}) for its resource type
 * and permission. These tests pin that rule against a real grant store.
 */
class AuthorizationServiceWithoutResourcesTest {

  private static final String EDITOR = "editor";
  private static final String MISSING_TYPE_MESSAGE =
      "An authorization check needs a resource type and a permission type"
          + " (resourceType=%s, permissionType=%s)";

  private final InMemoryGrants grants = new InMemoryGrants();
  private final CamundaAuthentication alice =
      CamundaAuthentication.of(b -> b.user("alice").roleIds(List.of(EDITOR)));
  private final RequiredAuthorization<String> idless =
      RequiredAuthorization.<String>of(b -> b.processDefinition().createProcessInstance());
  private final AuthorizationService service = service();

  @Test
  void deniesWithoutResourceIdsWhenThePrincipalHasNoGrants() {
    // when
    final var result = service.check(alice, idless);

    // then
    assertThat(result.leftValue())
        .isEqualTo(
            new AuthorizationRejection.Permission(
                PROCESS_DEFINITION, CREATE_PROCESS_INSTANCE, "*"));
  }

  @Test
  void allowsWithoutResourceIdsWhenThePrincipalHasAWildcardGrant() {
    // given
    grants.grant(EDITOR, PROCESS_DEFINITION, CREATE_PROCESS_INSTANCE, AuthorizationScope.WILDCARD);

    // when
    final var result = service.check(alice, idless);

    // then
    assertThat(result.isRight()).isTrue();
  }

  @Test
  void deniesWithoutResourceIdsWhenTheGrantIsOnASingleResourceOnly() {
    // given
    grants.grant(EDITOR, PROCESS_DEFINITION, CREATE_PROCESS_INSTANCE, AuthorizationScope.id("p1"));

    // when
    final var result = service.check(alice, idless);

    // then
    assertThat(result.leftValue())
        .isEqualTo(
            new AuthorizationRejection.Permission(
                PROCESS_DEFINITION, CREATE_PROCESS_INSTANCE, "*"));
  }

  @Test
  void deniesWithoutResourceIdsWhenTheWildcardGrantIsForAnotherPermission() {
    // given
    grants.grant(EDITOR, PROCESS_DEFINITION, READ_PROCESS_DEFINITION, AuthorizationScope.WILDCARD);

    // when
    final var result = service.check(alice, idless);

    // then
    assertThat(result.leftValue())
        .isEqualTo(
            new AuthorizationRejection.Permission(
                PROCESS_DEFINITION, CREATE_PROCESS_INSTANCE, "*"));
  }

  @Test
  void deniesWithoutResourceIdsWhenTheWildcardGrantIsForAnotherResourceType() {
    // given
    grants.grant(EDITOR, DECISION_DEFINITION, CREATE_PROCESS_INSTANCE, AuthorizationScope.WILDCARD);

    // when
    final var result = service.check(alice, idless);

    // then
    assertThat(result.leftValue())
        .isEqualTo(
            new AuthorizationRejection.Permission(
                PROCESS_DEFINITION, CREATE_PROCESS_INSTANCE, "*"));
  }

  @Test
  void deniesAnEmptyResourceIdListWithoutGrantsLikeNoResourceIds() {
    // given
    final var emptyIds = emptyIdsRequirement();

    // when
    final var result = service.check(alice, emptyIds);

    // then
    assertThat(result.leftValue())
        .isEqualTo(
            new AuthorizationRejection.Permission(
                PROCESS_DEFINITION, CREATE_PROCESS_INSTANCE, "*"));
  }

  @Test
  void allowsAnEmptyResourceIdListWithAWildcardGrantLikeNoResourceIds() {
    // given
    grants.grant(EDITOR, PROCESS_DEFINITION, CREATE_PROCESS_INSTANCE, AuthorizationScope.WILDCARD);

    // when
    final var result = service.check(alice, emptyIdsRequirement());

    // then
    assertThat(result.isRight()).isTrue();
  }

  @Test
  void deniesTenantCheckWithoutResourceIdsWithTenantRejection() {
    // given
    final var tenantCheck =
        RequiredAuthorization.<String>of(b -> b.tenant().permissionType(PermissionType.UPDATE));

    // when
    final var result = service.check(alice, tenantCheck);

    // then
    assertThat(result.leftValue()).isEqualTo(new AuthorizationRejection.Tenant("*"));
  }

  @Test
  void allowsTenantCheckWithoutResourceIdsWithAWildcardGrant() {
    // given
    grants.grant(EDITOR, TENANT, PermissionType.UPDATE, AuthorizationScope.WILDCARD);
    final var tenantCheck =
        RequiredAuthorization.<String>of(b -> b.tenant().permissionType(PermissionType.UPDATE));

    // when
    final var result = service.check(alice, tenantCheck);

    // then
    assertThat(result.isRight()).isTrue();
  }

  @Test
  void requiresAWildcardGrantWhenOnlyAResourceIdSupplierIsSet() {
    // given
    grants.grant(EDITOR, PROCESS_DEFINITION, CREATE_PROCESS_INSTANCE, AuthorizationScope.id("p1"));
    final var supplierOnly =
        RequiredAuthorization.<String>of(
            b -> b.processDefinition().createProcessInstance().resourceIdSupplier(x -> "p1"));

    // when
    final var result = service.check(alice, supplierOnly);

    // then
    assertThat(result.leftValue())
        .isEqualTo(
            new AuthorizationRejection.Permission(
                PROCESS_DEFINITION, CREATE_PROCESS_INSTANCE, "*"));
  }

  @Test
  void stillChecksEachResourceIdWhenIdsArePresent() {
    // given
    grants.grant(EDITOR, PROCESS_DEFINITION, CREATE_PROCESS_INSTANCE, AuthorizationScope.id("p1"));
    final var one =
        RequiredAuthorization.<String>of(
            b -> b.processDefinition().createProcessInstance().resourceIds(List.of("p1")));
    final var two =
        RequiredAuthorization.<String>of(
            b -> b.processDefinition().createProcessInstance().resourceIds(List.of("p1", "p2")));

    // when
    final var allowed = service.check(alice, one);
    final var denied = service.check(alice, two);

    // then
    assertThat(allowed.isRight()).isTrue();
    assertThat(denied.leftValue())
        .isEqualTo(
            new AuthorizationRejection.Permission(
                PROCESS_DEFINITION, CREATE_PROCESS_INSTANCE, "p2"));
  }

  // The resolver here returns alice for any claims. AuthorizationServiceTest pins claim resolution.
  @Test
  void denyThroughTheClaimsOverloadWithoutResourceIdsWhenThePrincipalHasNoGrants() {
    // when
    final var result = service.check(Map.<String, Object>of("sub", "alice"), idless);

    // then
    assertThat(result.leftValue())
        .isEqualTo(
            new AuthorizationRejection.Permission(
                PROCESS_DEFINITION, CREATE_PROCESS_INSTANCE, "*"));
  }

  @Test
  void allowThroughTheClaimsOverloadWithoutResourceIdsWithAWildcardGrant() {
    // given
    grants.grant(EDITOR, PROCESS_DEFINITION, CREATE_PROCESS_INSTANCE, AuthorizationScope.WILDCARD);

    // when
    final var result = service.check(Map.<String, Object>of("sub", "alice"), idless);

    // then
    assertThat(result.isRight()).isTrue();
  }

  @Test
  void propertyCheckWithoutPropertyNamesOrIdsDeniesWithoutAWildcardGrant() {
    // given
    final var readTask = RequiredAuthorization.<String>of(b -> b.userTask().readUserTask());

    // when
    final var result = service.check(alice, readTask, "task");

    // then
    assertThat(result.leftValue())
        .isEqualTo(new AuthorizationRejection.Permission(USER_TASK, READ_USER_TASK, "*"));
  }

  @Test
  void propertyCheckWithoutPropertyNamesOrIdsAllowsWithAWildcardGrant() {
    // given
    grants.grant(EDITOR, USER_TASK, READ_USER_TASK, AuthorizationScope.WILDCARD);
    final var readTask = RequiredAuthorization.<String>of(b -> b.userTask().readUserTask());

    // when
    final var result = service.check(alice, readTask, "task");

    // then
    assertThat(result.isRight()).isTrue();
  }

  @Test
  void propertyCheckWithoutPropertyNamesDeniesTheResourceIdWithoutAGrant() {
    // given
    final var readT1 =
        RequiredAuthorization.<String>of(b -> b.userTask().readUserTask().resourceId("t1"));

    // when
    final var result = service.check(alice, readT1, "task");

    // then
    assertThat(result.leftValue())
        .isEqualTo(new AuthorizationRejection.Permission(USER_TASK, READ_USER_TASK, "t1"));
  }

  @Test
  void propertyCheckWithoutPropertyNamesAllowsTheResourceIdWithAGrant() {
    // given
    grants.grant(EDITOR, USER_TASK, READ_USER_TASK, AuthorizationScope.id("t1"));
    final var readT1 =
        RequiredAuthorization.<String>of(b -> b.userTask().readUserTask().resourceId("t1"));

    // when
    final var result = service.check(alice, readT1, "task");

    // then
    assertThat(result.isRight()).isTrue();
  }

  @Test
  void propertyCheckUsesTheIdFoundByTheResourceIdSupplier() {
    // given
    grants.grant(EDITOR, USER_TASK, READ_USER_TASK, AuthorizationScope.id("t1"));

    // when
    final var result = service.check(alice, readTaskBySupplier(task -> "t1"), "task");

    // then
    assertThat(result.isRight()).isTrue();
  }

  @Test
  void propertyCheckDeniesTheIdFoundByTheResourceIdSupplierWithoutAGrant() {
    // when
    final var result = service.check(alice, readTaskBySupplier(task -> "t1"), "task");

    // then
    assertThat(result.leftValue())
        .isEqualTo(new AuthorizationRejection.Permission(USER_TASK, READ_USER_TASK, "t1"));
  }

  @Test
  void propertyCheckNeedsAWildcardGrantWhenTheResourceIdSupplierFindsNoId() {
    // when
    final var result = service.check(alice, readTaskBySupplier(task -> null), "task");

    // then
    assertThat(result.leftValue())
        .isEqualTo(new AuthorizationRejection.Permission(USER_TASK, READ_USER_TASK, "*"));
  }

  @Test
  void propertyCheckWithPropertyNamesIsUnchanged() {
    // given
    grants.grant(EDITOR, USER_TASK, READ_USER_TASK, AuthorizationScope.WILDCARD);
    final var byAssignee =
        RequiredAuthorization.<String>of(b -> b.userTask().readUserTask().authorizedByAssignee());

    // when
    final var result = service.check(alice, byAssignee, "task");

    // then
    assertThat(result.leftValue())
        .isEqualTo(
            new AuthorizationRejection.Property(USER_TASK, READ_USER_TASK, Set.of("assignee")));
  }

  @Test
  void failsFastWhenAResourceTypeIsMissing() {
    // given
    final var noType = RequiredAuthorization.<String>of(b -> b.permissionType(PermissionType.READ));

    // when / then
    assertThatThrownBy(() -> service.check(alice, noType))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage(MISSING_TYPE_MESSAGE.formatted(null, PermissionType.READ));
    assertThatThrownBy(() -> service.check(alice, noType, "task"))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage(MISSING_TYPE_MESSAGE.formatted(null, PermissionType.READ));
  }

  @Test
  void failsFastWhenAResourceTypeIsMissingAndResourceIdsArePresent() {
    // given
    final var noType =
        RequiredAuthorization.<String>of(
            b -> b.permissionType(PermissionType.READ).resourceId("p1"));

    // when / then
    assertThatThrownBy(() -> service.check(alice, noType))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage(MISSING_TYPE_MESSAGE.formatted(null, PermissionType.READ));
  }

  @Test
  void failsFastWhenAPermissionTypeIsMissing() {
    // given
    final var noPermission = RequiredAuthorization.<String>of(b -> b.processDefinition());

    // when / then
    assertThatThrownBy(() -> service.check(alice, noPermission))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage(MISSING_TYPE_MESSAGE.formatted(PROCESS_DEFINITION, null));
  }

  @Test
  void propertyCheckFailsFastWhenAPermissionTypeIsMissing() {
    // given
    final var noPermission = RequiredAuthorization.<String>of(b -> b.userTask());

    // when / then
    assertThatThrownBy(() -> service.check(alice, noPermission, "task"))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage(MISSING_TYPE_MESSAGE.formatted(USER_TASK, null));
  }

  @Test
  void propertyCheckWithPropertyNamesFailsFastWhenAPermissionTypeIsMissing() {
    // given
    final var noPermission =
        RequiredAuthorization.<String>of(b -> b.userTask().authorizedByAssignee());

    // when / then
    assertThatThrownBy(() -> service.check(alice, noPermission, "task"))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage(MISSING_TYPE_MESSAGE.formatted(USER_TASK, null));
  }

  @Test
  void propertyCheckWithPropertyNamesFailsFastWhenAResourceTypeIsMissing() {
    // given
    final var noType =
        RequiredAuthorization.<String>of(
            b -> b.permissionType(PermissionType.READ_USER_TASK).authorizedByAssignee());

    // when / then
    assertThatThrownBy(() -> service.check(alice, noType, "task"))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage(MISSING_TYPE_MESSAGE.formatted(null, PermissionType.READ_USER_TASK));
  }

  private static RequiredAuthorization<String> readTaskBySupplier(
      final Function<String, @Nullable String> resourceIdSupplier) {
    return RequiredAuthorization.<String>of(
        b -> b.userTask().readUserTask().resourceIdSupplier(resourceIdSupplier));
  }

  private static RequiredAuthorization<String> emptyIdsRequirement() {
    return RequiredAuthorization.<String>of(
        b -> b.processDefinition().createProcessInstance().resourceIds(List.of()));
  }

  private AuthorizationService service() {
    return new AuthorizationService(
        new AuthorizationChecker(grants),
        new PropertyAuthorizationEvaluatorRegistry(List.of()),
        new ResourceAttributeExtractorRegistry(List.of()),
        true,
        false,
        claims -> alice,
        AuthorizationCheckLatencyRecorder.noop());
  }
}
