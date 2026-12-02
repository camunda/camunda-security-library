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
import org.junit.jupiter.api.Test;

/**
 * A check that names no resource needs a grant on all resources ({@code *}) for its resource type
 * and permission. These tests pin that rule against a real grant store.
 */
class AuthorizationServiceWithoutResourcesTest {

  private static final String EDITOR = "editor";
  private static final String MISSING_TYPE_MESSAGE =
      "An authorization check needs a resource type and a permission type";

  private final InMemoryGrants grants = new InMemoryGrants();
  private final CamundaAuthentication alice =
      CamundaAuthentication.of(b -> b.user("alice").roleIds(List.of(EDITOR)));
  private final RequiredAuthorization<String> idless =
      RequiredAuthorization.<String>of(b -> b.processDefinition().createProcessInstance());
  private final AuthorizationService service = service(true);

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
    assertThat(result.isLeft()).isTrue();
  }

  @Test
  void deniesWithoutResourceIdsWhenTheWildcardGrantIsForAnotherPermission() {
    // given
    grants.grant(EDITOR, PROCESS_DEFINITION, READ_PROCESS_DEFINITION, AuthorizationScope.WILDCARD);

    // when
    final var result = service.check(alice, idless);

    // then
    assertThat(result.isLeft()).isTrue();
  }

  @Test
  void deniesWithoutResourceIdsWhenTheWildcardGrantIsForAnotherResourceType() {
    // given
    grants.grant(EDITOR, DECISION_DEFINITION, CREATE_PROCESS_INSTANCE, AuthorizationScope.WILDCARD);

    // when
    final var result = service.check(alice, idless);

    // then
    assertThat(result.isLeft()).isTrue();
  }

  @Test
  void treatsAnEmptyResourceIdListLikeNoResourceIds() {
    // given
    final var emptyIds =
        RequiredAuthorization.<String>of(
            b -> b.processDefinition().createProcessInstance().resourceIds(List.of()));

    // when
    final var withoutGrant = service.check(alice, emptyIds);
    grants.grant(EDITOR, PROCESS_DEFINITION, CREATE_PROCESS_INSTANCE, AuthorizationScope.WILDCARD);
    final var withGrant = service.check(alice, emptyIds);

    // then
    assertThat(withoutGrant.leftValue())
        .isEqualTo(
            new AuthorizationRejection.Permission(
                PROCESS_DEFINITION, CREATE_PROCESS_INSTANCE, "*"));
    assertThat(withGrant.isRight()).isTrue();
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
  void requiresAWildcardGrantWhenOnlyAResourceIdSupplierIsSet() {
    // given
    grants.grant(EDITOR, PROCESS_DEFINITION, CREATE_PROCESS_INSTANCE, AuthorizationScope.id("p1"));
    final var supplierOnly =
        RequiredAuthorization.<String>of(
            b -> b.processDefinition().createProcessInstance().resourceIdSupplier(x -> "p1"));

    // when
    final var result = service.check(alice, supplierOnly);

    // then
    assertThat(result.isLeft()).isTrue();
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

  @Test
  void claimsCheckDeniesWithoutResourceIdsWhenThePrincipalHasNoGrants() {
    // when
    final var result = service.check(Map.<String, Object>of("sub", "alice"), idless);

    // then
    assertThat(result.leftValue())
        .isEqualTo(
            new AuthorizationRejection.Permission(
                PROCESS_DEFINITION, CREATE_PROCESS_INSTANCE, "*"));
  }

  @Test
  void claimsCheckAllowsWithoutResourceIdsWithAWildcardGrant() {
    // given
    grants.grant(EDITOR, PROCESS_DEFINITION, CREATE_PROCESS_INSTANCE, AuthorizationScope.WILDCARD);

    // when
    final var result = service.check(Map.<String, Object>of("sub", "alice"), idless);

    // then
    assertThat(result.isRight()).isTrue();
  }

  @Test
  void propertyCheckWithoutPropertyNamesOrIdsNeedsAWildcardGrant() {
    // given
    final var readTask = RequiredAuthorization.<String>of(b -> b.userTask().readUserTask());

    // when
    final var withoutGrant = service.check(alice, readTask, "task");
    grants.grant(EDITOR, USER_TASK, READ_USER_TASK, AuthorizationScope.WILDCARD);
    final var withGrant = service.check(alice, readTask, "task");

    // then
    assertThat(withoutGrant.leftValue())
        .isEqualTo(new AuthorizationRejection.Permission(USER_TASK, READ_USER_TASK, "*"));
    assertThat(withGrant.isRight()).isTrue();
  }

  @Test
  void propertyCheckWithoutPropertyNamesChecksTheResourceIds() {
    // given
    final var readT1 =
        RequiredAuthorization.<String>of(b -> b.userTask().readUserTask().resourceId("t1"));

    // when
    final var withoutGrant = service.check(alice, readT1, "task");
    grants.grant(EDITOR, USER_TASK, READ_USER_TASK, AuthorizationScope.id("t1"));
    final var withGrant = service.check(alice, readT1, "task");

    // then
    assertThat(withoutGrant.leftValue())
        .isEqualTo(new AuthorizationRejection.Permission(USER_TASK, READ_USER_TASK, "t1"));
    assertThat(withGrant.isRight()).isTrue();
  }

  @Test
  void propertyCheckWithPropertyNamesIsUnchanged() {
    // given
    final var byAssignee =
        RequiredAuthorization.<String>of(b -> b.userTask().readUserTask().authorizedByAssignee());

    // when
    final var result = service.check(alice, byAssignee, "task");

    // then
    assertThat(result.leftValue()).isInstanceOf(AuthorizationRejection.Property.class);
  }

  @Test
  void failsFastWhenAResourceTypeIsMissing() {
    // given
    final var noType = RequiredAuthorization.<String>of(b -> b.permissionType(PermissionType.READ));

    // when / then
    assertThatThrownBy(() -> service.check(alice, noType))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage(MISSING_TYPE_MESSAGE);
    assertThatThrownBy(() -> service.check(alice, noType, "task"))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage(MISSING_TYPE_MESSAGE);
  }

  @Test
  void allowsEveryCheckWithoutResourcesWhenAuthorizationIsDisabled() {
    // given
    final var disabled = service(false);

    // when / then
    assertThat(disabled.check(alice, idless).isRight()).isTrue();
    assertThat(disabled.check(Map.<String, Object>of("sub", "alice"), idless).isRight()).isTrue();
    assertThat(disabled.check(alice, idless, "resource").isRight()).isTrue();
  }

  private AuthorizationService service(final boolean authorizationEnabled) {
    return new AuthorizationService(
        new AuthorizationChecker(grants),
        new PropertyAuthorizationEvaluatorRegistry(List.of()),
        new ResourceAttributeExtractorRegistry(List.of()),
        authorizationEnabled,
        false,
        claims -> alice,
        AuthorizationCheckLatencyRecorder.noop());
  }
}
