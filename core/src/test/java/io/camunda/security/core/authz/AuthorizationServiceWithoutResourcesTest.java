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
import static org.junit.jupiter.params.provider.Arguments.arguments;

import io.camunda.security.api.model.CamundaAuthentication;
import io.camunda.security.api.model.Either;
import io.camunda.security.api.model.authz.AuthorizationRejection;
import io.camunda.security.api.model.authz.AuthorizationResourceType;
import io.camunda.security.api.model.authz.AuthorizationScope;
import io.camunda.security.api.model.authz.PermissionType;
import io.camunda.security.core.auth.RequiredAuthorization;
import io.camunda.security.core.port.out.AuthorizationCheckLatencyRecorder;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;
import java.util.stream.Stream;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

/**
 * A check that names no resource needs a grant on all resources ({@code *}) for its resource type
 * and permission. These tests pin that rule against a real grant store.
 */
class AuthorizationServiceWithoutResourcesTest {

  private static final String EDITOR = "editor";
  private static final String MISSING_TYPE_MESSAGE =
      "An authorization check needs a resource type and a permission type"
          + " (resourceType=%s, permissionType=%s)";
  private static final Either<AuthorizationRejection, Void> ALLOWED = Either.right(null);
  private static final RequiredAuthorization<String> IDLESS =
      RequiredAuthorization.of(b -> b.processDefinition().createProcessInstance());
  private static final RequiredAuthorization<String> READ_TASK =
      RequiredAuthorization.of(b -> b.userTask().readUserTask());

  private final InMemoryGrants grants = new InMemoryGrants();
  private final CamundaAuthentication alice =
      CamundaAuthentication.of(b -> b.user("alice").roleIds(List.of(EDITOR)));
  private final AuthorizationService service = service();

  static Stream<Arguments> checksWithoutResourceIds() {
    final var deniedOnWildcard = denied(PROCESS_DEFINITION, CREATE_PROCESS_INSTANCE, "*");
    final var tenantCheck =
        RequiredAuthorization.<String>of(b -> b.tenant().permissionType(PermissionType.UPDATE));
    final var emptyIds =
        RequiredAuthorization.<String>of(
            b -> b.processDefinition().createProcessInstance().resourceIds(List.of()));
    final var supplierOnly =
        RequiredAuthorization.<String>of(
            b -> b.processDefinition().createProcessInstance().resourceIdSupplier(x -> "p1"));
    return Stream.of(
        arguments("no grant", null, IDLESS, deniedOnWildcard),
        arguments(
            "wildcard grant",
            grant(PROCESS_DEFINITION, CREATE_PROCESS_INSTANCE, AuthorizationScope.WILDCARD),
            IDLESS,
            ALLOWED),
        arguments(
            "grant on one resource only",
            grant(PROCESS_DEFINITION, CREATE_PROCESS_INSTANCE, AuthorizationScope.id("p1")),
            IDLESS,
            deniedOnWildcard),
        arguments(
            "wildcard grant for another permission",
            grant(PROCESS_DEFINITION, READ_PROCESS_DEFINITION, AuthorizationScope.WILDCARD),
            IDLESS,
            deniedOnWildcard),
        arguments(
            "wildcard grant for another resource type",
            grant(DECISION_DEFINITION, CREATE_PROCESS_INSTANCE, AuthorizationScope.WILDCARD),
            IDLESS,
            deniedOnWildcard),
        arguments("empty ID list, no grant", null, emptyIds, deniedOnWildcard),
        arguments(
            "empty ID list, wildcard grant",
            grant(PROCESS_DEFINITION, CREATE_PROCESS_INSTANCE, AuthorizationScope.WILDCARD),
            emptyIds,
            ALLOWED),
        arguments(
            "tenant, no grant",
            null,
            tenantCheck,
            Either.left(new AuthorizationRejection.Tenant("*"))),
        arguments(
            "tenant, wildcard grant",
            grant(TENANT, PermissionType.UPDATE, AuthorizationScope.WILDCARD),
            tenantCheck,
            ALLOWED),
        arguments(
            "only a resource ID supplier, which this overload does not read",
            grant(PROCESS_DEFINITION, CREATE_PROCESS_INSTANCE, AuthorizationScope.id("p1")),
            supplierOnly,
            deniedOnWildcard));
  }

  static Stream<Arguments> propertyChecksWithoutPropertyNames() {
    final var readT1 =
        RequiredAuthorization.<String>of(b -> b.userTask().readUserTask().resourceId("t1"));
    final var grantOnT1 = grant(USER_TASK, READ_USER_TASK, AuthorizationScope.id("t1"));
    return Stream.of(
        arguments("no IDs, no grant", null, READ_TASK, denied(USER_TASK, READ_USER_TASK, "*")),
        arguments(
            "no IDs, wildcard grant",
            grant(USER_TASK, READ_USER_TASK, AuthorizationScope.WILDCARD),
            READ_TASK,
            ALLOWED),
        arguments("resource ID, no grant", null, readT1, denied(USER_TASK, READ_USER_TASK, "t1")),
        arguments("resource ID, grant on it", grantOnT1, readT1, ALLOWED),
        arguments(
            "supplier finds an ID, grant on it",
            grantOnT1,
            readTaskBySupplier(task -> "t1"),
            ALLOWED),
        arguments(
            "supplier finds an ID, no grant",
            null,
            readTaskBySupplier(task -> "t1"),
            denied(USER_TASK, READ_USER_TASK, "t1")),
        arguments(
            "supplier finds no ID, no grant",
            null,
            readTaskBySupplier(task -> null),
            denied(USER_TASK, READ_USER_TASK, "*")));
  }

  static Stream<Arguments> requirementsWithoutAType() {
    return Stream.of(
        arguments(
            Overload.SCOPE,
            RequiredAuthorization.<String>of(b -> b.permissionType(PermissionType.READ)),
            MISSING_TYPE_MESSAGE.formatted(null, PermissionType.READ)),
        arguments(
            Overload.PROPERTY,
            RequiredAuthorization.<String>of(b -> b.permissionType(PermissionType.READ)),
            MISSING_TYPE_MESSAGE.formatted(null, PermissionType.READ)),
        arguments(
            Overload.SCOPE,
            RequiredAuthorization.<String>of(
                b -> b.permissionType(PermissionType.READ).resourceId("p1")),
            MISSING_TYPE_MESSAGE.formatted(null, PermissionType.READ)),
        arguments(
            Overload.SCOPE,
            RequiredAuthorization.<String>of(b -> b.processDefinition()),
            MISSING_TYPE_MESSAGE.formatted(PROCESS_DEFINITION, null)),
        arguments(
            Overload.PROPERTY,
            RequiredAuthorization.<String>of(b -> b.userTask()),
            MISSING_TYPE_MESSAGE.formatted(USER_TASK, null)),
        arguments(
            Overload.PROPERTY,
            RequiredAuthorization.<String>of(b -> b.userTask().authorizedByAssignee()),
            MISSING_TYPE_MESSAGE.formatted(USER_TASK, null)),
        arguments(
            Overload.PROPERTY,
            RequiredAuthorization.<String>of(
                b -> b.permissionType(PermissionType.READ_USER_TASK).authorizedByAssignee()),
            MISSING_TYPE_MESSAGE.formatted(null, PermissionType.READ_USER_TASK)));
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("checksWithoutResourceIds")
  void checksWithoutResourceIdsAgainstAWildcardGrant(
      final String description,
      final @Nullable Grant grant,
      final RequiredAuthorization<String> requirement,
      final Either<AuthorizationRejection, Void> expected) {
    // given
    given(grant);

    // when
    final var result = service.check(alice, requirement);

    // then
    assertThat(result).isEqualTo(expected);
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("propertyChecksWithoutPropertyNames")
  void propertyCheckWithoutPropertyNamesChecksByResourceId(
      final String description,
      final @Nullable Grant grant,
      final RequiredAuthorization<String> requirement,
      final Either<AuthorizationRejection, Void> expected) {
    // given
    given(grant);

    // when
    final var result = service.check(alice, requirement, "task");

    // then
    assertThat(result).isEqualTo(expected);
  }

  @ParameterizedTest
  @MethodSource("requirementsWithoutAType")
  void failsFastWhenAResourceTypeOrPermissionTypeIsMissing(
      final Overload overload,
      final RequiredAuthorization<String> requirement,
      final String expectedMessage) {
    // when / then
    assertThatThrownBy(() -> overload.check(service, alice, requirement))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage(expectedMessage);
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
    assertThat(allowed).isEqualTo(ALLOWED);
    assertThat(denied).isEqualTo(denied(PROCESS_DEFINITION, CREATE_PROCESS_INSTANCE, "p2"));
  }

  // The resolver here returns alice for any claims. AuthorizationServiceTest pins claim resolution.
  @Test
  void denyThroughTheClaimsOverloadWithoutResourceIdsWhenThePrincipalHasNoGrants() {
    // when
    final var result = service.check(Map.<String, Object>of("sub", "alice"), IDLESS);

    // then
    assertThat(result).isEqualTo(denied(PROCESS_DEFINITION, CREATE_PROCESS_INSTANCE, "*"));
  }

  @Test
  void allowThroughTheClaimsOverloadWithoutResourceIdsWithAWildcardGrant() {
    // given
    grants.grant(EDITOR, PROCESS_DEFINITION, CREATE_PROCESS_INSTANCE, AuthorizationScope.WILDCARD);

    // when
    final var result = service.check(Map.<String, Object>of("sub", "alice"), IDLESS);

    // then
    assertThat(result).isEqualTo(ALLOWED);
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

  private void given(final @Nullable Grant grant) {
    if (grant != null) {
      grants.grant(EDITOR, grant.resourceType(), grant.permissionType(), grant.scope());
    }
  }

  private static Grant grant(
      final AuthorizationResourceType resourceType,
      final PermissionType permissionType,
      final AuthorizationScope scope) {
    return new Grant(resourceType, permissionType, scope);
  }

  private static Either<AuthorizationRejection, Void> denied(
      final AuthorizationResourceType resourceType,
      final PermissionType permissionType,
      final String resourceId) {
    return Either.left(
        new AuthorizationRejection.Permission(resourceType, permissionType, resourceId));
  }

  private static RequiredAuthorization<String> readTaskBySupplier(
      final Function<String, @Nullable String> resourceIdSupplier) {
    return RequiredAuthorization.<String>of(
        b -> b.userTask().readUserTask().resourceIdSupplier(resourceIdSupplier));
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

  private record Grant(
      AuthorizationResourceType resourceType,
      PermissionType permissionType,
      AuthorizationScope scope) {}

  private enum Overload {
    SCOPE {
      @Override
      Either<AuthorizationRejection, Void> check(
          final AuthorizationService service,
          final CamundaAuthentication authentication,
          final RequiredAuthorization<String> requirement) {
        return service.check(authentication, requirement);
      }
    },
    PROPERTY {
      @Override
      Either<AuthorizationRejection, Void> check(
          final AuthorizationService service,
          final CamundaAuthentication authentication,
          final RequiredAuthorization<String> requirement) {
        return service.check(authentication, requirement, "task");
      }
    };

    abstract Either<AuthorizationRejection, Void> check(
        AuthorizationService service,
        CamundaAuthentication authentication,
        RequiredAuthorization<String> requirement);
  }
}
