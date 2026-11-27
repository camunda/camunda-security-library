/*
 * Copyright Camunda Services GmbH and/or licensed to Camunda Services GmbH under
 * one or more contributor license agreements. See the NOTICE file distributed
 * with this work for additional information regarding copyright ownership.
 * Licensed under the Camunda License 1.0. You may not use this file
 * except in compliance with the Camunda License 1.0.
 */
package io.camunda.security.core.authz;

import static io.camunda.security.api.model.authz.ResourceAttribute.WORKSPACE_ID;
import static org.assertj.core.api.Assertions.assertThat;

import io.camunda.security.api.context.ResourceAttributeExtractor;
import io.camunda.security.api.model.CamundaAuthentication;
import io.camunda.security.api.model.authz.AuthorizationRejection;
import io.camunda.security.api.model.authz.AuthorizationScope;
import io.camunda.security.api.model.authz.ConditionalMembership;
import io.camunda.security.api.model.authz.MembershipCondition;
import io.camunda.security.api.model.authz.Operand;
import io.camunda.security.api.model.authz.PermissionTypeModel;
import io.camunda.security.api.model.authz.ResourceAttribute;
import io.camunda.security.api.model.authz.ResourceTypeModel;
import io.camunda.security.core.auth.RequiredAuthorization;
import io.camunda.security.core.port.out.AuthorizationCheckLatencyRecorder;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;

/**
 * Resource types and permission types that a host defines, not CSL (ADR-0052). The check mechanism
 * evaluates them, and matches them to the CSL types by name.
 */
class HostDefinedTypesTest {

  private static final String ROLE = "r";

  private final InMemoryGrants grants = new InMemoryGrants();

  @Test
  void hostTypeIsAllowedWhenGranted() {
    // given
    grants.grant(ROLE, HostResourceType.WIDGET, HostPermission.FROB, AuthorizationScope.of("w1"));

    // when
    final var result = service(List.of()).check(member(), frob(HostResourceType.WIDGET, "w1"));

    // then
    assertThat(result.isRight()).isTrue();
  }

  @Test
  void hostTypeIsDeniedWithHostTypesInTheRejection() {
    // when
    final var result = service(List.of()).check(member(), frob(HostResourceType.WIDGET, "w1"));

    // then
    assertThat(result.leftValue())
        .isEqualTo(
            new AuthorizationRejection.Permission(
                HostResourceType.WIDGET, HostPermission.FROB, "w1"));
  }

  @Test
  void hostTenantNamedTypeIsRejectedAsTenant() {
    // when
    final var result = service(List.of()).check(member(), frob(HostResourceType.TENANT, "t1"));

    // then
    assertThat(result.leftValue()).isEqualTo(new AuthorizationRejection.Tenant("t1"));
  }

  @Test
  void hostTenantNamedTypeIsRejectedAsTenantOnTheConditionalPath() {
    // given a membership whose condition the resource does not meet
    grants.grant(ROLE, HostResourceType.TENANT, HostPermission.FROB, AuthorizationScope.WILDCARD);
    final var alice =
        CamundaAuthentication.of(
            b ->
                b.user("alice")
                    .conditionalRoleMemberships(
                        List.of(
                            new ConditionalMembership(
                                ROLE,
                                List.of(
                                    new MembershipCondition(
                                        WORKSPACE_ID, new Operand.Equals("payments")))))));
    final RequiredAuthorization<Workspace> frobTenant =
        RequiredAuthorization.<Workspace>of(
            b ->
                b.resourceType(HostResourceType.TENANT)
                    .permissionType(HostPermission.FROB)
                    .resourceIdSupplier(Workspace::id));

    // when
    final var result =
        service(List.of(new WorkspaceExtractor()))
            .check(alice, frobTenant, new Workspace("t1", "billing"));

    // then
    assertThat(result.leftValue()).isEqualTo(new AuthorizationRejection.Tenant("t1"));
  }

  private static RequiredAuthorization<Object> frob(
      final HostResourceType resourceType, final String resourceId) {
    return RequiredAuthorization.of(
        b ->
            b.resourceType(resourceType)
                .permissionType(HostPermission.FROB)
                .resourceIds(List.of(resourceId)));
  }

  private static CamundaAuthentication member() {
    return CamundaAuthentication.of(b -> b.user("alice").roleIds(List.of(ROLE)));
  }

  private AuthorizationService service(final List<ResourceAttributeExtractor<?>> extractors) {
    return new AuthorizationService(
        new AuthorizationChecker(grants),
        new PropertyAuthorizationEvaluatorRegistry(List.of()),
        new ResourceAttributeExtractorRegistry(extractors),
        true,
        false,
        claims -> CamundaAuthentication.none(),
        AuthorizationCheckLatencyRecorder.noop());
  }

  private enum HostResourceType implements ResourceTypeModel {
    TENANT,
    WIDGET
  }

  private enum HostPermission implements PermissionTypeModel {
    FROB
  }

  private record Workspace(String id, String workspace) {}

  private static final class WorkspaceExtractor implements ResourceAttributeExtractor<Workspace> {

    @Override
    public ResourceTypeModel resourceType() {
      return HostResourceType.TENANT;
    }

    @Override
    public Class<Workspace> resourceClass() {
      return Workspace.class;
    }

    @Override
    public Map<ResourceAttribute, Set<String>> attributesOf(final Workspace resource) {
      return Map.of(WORKSPACE_ID, Set.of(resource.workspace()));
    }
  }
}
