/*
 * Copyright Camunda Services GmbH and/or licensed to Camunda Services GmbH under
 * one or more contributor license agreements. See the NOTICE file distributed
 * with this work for additional information regarding copyright ownership.
 * Licensed under the Camunda License 1.0. You may not use this file
 * except in compliance with the Camunda License 1.0.
 */
package io.camunda.security.api.model.authz;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.Test;

class ResourceTypeTest {

  @Test
  void componentSupportsAccess() {
    assertThat(ResourceType.COMPONENT.getSupportedPermissionTypes())
        .containsExactly(PermissionType.ACCESS);
  }

  @Test
  void getUserProvidedResourceTypesExcludesUnspecified() {
    assertThat(ResourceType.getUserProvidedResourceTypes())
        .doesNotContain(ResourceType.UNSPECIFIED)
        .contains(ResourceType.COMPONENT, ResourceType.USER_TASK);
  }

  @Test
  void buildResourcePermissionsMapHasComponentAccess() {
    final var map = ResourceType.buildResourcePermissionsMap();

    assertThat(map).doesNotContainKey("UNSPECIFIED");
    assertThat(map.get("COMPONENT")).containsExactly("ACCESS");
  }

  @Test
  void processDefinitionSupportsSuspendProcessInstance() {
    assertThat(ResourceType.PROCESS_DEFINITION.getSupportedPermissionTypes())
        .contains(PermissionType.SUSPEND_PROCESS_INSTANCE);
  }

  @Test
  void processDefinitionSupportsSuspendProcessDefinition() {
    assertThat(ResourceType.PROCESS_DEFINITION.getSupportedPermissionTypes())
        .contains(PermissionType.SUSPEND_PROCESS_DEFINITION);
  }

  @Test
  void processDefinitionSupportsReadCase() {
    assertThat(ResourceType.PROCESS_DEFINITION.getSupportedPermissionTypes())
        .contains(PermissionType.READ_CASE);
  }

  @Test
  void batchSupportsCreateBatchOperationSuspendProcessInstance() {
    assertThat(ResourceType.BATCH.getSupportedPermissionTypes())
        .contains(PermissionType.CREATE_BATCH_OPERATION_SUSPEND_PROCESS_INSTANCE);
  }

  @Test
  void secretSupportsReadAndReveal() {
    assertThat(ResourceType.SECRET.getSupportedPermissionTypes())
        .containsExactlyInAnyOrder(PermissionType.READ, PermissionType.REVEAL);
  }

  @Test
  void buildResourcePermissionsMapHasSecretReadReveal() {
    final var map = ResourceType.buildResourcePermissionsMap();

    assertThat(map).doesNotContainKey("UNSPECIFIED");
    assertThat(map.get("SECRET")).containsExactlyInAnyOrder("READ", "REVEAL");
  }

  @Test
  void probeSupportsCreateAndAnswer() {
    assertThat(ResourceType.PROBE.getSupportedPermissionTypes())
        .containsExactlyInAnyOrder(PermissionType.CREATE, PermissionType.ANSWER);
  }

  @Test
  void buildResourcePermissionsMapHasProbeCreateAnswer() {
    final var map = ResourceType.buildResourcePermissionsMap();

    assertThat(map).doesNotContainKey("UNSPECIFIED");
    assertThat(map.get("PROBE")).containsExactly("ANSWER", "CREATE");
  }

  @Test
  void backupSupportsCreateReadDeleteRestore() {
    assertThat(ResourceType.BACKUP.getSupportedPermissionTypes())
        .containsExactlyInAnyOrder(
            PermissionType.CREATE,
            PermissionType.READ,
            PermissionType.DELETE,
            PermissionType.RESTORE);
  }

  @Test
  void buildResourcePermissionsMapHasBackupPermissions() {
    final var map = ResourceType.buildResourcePermissionsMap();

    assertThat(map).doesNotContainKey("UNSPECIFIED");
    assertThat(map.get("BACKUP")).containsExactlyInAnyOrder("CREATE", "READ", "DELETE", "RESTORE");
  }

  @Test
  void exporterSupportsPause() {
    assertThat(ResourceType.EXPORTER.getSupportedPermissionTypes())
        .containsExactly(PermissionType.PAUSE);
  }

  @Test
  void buildResourcePermissionsMapHasExporterPause() {
    final var map = ResourceType.buildResourcePermissionsMap();

    assertThat(map).doesNotContainKey("UNSPECIFIED");
    assertThat(map.get("EXPORTER")).containsExactly("PAUSE");
  }

  @Test
  void getSupportedPermissionTypesReturnsImmutableView() {
    final var permissions = ResourceType.COMPONENT.getSupportedPermissionTypes();

    assertThatThrownBy(() -> permissions.add(PermissionType.UPDATE))
        .isInstanceOf(UnsupportedOperationException.class);
    assertThatThrownBy(permissions::clear).isInstanceOf(UnsupportedOperationException.class);
  }

  @Test
  void workspaceSupportsCreateReadUpdateDeleteRestorePurge() {
    assertThat(ResourceType.WORKSPACE.getSupportedPermissionTypes())
        .containsExactlyInAnyOrder(
            PermissionType.CREATE,
            PermissionType.READ,
            PermissionType.UPDATE,
            PermissionType.DELETE,
            PermissionType.RESTORE,
            PermissionType.PURGE);
  }

  @Test
  void workspaceMembershipSupportsCrudAndReadInvitation() {
    assertThat(ResourceType.WORKSPACE_MEMBERSHIP.getSupportedPermissionTypes())
        .containsExactlyInAnyOrder(
            PermissionType.CREATE,
            PermissionType.READ,
            PermissionType.READ_INVITATION,
            PermissionType.UPDATE,
            PermissionType.DELETE);
  }

  @Test
  void fileSupportsAllContentPermissions() {
    assertThat(ResourceType.FILE.getSupportedPermissionTypes())
        .containsExactlyInAnyOrder(
            PermissionType.CREATE,
            PermissionType.READ,
            PermissionType.UPDATE,
            PermissionType.DELETE,
            PermissionType.RESTORE,
            PermissionType.PURGE,
            PermissionType.DEPLOY,
            PermissionType.EXECUTE,
            PermissionType.SHARE);
  }

  @Test
  void projectSnapshotSupportsReviewPermissions() {
    assertThat(ResourceType.PROJECT_SNAPSHOT.getSupportedPermissionTypes())
        .containsExactlyInAnyOrder(
            PermissionType.CREATE,
            PermissionType.READ,
            PermissionType.UPDATE,
            PermissionType.DELETE,
            PermissionType.RESTORE,
            PermissionType.REQUEST_REVIEW,
            PermissionType.SUBMIT_REVIEW);
  }

  @Test
  void catalogSupportsReadUsageCrudAndPublish() {
    assertThat(ResourceType.CATALOG.getSupportedPermissionTypes())
        .containsExactlyInAnyOrder(
            PermissionType.READ,
            PermissionType.READ_USAGE_METRIC,
            PermissionType.CREATE,
            PermissionType.UPDATE,
            PermissionType.DELETE,
            PermissionType.PUBLISH);
  }

  @Test
  void organizationSupportsReadUpdate() {
    assertThat(ResourceType.ORGANIZATION.getSupportedPermissionTypes())
        .containsExactlyInAnyOrder(PermissionType.READ, PermissionType.UPDATE);
  }

  @Test
  void environmentSupportsReadUpdateDeploy() {
    assertThat(ResourceType.ENVIRONMENT.getSupportedPermissionTypes())
        .containsExactlyInAnyOrder(
            PermissionType.READ, PermissionType.UPDATE, PermissionType.DEPLOY);
  }

  @Test
  void commentSupportsCrud() {
    assertThat(ResourceType.COMMENT.getSupportedPermissionTypes())
        .containsExactlyInAnyOrder(
            PermissionType.CREATE,
            PermissionType.READ,
            PermissionType.UPDATE,
            PermissionType.DELETE);
  }

  @Test
  void credentialSupportsCrudAndDeploy() {
    assertThat(ResourceType.CREDENTIAL.getSupportedPermissionTypes())
        .containsExactlyInAnyOrder(
            PermissionType.CREATE,
            PermissionType.READ,
            PermissionType.UPDATE,
            PermissionType.DELETE,
            PermissionType.DEPLOY);
  }

  @Test
  void gitSyncSupportsCrud() {
    assertThat(ResourceType.GIT_SYNC.getSupportedPermissionTypes())
        .containsExactlyInAnyOrder(
            PermissionType.CREATE,
            PermissionType.READ,
            PermissionType.UPDATE,
            PermissionType.DELETE);
  }

  @Test
  void businessValueSupportsReadOnly() {
    assertThat(ResourceType.BUSINESS_VALUE.getSupportedPermissionTypes())
        .containsExactly(PermissionType.READ);
  }

  @Test
  void buildResourcePermissionsMapHasHubTypes() {
    final var map = ResourceType.buildResourcePermissionsMap();

    assertThat(map.get("WORKSPACE"))
        .containsExactlyInAnyOrder("CREATE", "READ", "UPDATE", "DELETE", "RESTORE", "PURGE");
    assertThat(map.get("FILE"))
        .containsExactlyInAnyOrder(
            "CREATE", "READ", "UPDATE", "DELETE", "RESTORE", "PURGE", "DEPLOY", "EXECUTE", "SHARE");
    assertThat(map)
        .containsKeys(
            "BUSINESS_VALUE",
            "CATALOG",
            "CATALOG_ASSET",
            "CLUSTER",
            "COMMENT",
            "CREDENTIAL",
            "ENVIRONMENT",
            "GIT_SYNC",
            "ORGANIZATION",
            "PROJECT",
            "PROJECT_SNAPSHOT",
            "FILE_VERSION",
            "WORKSPACE_MEMBERSHIP");
  }

  @Test
  void getUserProvidedResourceTypesIncludesHubTypes() {
    assertThat(ResourceType.getUserProvidedResourceTypes())
        .contains(ResourceType.WORKSPACE, ResourceType.PROJECT, ResourceType.FILE);
  }
}
