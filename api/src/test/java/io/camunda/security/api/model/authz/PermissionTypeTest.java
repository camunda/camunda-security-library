/*
 * Copyright Camunda Services GmbH and/or licensed to Camunda Services GmbH under
 * one or more contributor license agreements. See the NOTICE file distributed
 * with this work for additional information regarding copyright ownership.
 * Licensed under the Camunda License 1.0. You may not use this file
 * except in compliance with the Camunda License 1.0.
 */
package io.camunda.security.api.model.authz;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

class PermissionTypeTest {

  @Test
  void readPermissionsAreFlagged() {
    assertThat(PermissionType.READ.isReadPermission()).isTrue();
    assertThat(PermissionType.READ_PROCESS_DEFINITION.isReadPermission()).isTrue();
    assertThat(PermissionType.ACCESS.isReadPermission()).isTrue();
  }

  @Test
  void writePermissionsAreNotReadPermissions() {
    assertThat(PermissionType.UPDATE.isReadPermission()).isFalse();
    assertThat(PermissionType.DELETE.isReadPermission()).isFalse();
    assertThat(PermissionType.CREATE.isReadPermission()).isFalse();
  }

  @Test
  void suspendProcessInstancePermissionsAreNotReadPermissions() {
    assertThat(PermissionType.SUSPEND_PROCESS_INSTANCE.isReadPermission()).isFalse();
    assertThat(PermissionType.CREATE_BATCH_OPERATION_SUSPEND_PROCESS_INSTANCE.isReadPermission())
        .isFalse();
  }

  @Test
  void suspendProcessDefinitionIsNotFlaggedAsReadPermission() {
    assertThat(PermissionType.SUSPEND_PROCESS_DEFINITION.isReadPermission()).isFalse();
  }

  @Test
  void readCaseIsFlaggedAsReadPermission() {
    assertThat(PermissionType.READ_CASE.isReadPermission()).isTrue();
  }

  @Test
  void revealIsNotFlaggedAsReadPermission() {
    // REVEAL exposes secret values, so it must not be treated as a read permission.
    assertThat(PermissionType.REVEAL.isReadPermission()).isFalse();
  }

  @Test
  void answerIsNotFlaggedAsReadPermission() {
    // ANSWER lets a worker receive the secret values in a probe, so it must not be a read.
    assertThat(PermissionType.ANSWER.isReadPermission()).isFalse();
  }

  @Test
  void pauseIsNotFlaggedAsReadPermission() {
    // PAUSE is a control operation (e.g. pausing exporting), not a read.
    assertThat(PermissionType.PAUSE.isReadPermission()).isFalse();
  }

  @Test
  void restoreIsNotFlaggedAsReadPermission() {
    // RESTORE is a control operation (e.g. restoring a backup), not a read.
    assertThat(PermissionType.RESTORE.isReadPermission()).isFalse();
  }

  @Test
  void readInvitationIsFlaggedAsReadPermission() {
    // READ_INVITATION lists the pending invitations of a workspace, so it is a read.
    assertThat(PermissionType.READ_INVITATION.isReadPermission()).isTrue();
  }

  @Test
  void hubPermissionsAreNotReadPermissions() {
    // PURGE/DEPLOY/EXECUTE/PUBLISH/SHARE/REQUEST_REVIEW/SUBMIT_REVIEW are write or control
    // operations, not reads.
    assertThat(PermissionType.PURGE.isReadPermission()).isFalse();
    assertThat(PermissionType.DEPLOY.isReadPermission()).isFalse();
    assertThat(PermissionType.EXECUTE.isReadPermission()).isFalse();
    assertThat(PermissionType.SHARE.isReadPermission()).isFalse();
    assertThat(PermissionType.PUBLISH.isReadPermission()).isFalse();
    assertThat(PermissionType.REQUEST_REVIEW.isReadPermission()).isFalse();
    assertThat(PermissionType.SUBMIT_REVIEW.isReadPermission()).isFalse();
  }
}
