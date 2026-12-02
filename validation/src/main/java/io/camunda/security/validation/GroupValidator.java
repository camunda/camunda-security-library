/*
 * Copyright Camunda Services GmbH and/or licensed to Camunda Services GmbH under
 * one or more contributor license agreements. See the NOTICE file distributed
 * with this work for additional information regarding copyright ownership.
 * Licensed under the Camunda License 1.0. You may not use this file
 * except in compliance with the Camunda License 1.0.
 */
package io.camunda.security.validation;

import static io.camunda.security.validation.ErrorMessages.ERROR_MESSAGE_EMPTY_ATTRIBUTE;

import io.camunda.security.api.model.authz.EntityType;
import java.util.ArrayList;
import java.util.List;
import org.jspecify.annotations.Nullable;

public final class GroupValidator {

  private final IdentifierValidator identifierValidator;

  public GroupValidator(final IdentifierValidator identifierValidator) {
    this.identifierValidator = identifierValidator;
  }

  public List<String> validate(final @Nullable String groupId, final @Nullable String name) {
    final List<String> violations = new ArrayList<>();
    validateGroupId(groupId, violations);
    validateGroupName(name, violations);
    return violations;
  }

  public List<String> validateMembers(
      final @Nullable List<String> memberIds, final @Nullable EntityType memberType) {
    return identifierValidator.validateMembers(memberIds, memberType);
  }

  public List<String> validateMember(
      final @Nullable String groupId,
      final @Nullable String memberId,
      final @Nullable EntityType memberType) {
    final List<String> violations = new ArrayList<>();
    validateGroupId(groupId, violations);
    identifierValidator.validateMemberId(memberId, memberType, violations);
    return violations;
  }

  private void validateGroupId(final @Nullable String id, final List<String> violations) {
    identifierValidator.validateGroupId(id, violations);
  }

  private static void validateGroupName(
      final @Nullable String name, final List<String> violations) {
    if (name == null || name.isBlank()) {
      violations.add(ERROR_MESSAGE_EMPTY_ATTRIBUTE.formatted("name"));
    } else if (name.length() > ValidationConstants.MAX_FIELD_LENGTH) {
      violations.add(
          ErrorMessages.ERROR_MESSAGE_TOO_MANY_CHARACTERS.formatted(
              "name", ValidationConstants.MAX_FIELD_LENGTH));
    }
  }
}
