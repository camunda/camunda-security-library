/*
 * Copyright Camunda Services GmbH and/or licensed to Camunda Services GmbH under
 * one or more contributor license agreements. See the NOTICE file distributed
 * with this work for additional information regarding copyright ownership.
 * Licensed under the Camunda License 1.0. You may not use this file
 * except in compliance with the Camunda License 1.0.
 */
package io.camunda.security.validation;

import static io.camunda.security.validation.ErrorMessages.ERROR_MESSAGE_EMPTY_ATTRIBUTE;
import static io.camunda.security.validation.ErrorMessages.ERROR_MESSAGE_ILLEGAL_CHARACTER;
import static io.camunda.security.validation.ErrorMessages.ERROR_MESSAGE_TOO_MANY_CHARACTERS;
import static java.util.Collections.emptyList;

import io.camunda.security.api.model.authz.EntityType;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Predicate;
import java.util.regex.Pattern;
import org.jspecify.annotations.Nullable;

public final class IdentifierValidator {

  /** Stricter validation for tenant IDs */
  public static final Pattern TENANT_ID_MASK = Pattern.compile("^[\\w\\.-]{1,31}$");

  public static final String DEFAULT_TENANT_ID = "<default>";

  private static final int TENANT_ID_MAX_LENGTH = 31;

  private final Pattern idPattern;

  /** To allow for the "bring your own groups" feature, we need a separate ID pattern. */
  private final Pattern groupIdPattern;

  public IdentifierValidator(final Pattern idPattern, final Pattern groupIdPattern) {
    this.idPattern = idPattern;
    this.groupIdPattern = groupIdPattern;
  }

  public List<String> validateMembers(
      final @Nullable List<String> memberIds, final @Nullable EntityType memberType) {
    if (memberIds == null) {
      return emptyList();
    }
    final List<String> violations = new ArrayList<>();
    memberIds.forEach(memberId -> validateMemberId(memberId, memberType, violations));
    return violations;
  }

  public void validateMemberId(
      final @Nullable String entityId,
      final @Nullable EntityType entityType,
      final List<String> violations) {
    if (entityType == null) {
      validateId(entityId, "entityId", violations);
      return;
    }
    if (entityType == EntityType.GROUP) {
      validateGroupId(entityId, violations);
      return;
    }
    final var propertyName =
        switch (entityType) {
          case USER -> "username";
          case MAPPING_RULE -> "mappingRuleId";
          case ROLE -> "roleId";
          case CLIENT -> "clientId";
          default -> "entityId";
        };
    validateId(entityId, propertyName, violations);
  }

  public void validateId(
      final @Nullable String id, final String propertyName, final List<String> violations) {
    validateId(id, propertyName, violations, s -> false);
  }

  public void validateId(
      final @Nullable String id,
      final String propertyName,
      final List<String> violations,
      final Predicate<String> alternativeCheck) {
    validateIdInternal(
        id,
        propertyName,
        violations,
        idPattern,
        alternativeCheck,
        ValidationConstants.MAX_FIELD_LENGTH);
  }

  public void validateTenantId(final @Nullable String id, final List<String> violations) {
    validateTenantId(id, "tenantId", violations);
  }

  public void validateTenantId(
      final @Nullable String id, final String propertyName, final List<String> violations) {
    validateIdInternal(
        id,
        propertyName,
        violations,
        TENANT_ID_MASK,
        DEFAULT_TENANT_ID::equals,
        TENANT_ID_MAX_LENGTH);
  }

  public void validateGroupId(final @Nullable String id, final List<String> violations) {
    validateGroupId(id, "groupId", violations);
  }

  public void validateGroupId(
      final @Nullable String id, final String propertyName, final List<String> violations) {
    validateIdInternal(
        id,
        propertyName,
        violations,
        groupIdPattern,
        s -> false,
        ValidationConstants.MAX_FIELD_LENGTH);
  }

  private static void validateIdInternal(
      final @Nullable String id,
      final String propertyName,
      final List<String> violations,
      final Pattern idPattern,
      final Predicate<String> alternativeCheck,
      final int maxLength) {
    if (id == null || id.isBlank()) {
      violations.add(ERROR_MESSAGE_EMPTY_ATTRIBUTE.formatted(propertyName));
    } else if (id.length() > maxLength) {
      violations.add(ERROR_MESSAGE_TOO_MANY_CHARACTERS.formatted(propertyName, maxLength));
    } else if (!(idPattern.matcher(id).matches() || alternativeCheck.test(id))) {
      violations.add(ERROR_MESSAGE_ILLEGAL_CHARACTER.formatted(propertyName, idPattern));
    }
  }
}
