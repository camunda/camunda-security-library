/*
 * Copyright Camunda Services GmbH and/or licensed to Camunda Services GmbH under
 * one or more contributor license agreements. See the NOTICE file distributed
 * with this work for additional information regarding copyright ownership.
 * Licensed under the Camunda License 1.0. You may not use this file
 * except in compliance with the Camunda License 1.0.
 */
package io.camunda.security.validation;

import static io.camunda.security.validation.ErrorMessages.ERROR_MESSAGE_EMPTY_ATTRIBUTE;

import io.camunda.security.api.model.authz.AuthorizationOwnerType;
import io.camunda.security.api.model.authz.AuthorizationScope;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import org.jspecify.annotations.Nullable;

public final class AuthorizationValidator {

  private static final String ERROR_MUTUALLY_EXCLUSIVE_IDENTIFIERS =
      "resourceId and resourcePropertyName are mutually exclusive. Provide only one of them";
  private static final String ERROR_MISSING_IDENTIFIER =
      "Either resourceId or resourcePropertyName must be provided";

  private final IdentifierValidator identifierValidator;

  public AuthorizationValidator(final IdentifierValidator identifierValidator) {
    this.identifierValidator = identifierValidator;
  }

  /**
   * Validates authorization properties. Determines the authorization type (ID-based vs
   * property-based) and validates accordingly.
   *
   * <p>As enum values are only checked for null-values and there are different enum types that
   * might be checked, they are typed as {@code Enum<?>}.
   *
   * @param ownerId the owner identifier
   * @param ownerType the owner type enum
   * @param resourceType the resource type enum
   * @param resourceId the resource identifier (mutually exclusive with resourcePropertyName)
   * @param resourcePropertyName the resource property name (mutually exclusive with resourceId)
   * @param permissions the set of permissions
   * @return a list of validation violations, empty if validation passes
   */
  public List<String> validate(
      final @Nullable String ownerId,
      final @Nullable Enum<?> ownerType,
      final @Nullable Enum<?> resourceType,
      final @Nullable String resourceId,
      final @Nullable String resourcePropertyName,
      final @Nullable Set<? extends Enum<?>> permissions) {

    final var violations = new ArrayList<String>();

    // owner validation
    if (ownerType instanceof final AuthorizationOwnerType authOwnerType) {
      switch (authOwnerType) {
        case GROUP -> identifierValidator.validateGroupId(ownerId, "ownerId", violations);
        case TENANT -> identifierValidator.validateTenantId(ownerId, "ownerId", violations);
        default -> identifierValidator.validateId(ownerId, "ownerId", violations);
      }
    } else {
      if (ownerType == null) {
        violations.add(ERROR_MESSAGE_EMPTY_ATTRIBUTE.formatted("ownerType"));
      }
      identifierValidator.validateId(ownerId, "ownerId", violations);
    }

    // resource validation
    if (resourceType == null) {
      violations.add(ERROR_MESSAGE_EMPTY_ATTRIBUTE.formatted("resourceType"));
    }

    // permissions validation
    if (permissions == null || permissions.isEmpty()) {
      violations.add(ERROR_MESSAGE_EMPTY_ATTRIBUTE.formatted("permissionTypes"));
    }

    final boolean hasResourceId = resourceId != null && !resourceId.isBlank();
    final boolean hasPropertyName = resourcePropertyName != null && !resourcePropertyName.isBlank();

    // Check that only one identifier type is provided (ID-based XOR property-based)
    if (hasResourceId && hasPropertyName) {
      violations.add(ERROR_MUTUALLY_EXCLUSIVE_IDENTIFIERS);
      return violations; // Early return as this is a structural error
    }

    // Check that at least one identifier type is provided
    if (!hasResourceId && !hasPropertyName) {
      violations.add(ERROR_MISSING_IDENTIFIER);
      return violations; // Early return as this is a structural error
    }

    // Validate the provided identifier
    if (hasResourceId) {
      identifierValidator.validateId(
          resourceId, "resourceId", violations, AuthorizationScope.WILDCARD_CHAR::equals);
    } else {
      identifierValidator.validateId(resourcePropertyName, "resourcePropertyName", violations);
    }

    return violations;
  }
}
