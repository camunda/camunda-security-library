/*
 * Copyright Camunda Services GmbH and/or licensed to Camunda Services GmbH under
 * one or more contributor license agreements. See the NOTICE file distributed
 * with this work for additional information regarding copyright ownership.
 * Licensed under the Camunda License 1.0. You may not use this file
 * except in compliance with the Camunda License 1.0.
 */
package io.camunda.security.spring.oidc;

import io.camunda.security.api.model.config.oidc.OidcConfiguration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import org.jspecify.annotations.Nullable;

/**
 * The {@code resource} values of a registration, as the login of the host sends them to the
 * identity provider. The login uses the {@code resource} property when it is not {@code null} and
 * not empty. Otherwise it uses the key {@code resource} of {@code
 * authorize-request.additional-parameters}. This class follows the same rule as {@code
 * CamundaOidcAuthorizationRequestResolver}.
 *
 * <p>The values of the map key convert to strings in this way:
 *
 * <ul>
 *   <li>A string stays as it is.
 *   <li>A number or a boolean becomes a string.
 *   <li>A list or an array gives one string for each element. Each element is a string, a number or
 *       a boolean.
 * </ul>
 *
 * <p>Any other value cannot be converted. Examples are a map, a {@code null} value, and a list that
 * contains a map. For such a value, {@link #convertible()} is {@code false}, and {@link #values()}
 * is empty.
 *
 * @param values the resource values as strings. Empty when no source sets a resource, or when the
 *     value cannot be converted.
 * @param convertible {@code false} if the map key holds a value that cannot be converted
 */
public record EffectiveResource(List<String> values, boolean convertible) {

  private static final String RESOURCE_KEY = "resource";

  public EffectiveResource {
    values = List.copyOf(values);
  }

  /** Returns the effective resource of the registration. Never {@code null}. */
  public static EffectiveResource of(final OidcConfiguration oidc) {
    final var property = oidc.getResource();
    if (property != null && !property.isEmpty()) {
      return new EffectiveResource(property, true);
    }
    final var authorize = oidc.getAuthorizeRequest();
    final var parameters = authorize != null ? authorize.getAdditionalParameters() : null;
    if (parameters == null || !parameters.containsKey(RESOURCE_KEY)) {
      return new EffectiveResource(List.of(), true);
    }
    return convert(parameters.get(RESOURCE_KEY));
  }

  private static EffectiveResource convert(final @Nullable Object value) {
    final var converted = new ArrayList<String>();
    final Iterable<?> elements;
    if (value instanceof Iterable<?> iterable) {
      elements = iterable;
    } else if (value instanceof Object[] array) {
      elements = Arrays.asList(array);
    } else {
      elements = value == null ? null : List.of(value);
    }
    if (elements == null) {
      return notConvertible();
    }
    for (final Object element : elements) {
      if (!(element instanceof String || element instanceof Number || element instanceof Boolean)) {
        return notConvertible();
      }
      converted.add(element.toString());
    }
    return new EffectiveResource(converted, true);
  }

  private static EffectiveResource notConvertible() {
    return new EffectiveResource(List.of(), false);
  }
}
