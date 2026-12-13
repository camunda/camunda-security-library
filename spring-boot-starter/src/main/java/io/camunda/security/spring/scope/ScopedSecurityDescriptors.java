/*
 * Copyright Camunda Services GmbH and/or licensed to Camunda Services GmbH under
 * one or more contributor license agreements. See the NOTICE file distributed
 * with this work for additional information regarding copyright ownership.
 * Licensed under the Camunda License 1.0. You may not use this file
 * except in compliance with the Camunda License 1.0.
 */
package io.camunda.security.spring.scope;

import io.camunda.security.api.model.config.BasePathSyntax;
import io.camunda.security.api.model.config.ScopedSecurityDescriptor;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * The scopes that CSL read from the {@link
 * io.camunda.security.api.context.CamundaSecurityScopeProvider} beans at startup. The instance
 * cannot change. The registrar registers one instance as a bean under {@link
 * ScopedSecurityChainRegistrar#DESCRIPTORS_BEAN_NAME}.
 *
 * <p>The descriptors keep the order in which the providers returned them. Each descriptor is keyed
 * by its base path as {@link BasePaths#normalize} gives it, so a base path with a trailing slash
 * finds the same entry.
 *
 * <p>The bean exists only when the host imports {@link ScopedSecurityChainConfiguration}. Callers
 * use {@code ObjectProvider<ScopedSecurityDescriptors>} with {@code
 * getIfAvailable(ScopedSecurityDescriptors::empty)}, so they work when the bean is absent.
 *
 * <p>The bean has no {@code @ConditionalOnMissingBean} on purpose. It is derived state, not a
 * default that a host can replace. A host must not define another bean of this type.
 */
public final class ScopedSecurityDescriptors {

  private static final ScopedSecurityDescriptors EMPTY = new ScopedSecurityDescriptors(List.of());

  private final Map<String, ScopedSecurityDescriptor> byBasePath;
  private final List<ScopedSecurityDescriptor> all;

  private ScopedSecurityDescriptors(final List<ScopedSecurityDescriptor> descriptors) {
    final var map = new LinkedHashMap<String, ScopedSecurityDescriptor>();
    for (final var descriptor : descriptors) {
      final var key = BasePaths.normalize(descriptor.basePath(), "basePath");
      // The registrar checks first. This check keeps the type valid when built with of().
      if (map.putIfAbsent(key, descriptor) != null) {
        throw new IllegalArgumentException(
            "Duplicate scope basePath: " + key + ". Each scope must have a unique basePath.");
      }
    }
    this.byBasePath = Collections.unmodifiableMap(map);
    this.all = List.copyOf(map.values());
  }

  /**
   * Creates an instance from the given descriptors.
   *
   * @param descriptors the descriptors, in provider order
   * @return an instance that holds a copy of the descriptors
   * @throws IllegalArgumentException if two descriptors have the same normalized base path
   */
  public static ScopedSecurityDescriptors of(final List<ScopedSecurityDescriptor> descriptors) {
    return descriptors.isEmpty() ? EMPTY : new ScopedSecurityDescriptors(descriptors);
  }

  /** Returns the instance that holds no descriptor. */
  public static ScopedSecurityDescriptors empty() {
    return EMPTY;
  }

  /**
   * Finds the descriptor of a base path. A trailing slash does not change the result.
   *
   * @param basePath the base path to look up
   * @return the descriptor, or an empty {@link Optional} when no scope has this base path or when
   *     {@code basePath} is not a valid base path. The method never throws, so a caller can pass a
   *     value from a request.
   */
  public Optional<ScopedSecurityDescriptor> find(final String basePath) {
    if (!BasePathSyntax.isValid(basePath)) {
      return Optional.empty();
    }
    return Optional.ofNullable(byBasePath.get(BasePaths.normalize(basePath, "basePath")));
  }

  /** Returns all descriptors in provider order. The list cannot be changed. */
  public List<ScopedSecurityDescriptor> all() {
    return all;
  }
}
