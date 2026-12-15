/*
 * Copyright Camunda Services GmbH and/or licensed to Camunda Services GmbH under
 * one or more contributor license agreements. See the NOTICE file distributed
 * with this work for additional information regarding copyright ownership.
 * Licensed under the Camunda License 1.0. You may not use this file
 * except in compliance with the Camunda License 1.0.
 */
package io.camunda.security.spring.scope;

import io.camunda.security.api.model.config.ScopedSecurityDescriptor;
import java.util.HashSet;
import java.util.List;

/**
 * The scopes that CSL read from the {@link
 * io.camunda.security.api.context.CamundaSecurityScopeProvider} beans at startup. The instance
 * cannot change. The registrar registers one instance as a bean under {@link
 * ScopedSecurityChainRegistrar#DESCRIPTORS_BEAN_NAME}.
 *
 * <p>The descriptors keep the order in which the providers returned them. Two descriptors whose
 * base paths differ only by a trailing slash are duplicates. {@link BasePaths#normalize} removes
 * the trailing slash before the check.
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

  private final List<ScopedSecurityDescriptor> all;

  private ScopedSecurityDescriptors(final List<ScopedSecurityDescriptor> descriptors) {
    final var basePaths = new HashSet<String>();
    for (final var descriptor : descriptors) {
      final var key = BasePaths.normalize(descriptor.basePath(), "basePath");
      // The registrar checks first. This check keeps the type valid when built with of().
      if (!basePaths.add(key)) {
        throw new IllegalArgumentException(
            "Duplicate scope basePath: " + key + ". Each scope must have a unique basePath.");
      }
    }
    this.all = List.copyOf(descriptors);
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

  /** Returns all descriptors in provider order. The list cannot be changed. */
  public List<ScopedSecurityDescriptor> all() {
    return all;
  }
}
