/*
 * Copyright Camunda Services GmbH and/or licensed to Camunda Services GmbH under
 * one or more contributor license agreements. See the NOTICE file distributed
 * with this work for additional information regarding copyright ownership.
 * Licensed under the Camunda License 1.0. You may not use this file
 * except in compliance with the Camunda License 1.0.
 */
package io.camunda.security.api.model.authz;

/**
 * A resource type that a host defines. CSL matches resource types by {@link #name()} only, so two
 * values with the same name are the same type for a check, even when they come from different enums
 * (ADR-0052).
 */
public interface ResourceTypeModel {

  /**
   * The name of the resource type. CSL uses it as the match key. It must never be null.
   *
   * <p>CSL writes the value to its logs with {@code toString()}. A type that is not an enum must
   * return its name from {@code toString()}.
   */
  String name();
}
