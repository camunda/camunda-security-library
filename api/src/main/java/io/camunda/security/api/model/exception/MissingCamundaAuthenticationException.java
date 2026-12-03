/*
 * Copyright Camunda Services GmbH and/or licensed to Camunda Services GmbH under
 * one or more contributor license agreements. See the NOTICE file distributed
 * with this work for additional information regarding copyright ownership.
 * Licensed under the Camunda License 1.0. You may not use this file
 * except in compliance with the Camunda License 1.0.
 */
package io.camunda.security.api.model.exception;

/**
 * Thrown when no authentication is available for the current request. Unlike its parent, it does
 * not signal a failure to convert an existing authentication, so callers may treat it as "not
 * authenticated" while still propagating other {@link CamundaAuthenticationException}s.
 */
public class MissingCamundaAuthenticationException extends CamundaAuthenticationException {

  public MissingCamundaAuthenticationException(final String message) {
    super(message);
  }
}
