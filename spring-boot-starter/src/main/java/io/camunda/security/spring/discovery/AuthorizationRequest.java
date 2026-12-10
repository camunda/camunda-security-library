/*
 * Copyright Camunda Services GmbH and/or licensed to Camunda Services GmbH under
 * one or more contributor license agreements. See the NOTICE file distributed
 * with this work for additional information regarding copyright ownership.
 * Licensed under the Camunda License 1.0. You may not use this file
 * except in compliance with the Camunda License 1.0.
 */
package io.camunda.security.spring.discovery;

import com.fasterxml.jackson.annotation.JsonValue;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * The request parameters of a client. Each value is a string or a list of strings. The keys are not
 * fixed, because CSL passes each key of {@code authorize-request.additional-parameters} on. The
 * order of the map is the order in the JSON.
 *
 * @param parameters the parameters. The map is not empty.
 */
public record AuthorizationRequest(@JsonValue Map<String, Object> parameters) {

  /** Keeps an unmodifiable copy in the order of the source. */
  public AuthorizationRequest {
    if (parameters.isEmpty()) {
      throw new IllegalArgumentException("An authorization request has at least one parameter");
    }
    parameters = Collections.unmodifiableMap(new LinkedHashMap<>(parameters));
  }
}
