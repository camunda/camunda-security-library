/*
 * Copyright Camunda Services GmbH and/or licensed to Camunda Services GmbH under
 * one or more contributor license agreements. See the NOTICE file distributed
 * with this work for additional information regarding copyright ownership.
 * Licensed under the Camunda License 1.0. You may not use this file
 * except in compliance with the Camunda License 1.0.
 */
package io.camunda.security.spring.discovery;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.LinkedHashMap;
import java.util.Map;
import org.junit.jupiter.api.Test;

class AuthorizationRequestTest {

  @Test
  void shouldKeepAnUnmodifiableCopyInTheOrderOfTheSource() {
    final var source = new LinkedHashMap<String, Object>();
    source.put("b", "1");
    source.put("a", "2");

    final var request = new AuthorizationRequest(source);
    source.put("c", "3");

    assertThat(request.parameters()).containsExactly(Map.entry("b", "1"), Map.entry("a", "2"));
    assertThatThrownBy(() -> request.parameters().put("d", "4"))
        .isInstanceOf(UnsupportedOperationException.class);
  }

  @Test
  void shouldRejectAnEmptyMap() {
    assertThatThrownBy(() -> new AuthorizationRequest(Map.of()))
        .isInstanceOf(IllegalArgumentException.class);
  }
}
