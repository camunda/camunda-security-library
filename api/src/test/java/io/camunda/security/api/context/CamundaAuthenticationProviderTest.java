/*
 * Copyright Camunda Services GmbH and/or licensed to Camunda Services GmbH under
 * one or more contributor license agreements. See the NOTICE file distributed
 * with this work for additional information regarding copyright ownership.
 * Licensed under the Camunda License 1.0. You may not use this file
 * except in compliance with the Camunda License 1.0.
 */
package io.camunda.security.api.context;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.camunda.security.api.model.CamundaAuthentication;
import io.camunda.security.api.model.exception.CamundaAuthenticationException;
import io.camunda.security.api.model.exception.MissingCamundaAuthenticationException;
import org.junit.jupiter.api.Test;

class CamundaAuthenticationProviderTest {

  @Test
  void hasAuthenticationIsTrueWhenAnAuthenticationIsProvided() {
    final CamundaAuthenticationProvider provider = CamundaAuthentication::anonymous;

    assertThat(provider.hasAuthentication()).isTrue();
  }

  @Test
  void hasAuthenticationIsFalseWhenAuthenticationIsMissing() {
    final CamundaAuthenticationProvider provider =
        () -> {
          throw new MissingCamundaAuthenticationException("none");
        };

    assertThat(provider.hasAuthentication()).isFalse();
  }

  @Test
  void hasAuthenticationPropagatesOtherAuthenticationExceptions() {
    final CamundaAuthenticationProvider provider =
        () -> {
          throw new CamundaAuthenticationException("unsupported authentication");
        };

    assertThatThrownBy(provider::hasAuthentication)
        .isExactlyInstanceOf(CamundaAuthenticationException.class);
  }
}
