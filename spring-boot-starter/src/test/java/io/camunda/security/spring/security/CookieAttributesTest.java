/*
 * Copyright Camunda Services GmbH and/or licensed to Camunda Services GmbH under
 * one or more contributor license agreements. See the NOTICE file distributed
 * with this work for additional information regarding copyright ownership.
 * Licensed under the Camunda License 1.0. You may not use this file
 * except in compliance with the Camunda License 1.0.
 */
package io.camunda.security.spring.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatNullPointerException;

import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.springframework.mock.env.MockEnvironment;
import org.springframework.mock.web.MockHttpServletRequest;

final class CookieAttributesTest {

  @Test
  void shouldDefaultToLaxAndRequestSecureWhenPropertiesAreAbsent() {
    // when
    final var attributes = CookieAttributes.from(new MockEnvironment());

    // then
    assertThat(attributes).isEqualTo(CookieAttributes.DEFAULT);
    assertThat(attributes.sameSite()).isEqualTo("Lax");
    assertThat(attributes.secure()).isNull();
  }

  @Test
  void shouldReadSessionCookieProperties() {
    // given
    final var environment =
        new MockEnvironment()
            .withProperty("server.servlet.session.cookie.same-site", "None")
            .withProperty("server.servlet.session.cookie.secure", "true");

    // when
    final var attributes = CookieAttributes.from(environment);

    // then
    assertThat(attributes).isEqualTo(new CookieAttributes("None", true));
  }

  @ParameterizedTest
  @CsvSource({", false, false", ", true, true", "true, false, true", "false, true, false"})
  void shouldApplySecureFromPropertyElseFromRequest(
      final Boolean configuredSecure, final boolean requestSecure, final boolean expectedSecure) {
    // given
    final var request = new MockHttpServletRequest();
    request.setSecure(requestSecure);
    final var cookie = new Cookie("X-CSRF-TOKEN", null);

    // when
    new CookieAttributes("Strict", configuredSecure).applyTo(cookie, request);

    // then
    assertThat(cookie.getSecure()).isEqualTo(expectedSecure);
    assertThat(cookie.getAttribute("SameSite")).isEqualTo("Strict");
  }

  @Test
  void shouldRejectMissingSameSite() {
    assertThatNullPointerException().isThrownBy(() -> new CookieAttributes(null, null));
  }
}
