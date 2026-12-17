/*
 * Copyright Camunda Services GmbH and/or licensed to Camunda Services GmbH under
 * one or more contributor license agreements. See the NOTICE file distributed
 * with this work for additional information regarding copyright ownership.
 * Licensed under the Camunda License 1.0. You may not use this file
 * except in compliance with the Camunda License 1.0.
 */
package io.camunda.security.spring.context;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import io.camunda.security.api.context.CamundaAuthenticationConverter;
import io.camunda.security.api.context.CamundaAuthenticationHolder;
import io.camunda.security.api.model.CamundaAuthentication;
import io.camunda.security.api.model.exception.CamundaAuthenticationException;
import io.camunda.security.api.model.exception.MissingCamundaAuthenticationException;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;

@ExtendWith(MockitoExtension.class)
public class DefaultCamundaAuthenticationProviderTest {

  @Mock private CamundaAuthenticationHolder holder;
  @Mock private CamundaAuthenticationConverter<Authentication> authenticationConverter;
  @Mock private Authentication springAuthentication;
  @InjectMocks private DefaultCamundaAuthenticationProvider authenticationProvider;

  @AfterEach
  void tearDown() {
    SecurityContextHolder.clearContext();
  }

  @Test
  void shouldReturnAuthenticationFromHolder() {
    // given
    final var expectedAuthentication = CamundaAuthentication.of(b -> b.user("foo"));

    SecurityContextHolder.getContext().setAuthentication(springAuthentication);
    when(holder.get()).thenReturn(expectedAuthentication);

    // when
    final var actualAuthentication = authenticationProvider.getCamundaAuthentication();

    // then
    assertThat(actualAuthentication).isNotNull();
    assertThat(actualAuthentication).isEqualTo(expectedAuthentication);
    verifyNoInteractions(authenticationConverter);
  }

  @Test
  void shouldConvertAndHoldAuthentication() {
    // given
    final var expectedAuthentication = CamundaAuthentication.of(b -> b.user("foo"));

    SecurityContextHolder.getContext().setAuthentication(springAuthentication);
    when(authenticationConverter.convert(eq(springAuthentication)))
        .thenReturn(expectedAuthentication);

    // when
    final var actualAuthentication = authenticationProvider.getCamundaAuthentication();

    // then
    assertThat(actualAuthentication).isNotNull();
    assertThat(actualAuthentication).isEqualTo(expectedAuthentication);
    verify(holder).set(eq(expectedAuthentication));
  }

  @Test
  void shouldConvertWhenHolderReturnsNull() {
    // given
    final var expectedAuthentication = CamundaAuthentication.of(b -> b.user("foo"));

    SecurityContextHolder.getContext().setAuthentication(springAuthentication);
    when(holder.get()).thenReturn(null);
    when(authenticationConverter.convert(eq(springAuthentication)))
        .thenReturn(expectedAuthentication);

    // when
    final var actualAuthentication = authenticationProvider.getCamundaAuthentication();

    // then
    assertThat(actualAuthentication).isEqualTo(expectedAuthentication);
    verify(holder).get();
    verify(authenticationConverter).convert(eq(springAuthentication));
    verify(holder).set(eq(expectedAuthentication));
  }

  @Test
  void shouldConvertAndCacheAnonymousAuthentication() {
    // given — anonymous is a valid non-null result; the impl caches every non-null return value
    final var expectedAuthentication = CamundaAuthentication.anonymous();

    SecurityContextHolder.getContext().setAuthentication(springAuthentication);
    when(authenticationConverter.convert(eq(springAuthentication)))
        .thenReturn(expectedAuthentication);

    // when
    final var actualAuthentication = authenticationProvider.getCamundaAuthentication();

    // then
    assertThat(actualAuthentication).isNotNull();
    assertThat(actualAuthentication).isEqualTo(expectedAuthentication);
    verify(holder).set(eq(expectedAuthentication));
  }

  @Test
  void shouldAllowNeitherUsernameOrClientWhenAnonymous() {
    // given
    final var expectedAuthentication = CamundaAuthentication.anonymous();

    SecurityContextHolder.getContext().setAuthentication(springAuthentication);
    when(holder.get()).thenReturn(expectedAuthentication);

    // when
    final var actualAuthentication = authenticationProvider.getCamundaAuthentication();

    // then
    assertThat(actualAuthentication).isNotNull();
    assertThat(actualAuthentication).isEqualTo(expectedAuthentication);
  }

  @Test
  void shouldThrowAndClearHolderWhenNoAuthenticationIsAvailable() {
    // when / then — no Spring Authentication in the SecurityContext; converter is still invoked
    assertThatThrownBy(() -> authenticationProvider.getCamundaAuthentication())
        .isInstanceOf(MissingCamundaAuthenticationException.class);

    verify(authenticationConverter).convert(null);
    verify(holder).clear();
  }

  @Test
  void shouldReportNoAuthenticationWhenNoneIsAvailable() {
    // when
    final var hasAuthentication = authenticationProvider.hasAuthentication();

    // then
    assertThat(hasAuthentication).isFalse();
    verify(holder).clear();
  }

  @Test
  void shouldReportAuthenticationWhenConverterProvidesOne() {
    // given
    SecurityContextHolder.getContext().setAuthentication(springAuthentication);
    when(authenticationConverter.convert(eq(springAuthentication)))
        .thenReturn(CamundaAuthentication.of(b -> b.user("foo")));

    // when / then
    assertThat(authenticationProvider.hasAuthentication()).isTrue();
  }

  @Test
  void shouldPropagateConversionFailureInsteadOfReportingNoAuthentication() {
    // given
    SecurityContextHolder.getContext().setAuthentication(springAuthentication);
    when(authenticationConverter.convert(eq(springAuthentication)))
        .thenThrow(new CamundaAuthenticationException("unsupported authentication"));

    // when / then
    assertThatThrownBy(() -> authenticationProvider.hasAuthentication())
        .isExactlyInstanceOf(CamundaAuthenticationException.class);
    assertThatThrownBy(() -> authenticationProvider.getCamundaAuthentication())
        .isExactlyInstanceOf(CamundaAuthenticationException.class);
  }
}
