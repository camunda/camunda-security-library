/*
 * Copyright Camunda Services GmbH and/or licensed to Camunda Services GmbH under
 * one or more contributor license agreements. See the NOTICE file distributed
 * with this work for additional information regarding copyright ownership.
 * Licensed under the Camunda License 1.0. You may not use this file
 * except in compliance with the Camunda License 1.0.
 */
package io.camunda.security.spring.discovery;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import io.camunda.security.api.model.config.AuthenticationConfiguration;
import io.camunda.security.api.model.config.ScopedSecurityDescriptor;
import io.camunda.security.spring.scope.ScopedSecurityDescriptors;
import java.nio.charset.StandardCharsets;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

/** Makes the documents one time (ADR-0056, D8). */
@ExtendWith(MockitoExtension.class)
class DiscoveryDocumentsTest {

  @Mock private DiscoveryDocumentBuilder builder;

  private final AuthenticationConfiguration primary = new AuthenticationConfiguration();
  private final AuthenticationConfiguration scoped = new AuthenticationConfiguration();

  @Test
  void shouldBuildEachDocumentOnceAndServeItAgain() {
    when(builder.build(primary)).thenReturn(DiscoveryDocument.empty());
    when(builder.build(scoped)).thenReturn(DiscoveryDocument.empty());
    final var scopes =
        ScopedSecurityDescriptors.of(List.of(new ScopedSecurityDescriptor("/t1", scoped)));

    final var documents = DiscoveryDocuments.create(builder, primary, scopes);
    for (int i = 0; i < 3; i++) {
      assertThat(documents.find("")).isPresent();
      assertThat(documents.find("/t1")).isPresent();
    }

    verify(builder, times(1)).build(primary);
    verify(builder, times(1)).build(scoped);
  }

  @Test
  void shouldServeTheEmptyDocumentAsUtf8Json() {
    when(builder.build(primary)).thenReturn(DiscoveryDocument.empty());

    final var documents =
        DiscoveryDocuments.create(builder, primary, ScopedSecurityDescriptors.empty());

    assertThat(new String(documents.find("").orElseThrow(), StandardCharsets.UTF_8))
        .isEqualTo(DiscoveryDocument.empty().toJson());
  }

  @Test
  void shouldHaveNoDocumentForAnUnknownBasePath() {
    when(builder.build(primary)).thenReturn(DiscoveryDocument.empty());

    final var documents =
        DiscoveryDocuments.create(builder, primary, ScopedSecurityDescriptors.empty());

    assertThat(documents.find("/unknown")).isEmpty();
  }
}
