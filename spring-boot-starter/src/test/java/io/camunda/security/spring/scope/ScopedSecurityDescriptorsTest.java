/*
 * Copyright Camunda Services GmbH and/or licensed to Camunda Services GmbH under
 * one or more contributor license agreements. See the NOTICE file distributed
 * with this work for additional information regarding copyright ownership.
 * Licensed under the Camunda License 1.0. You may not use this file
 * except in compliance with the Camunda License 1.0.
 */
package io.camunda.security.spring.scope;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.camunda.security.api.model.config.AuthenticationConfiguration;
import io.camunda.security.api.model.config.AuthenticationMethod;
import io.camunda.security.api.model.config.ScopedSecurityDescriptor;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

final class ScopedSecurityDescriptorsTest {

  private static final ScopedSecurityDescriptor A = descriptor("/scope/a");
  private static final ScopedSecurityDescriptor B = descriptor("/scope/b");
  private static final ScopedSecurityDescriptor C = descriptor("/scope/c/");

  @Test
  void findsEachDescriptorByItsNormalizedBasePath() {
    final var descriptors = ScopedSecurityDescriptors.of(List.of(A, B, C));

    assertThat(descriptors.find("/scope/a")).containsSame(A);
    assertThat(descriptors.find("/scope/b")).containsSame(B);
    assertThat(descriptors.find("/scope/c")).containsSame(C);
  }

  @Test
  void aTrailingSlashFindsTheSameEntry() {
    final var descriptors = ScopedSecurityDescriptors.of(List.of(A, C));

    assertThat(descriptors.find("/scope/a/")).containsSame(A);
    assertThat(descriptors.find("/scope/c")).containsSame(C);
    assertThat(descriptors.find("/scope/c/")).containsSame(C);
  }

  @Test
  void returnsEmptyForAnUnknownBasePath() {
    final var descriptors = ScopedSecurityDescriptors.of(List.of(A));

    assertThat(descriptors.find("/scope/unknown")).isEmpty();
  }

  @ParameterizedTest
  @ValueSource(strings = {"", "no-leading-slash", "//x", "/a*", "/a b", "/"})
  void returnsEmptyForAnInvalidBasePath(final String invalid) {
    final var descriptors = ScopedSecurityDescriptors.of(List.of(A));

    assertThat(descriptors.find(invalid)).isEmpty();
  }

  @Test
  void keepsTheOrderOfTheInput() {
    assertThat(ScopedSecurityDescriptors.of(List.of(B, C, A)).all()).containsExactly(B, C, A);
  }

  @Test
  void emptyHoldsNoDescriptors() {
    final var empty = ScopedSecurityDescriptors.empty();

    assertThat(empty.all()).isEmpty();
    assertThat(empty.find("/scope/a")).isEmpty();
  }

  @Test
  void theListOfDescriptorsCannotBeChanged() {
    final var descriptors = ScopedSecurityDescriptors.of(List.of(A));

    assertThatThrownBy(() -> descriptors.all().add(B))
        .isInstanceOf(UnsupportedOperationException.class);
    assertThatThrownBy(() -> descriptors.all().clear())
        .isInstanceOf(UnsupportedOperationException.class);
  }

  @Test
  void laterChangesToTheInputDoNotChangeTheInstance() {
    final var input = new ArrayList<>(List.of(A));
    final var descriptors = ScopedSecurityDescriptors.of(input);

    input.add(B);

    assertThat(descriptors.all()).containsExactly(A);
    assertThat(descriptors.find("/scope/b")).isEmpty();
  }

  @Test
  void rejectsTwoDescriptorsWithTheSameNormalizedBasePath() {
    final var withSlash = descriptor("/scope/a/");

    assertThatThrownBy(() -> ScopedSecurityDescriptors.of(List.of(A, withSlash)))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("/scope/a");
  }

  private static ScopedSecurityDescriptor descriptor(final String basePath) {
    final var authentication = new AuthenticationConfiguration();
    authentication.setMethod(AuthenticationMethod.BASIC);
    return new ScopedSecurityDescriptor(basePath, authentication);
  }
}
