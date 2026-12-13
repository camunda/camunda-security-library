/*
 * Copyright Camunda Services GmbH and/or licensed to Camunda Services GmbH under
 * one or more contributor license agreements. See the NOTICE file distributed
 * with this work for additional information regarding copyright ownership.
 * Licensed under the Camunda License 1.0. You may not use this file
 * except in compliance with the Camunda License 1.0.
 */
package io.camunda.security.spring.oidc;

import static org.assertj.core.api.Assertions.assertThat;

import io.camunda.security.api.model.config.oidc.OidcConfiguration;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class EffectiveResourceTest {

  @Test
  void shouldHaveNoValuesWhenNeitherSourceSetsAResource() {
    final var result = EffectiveResource.of(new OidcConfiguration());

    assertThat(result.values()).isEmpty();
    assertThat(result.convertible()).isTrue();
  }

  @Test
  void shouldPreferANonEmptyPropertyOverTheMapKey() {
    final var oidc = withMap(Map.of("resource", Map.of("a", "b")));
    oidc.setResource(List.of("https://api.example.com"));

    final var result = EffectiveResource.of(oidc);

    assertThat(result.values()).containsExactly("https://api.example.com");
    assertThat(result.convertible()).isTrue();
  }

  @Test
  void shouldUseTheMapKeyWhenThePropertyIsEmpty() {
    final var oidc = withMap(Map.of("resource", "https://api.example.com"));
    oidc.setResource(List.of());

    assertThat(EffectiveResource.of(oidc).values()).containsExactly("https://api.example.com");
  }

  @Test
  void shouldConvertNumbersBooleansAndListsToStrings() {
    assertThat(EffectiveResource.of(withMap(Map.of("resource", 5))).values()).containsExactly("5");
    assertThat(EffectiveResource.of(withMap(Map.of("resource", true))).values())
        .containsExactly("true");
    assertThat(EffectiveResource.of(withMap(Map.of("resource", List.of("a", 2, false)))).values())
        .containsExactly("a", "2", "false");
    assertThat(EffectiveResource.of(withMap(Map.of("resource", new Object[] {"a", 1}))).values())
        .containsExactly("a", "1");
  }

  @Test
  void shouldReportAMapValueThatCannotBeConverted() {
    assertThat(EffectiveResource.of(withMap(Map.of("resource", Map.of("a", "b")))).convertible())
        .isFalse();
    assertThat(
            EffectiveResource.of(withMap(Map.of("resource", List.of("a", Map.of("b", "c")))))
                .convertible())
        .isFalse();
    final var withNull = new java.util.HashMap<String, Object>();
    withNull.put("resource", null);
    assertThat(EffectiveResource.of(withMap(withNull)).convertible()).isFalse();
  }

  @Test
  void shouldReportAnArrayWithANullElementAsNotConvertible() {
    final var result =
        EffectiveResource.of(
            withMap(Map.of("resource", new Object[] {"https://a.example.com", null})));

    assertThat(result.convertible()).isFalse();
    assertThat(result.values()).isEmpty();
  }

  @Test
  void shouldReportAListWithANullElementAsNotConvertible() {
    final var result =
        EffectiveResource.of(
            withMap(Map.of("resource", Arrays.asList("https://a.example.com", null))));

    assertThat(result.convertible()).isFalse();
  }

  private static OidcConfiguration withMap(final Map<String, Object> parameters) {
    final var oidc = new OidcConfiguration();
    oidc.getAuthorizeRequest().setAdditionalParameters(parameters);
    return oidc;
  }
}
