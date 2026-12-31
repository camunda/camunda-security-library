/*
 * Copyright Camunda Services GmbH and/or licensed to Camunda Services GmbH under
 * one or more contributor license agreements. See the NOTICE file distributed
 * with this work for additional information regarding copyright ownership.
 * Licensed under the Camunda License 1.0. You may not use this file
 * except in compliance with the Camunda License 1.0.
 */
package io.camunda.security.api.model.config.headers;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.camunda.security.api.model.config.headers.ContentSecurityPolicyConfig.PermissiveSource;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;

class ContentSecurityPolicyConfigTest {

  @Test
  void saasPolicyImgSrcShouldPermitBlobScheme() {
    // expect:
    assertThat(directive(ContentSecurityPolicyConfig.DEFAULT_SAAS_SECURITY_POLICY, "img-src"))
        .contains("blob:");
  }

  @Test
  void selfManagedPolicyImgSrcShouldPermitBlobScheme() {
    // expect:
    assertThat(directive(ContentSecurityPolicyConfig.DEFAULT_SM_SECURITY_POLICY, "img-src"))
        .contains("blob:");
  }

  @Test
  void shouldMergeAdditionsIntoTheSaasPolicy() {
    final var config = new ContentSecurityPolicyConfig();
    config.setMode(ContentSecurityPolicyConfig.Mode.SAAS);
    config.setAdditionalSources(Map.of(CspDirective.CONNECT_SRC, List.of("https://a.example")));

    assertThat(directive(config.resolvePolicy(), "connect-src")).contains("https://a.example");
    assertThat(directive(config.resolvePolicy(), "img-src")).doesNotContain("https://a.example");
  }

  @Test
  void shouldMergeAdditionsIntoTheSelfManagedPolicy() {
    final var config = new ContentSecurityPolicyConfig();
    config.setAdditionalSources(Map.of(CspDirective.CONNECT_SRC, List.of("https://a.example")));

    assertThat(directive(config.resolvePolicy(), "connect-src")).contains("https://a.example");
    assertThat(directive(config.resolvePolicy(), "img-src")).doesNotContain("https://a.example");
  }

  @Test
  void shouldNotChangeTheDefaultPolicyWithoutAdditions() {
    final var config = new ContentSecurityPolicyConfig();

    assertThat(config.resolvePolicy())
        .isEqualTo(ContentSecurityPolicyConfig.DEFAULT_SM_SECURITY_POLICY);
  }

  @Test
  void shouldMergeAdditionsIntoACustomPolicy() {
    final var config = new ContentSecurityPolicyConfig();
    config.setMode(ContentSecurityPolicyConfig.Mode.CUSTOM);
    config.setPolicyDirectives("default-src 'self'");
    config.setAdditionalSources(Map.of(CspDirective.CONNECT_SRC, List.of("https://a.example")));

    assertThat(config.resolvePolicy())
        .isEqualTo("default-src 'self'; connect-src 'self' https://a.example");
  }

  @Test
  void shouldResolveNullForACustomModeWithoutDirectivesEvenWithAdditions() {
    final var config = new ContentSecurityPolicyConfig();
    config.setMode(ContentSecurityPolicyConfig.Mode.CUSTOM);
    config.setAdditionalSources(Map.of(CspDirective.CONNECT_SRC, List.of("https://a.example")));

    assertThat(config.resolvePolicy()).isNull();
  }

  @ParameterizedTest
  @CsvSource(
      quoteCharacter = '"',
      textBlock =
          """
          SCRIPT_SRC,https:
          SCRIPT_SRC,http:
          SCRIPT_SRC,*
          SCRIPT_SRC,'unsafe-inline'
          SCRIPT_SRC,'unsafe-eval'
          SCRIPT_SRC_ELEM,https:
          SCRIPT_SRC_ELEM,http:
          SCRIPT_SRC_ELEM,*
          SCRIPT_SRC_ELEM,'unsafe-inline'
          SCRIPT_SRC_ELEM,'unsafe-eval'
          SCRIPT_SRC_ATTR,https:
          SCRIPT_SRC_ATTR,http:
          SCRIPT_SRC_ATTR,*
          SCRIPT_SRC_ATTR,'unsafe-inline'
          SCRIPT_SRC_ATTR,'unsafe-eval'
          STYLE_SRC_ELEM,https:
          STYLE_SRC_ELEM,http:
          STYLE_SRC_ELEM,*
          STYLE_SRC_ELEM,'unsafe-inline'
          STYLE_SRC_ELEM,'unsafe-eval'
          DEFAULT_SRC,https:
          DEFAULT_SRC,http:
          DEFAULT_SRC,*
          DEFAULT_SRC,'unsafe-inline'
          DEFAULT_SRC,'unsafe-eval'
          """)
  void shouldFlagAPermissiveAdditionalSource(final CspDirective directive, final String source) {
    final var config = new ContentSecurityPolicyConfig();
    config.setAdditionalSources(Map.of(directive, List.of("https://ok.example", source)));

    assertThat(config.hostSuppliedPermissiveSources())
        .containsExactly(
            new PermissiveSource("additional-sources", directive.directiveName(), source));
  }

  @ParameterizedTest
  @EnumSource(
      value = CspDirective.class,
      names = {"BASE_URI", "FORM_ACTION", "FRAME_ANCESTORS"})
  void shouldNotFlagADirectiveWithoutSrcInItsName(final CspDirective directive) {
    final var config = new ContentSecurityPolicyConfig();
    config.setAdditionalSources(Map.of(directive, List.of("*")));

    assertThat(config.hostSuppliedPermissiveSources()).isEmpty();
  }

  @Test
  void shouldFlagAPermissiveSourceInAnyPolicyOfAPolicyList() {
    final var config = new ContentSecurityPolicyConfig();
    config.setPolicyDirectives("script-src https:, default-src 'self'");

    assertThat(config.hostSuppliedPermissiveSources())
        .containsExactly(new PermissiveSource("policy-directives", "script-src", "https:"));
  }

  @Test
  void shouldReportTheSamePermissiveSourceOnceForAPolicyList() {
    final var config = new ContentSecurityPolicyConfig();
    config.setPolicyDirectives("script-src https:, script-src https:");

    assertThat(config.hostSuppliedPermissiveSources())
        .containsExactly(new PermissiveSource("policy-directives", "script-src", "https:"));
  }

  @Test
  void shouldFlagAPermissiveSourceWithAnyCase() {
    final var config = new ContentSecurityPolicyConfig();
    config.setAdditionalSources(Map.of(CspDirective.CONNECT_SRC, List.of("HTTPS:")));

    assertThat(config.hostSuppliedPermissiveSources())
        .containsExactly(new PermissiveSource("additional-sources", "connect-src", "HTTPS:"));
  }

  @Test
  void shouldFlagPermissiveEntriesOfACustomPolicy() {
    final var config = new ContentSecurityPolicyConfig();
    config.setMode(ContentSecurityPolicyConfig.Mode.CUSTOM);
    config.setPolicyDirectives("default-src 'self'; script-src 'unsafe-eval' *; img-src data:");

    assertThat(config.hostSuppliedPermissiveSources())
        .containsExactly(
            new PermissiveSource("policy-directives", "script-src", "'unsafe-eval'"),
            new PermissiveSource("policy-directives", "script-src", "*"));
  }

  @Test
  void shouldFlagAMixedCaseDirectiveNameInPolicyDirectives() {
    final var config = new ContentSecurityPolicyConfig();
    config.setMode(ContentSecurityPolicyConfig.Mode.CUSTOM);
    config.setPolicyDirectives("Script-Src 'unsafe-inline'");

    assertThat(config.hostSuppliedPermissiveSources())
        .containsExactly(
            new PermissiveSource("policy-directives", "script-src", "'unsafe-inline'"));
  }

  @Test
  void shouldReportBothPropertiesWhenBothSupplySources() {
    final var config = new ContentSecurityPolicyConfig();
    config.setMode(ContentSecurityPolicyConfig.Mode.CUSTOM);
    config.setPolicyDirectives("default-src 'self'; script-src *");
    config.setAdditionalSources(Map.of(CspDirective.CONNECT_SRC, List.of("https:")));

    assertThat(config.hostSuppliedPermissiveSources())
        .containsExactly(
            new PermissiveSource("policy-directives", "script-src", "*"),
            new PermissiveSource("additional-sources", "connect-src", "https:"));
  }

  @Test
  void shouldNotFlagASourceThatTheMergeSeedsFromAFallback() {
    final var config = new ContentSecurityPolicyConfig();
    config.setMode(ContentSecurityPolicyConfig.Mode.SAAS);
    config.setAdditionalSources(Map.of(CspDirective.MEDIA_SRC, List.of("https://m.example")));

    assertThat(config.hostSuppliedPermissiveSources()).isEmpty();
  }

  @Test
  void shouldNotFlagTheBuiltInDefaults() {
    assertThat(new ContentSecurityPolicyConfig().hostSuppliedPermissiveSources()).isEmpty();
  }

  @ParameterizedTest
  @ValueSource(
      strings = {
        "a,b",
        "a;b",
        "a b",
        "a\tb",
        " ",
        "",
        "a\u2003b",
        "a\u00A0b",
        "a\u0000b",
        "a\u007Fb",
        "https://b\u00FCcher.example"
      })
  void shouldRejectAnInvalidAdditionalSource(final String source) {
    final var config = new ContentSecurityPolicyConfig();
    config.setAdditionalSources(Map.of(CspDirective.CONNECT_SRC, List.of(source)));

    assertThatThrownBy(config::validateAdditionalSources)
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("additional-sources.connect-src")
        .hasMessageContaining("'" + source + "'");
  }

  @Test
  void shouldAcceptValidAdditionalSources() {
    final var config = new ContentSecurityPolicyConfig();
    config.setAdditionalSources(
        Map.of(CspDirective.CONNECT_SRC, List.of("https://a.example", "*.b.example", "'self'")));

    config.validateAdditionalSources();
  }

  @Test
  void shouldCheckTheSourcesWhenItResolvesThePolicy() {
    final var config = new ContentSecurityPolicyConfig();
    config
        .getAdditionalSources()
        .put(CspDirective.CONNECT_SRC, new ArrayList<>(List.of("a.example; script-src *")));

    assertThatThrownBy(config::resolvePolicy)
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("additional-sources.connect-src")
        .hasMessageContaining("a.example; script-src *");
  }

  @Test
  void shouldNotLetLaterChangesOfTheInputChangeThePolicy() {
    final Map<CspDirective, List<String>> input = new EnumMap<>(CspDirective.class);
    final List<String> sources = new ArrayList<>(List.of("https://a.example"));
    input.put(CspDirective.CONNECT_SRC, sources);
    final var config = new ContentSecurityPolicyConfig();
    config.setAdditionalSources(input);
    final var before = config.resolvePolicy();

    sources.add("https://late.example");
    input.put(CspDirective.IMG_SRC, List.of("https://late.example"));

    assertThat(config.resolvePolicy()).isEqualTo(before).doesNotContain("late.example");
  }

  @Test
  void shouldRejectANullMap() {
    final var config = new ContentSecurityPolicyConfig();

    assertThatThrownBy(() -> config.setAdditionalSources(null))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("additional-sources");
  }

  @Test
  void shouldRejectANullList() {
    final var config = new ContentSecurityPolicyConfig();
    final Map<CspDirective, List<String>> input = new HashMap<>();
    input.put(CspDirective.CONNECT_SRC, null);

    assertThatThrownBy(() -> config.setAdditionalSources(input))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("additional-sources.connect-src");
  }

  @Test
  void shouldRejectANullSource() {
    final var config = new ContentSecurityPolicyConfig();
    final Map<CspDirective, List<String>> input =
        Map.of(CspDirective.CONNECT_SRC, Collections.singletonList(null));

    assertThatThrownBy(() -> config.setAdditionalSources(input))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("additional-sources.connect-src");
  }

  private static String directive(final String policy, final String name) {
    return Arrays.stream(policy.split(";"))
        .map(String::trim)
        .filter(directive -> directive.startsWith(name + " "))
        .findFirst()
        .orElseThrow(() -> new AssertionError("No " + name + " directive in policy: " + policy));
  }
}
