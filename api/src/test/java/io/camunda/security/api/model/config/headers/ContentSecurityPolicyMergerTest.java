/*
 * Copyright Camunda Services GmbH and/or licensed to Camunda Services GmbH under
 * one or more contributor license agreements. See the NOTICE file distributed
 * with this work for additional information regarding copyright ownership.
 * Licensed under the Camunda License 1.0. You may not use this file
 * except in compliance with the Camunda License 1.0.
 */
package io.camunda.security.api.model.config.headers;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.EnumMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class ContentSecurityPolicyMergerTest {

  private static final String TWO_POLICIES_CONNECT =
      "default-src 'self'; connect-src 'self', default-src 'self'; connect-src 'none'";

  private static Map<CspDirective, List<String>> additions(final Object... pairs) {
    final Map<CspDirective, List<String>> map = new EnumMap<>(CspDirective.class);
    for (int i = 0; i < pairs.length; i += 2) {
      @SuppressWarnings("unchecked")
      final List<String> sources = (List<String>) pairs[i + 1];
      map.put((CspDirective) pairs[i], sources);
    }
    return map;
  }

  @Test
  void shouldAppendSourcesToAnExistingDirective() {
    final var merged =
        ContentSecurityPolicyMerger.merge(
            "default-src 'self'; connect-src 'self'",
            additions(CspDirective.CONNECT_SRC, List.of("https://a.example")));

    assertThat(merged).isEqualTo("default-src 'self'; connect-src 'self' https://a.example");
  }

  @Test
  void shouldMatchADirectiveNameWithAnyCase() {
    final var merged =
        ContentSecurityPolicyMerger.merge(
            "default-src 'self'; Connect-Src 'self'",
            additions(CspDirective.CONNECT_SRC, List.of("https://a.example")));

    assertThat(merged).isEqualTo("default-src 'self'; connect-src 'self' https://a.example");
  }

  @Test
  void shouldAddAMissingDirectiveAtTheEnd() {
    final var merged =
        ContentSecurityPolicyMerger.merge(
            "default-src 'self'; img-src 'self'",
            additions(CspDirective.FRAME_SRC, List.of("https://f.example")));

    assertThat(merged)
        .isEqualTo("default-src 'self'; img-src 'self'; frame-src 'self' https://f.example");
  }

  @Test
  void shouldDropDuplicatesAndKeepTheFirstOccurrence() {
    final var merged =
        ContentSecurityPolicyMerger.merge(
            "connect-src 'self' https://a.example",
            additions(
                CspDirective.CONNECT_SRC,
                List.of("https://b.example", "https://a.example", "https://b.example")));

    assertThat(merged).isEqualTo("connect-src 'self' https://a.example https://b.example");
  }

  @Test
  void shouldReplaceNone() {
    final var merged =
        ContentSecurityPolicyMerger.merge(
            "default-src 'self'; script-src-attr 'none'",
            additions(CspDirective.SCRIPT_SRC_ATTR, List.of("'unsafe-hashes'")));

    assertThat(merged).isEqualTo("default-src 'self'; script-src-attr 'unsafe-hashes'");
  }

  @Test
  void shouldReplaceAnEmptyDirective() {
    final var merged =
        ContentSecurityPolicyMerger.merge(
            "default-src 'self'; child-src; img-src 'self'",
            additions(CspDirective.CHILD_SRC, List.of("https://c.example")));

    assertThat(merged).isEqualTo("default-src 'self'; child-src https://c.example; img-src 'self'");
  }

  @Test
  void shouldReturnTheSamePolicyForNoAdditions() {
    final var policy = "default-src 'self';  child-src ;";

    assertThat(ContentSecurityPolicyMerger.merge(policy, Map.of())).isSameAs(policy);
    assertThat(
            ContentSecurityPolicyMerger.merge(
                policy, additions(CspDirective.CONNECT_SRC, List.of())))
        .isSameAs(policy);
  }

  @Test
  void shouldMergeSeveralDirectives() {
    final var merged =
        ContentSecurityPolicyMerger.merge(
            "default-src 'self'; connect-src 'self'; frame-src 'self'",
            additions(
                CspDirective.CONNECT_SRC,
                List.of("https://a.example"),
                CspDirective.FRAME_SRC,
                List.of("https://f.example"),
                CspDirective.IMG_SRC,
                List.of("https://i.example")));

    assertThat(merged)
        .isEqualTo(
            "default-src 'self'; connect-src 'self' https://a.example;"
                + " frame-src 'self' https://f.example; img-src 'self' https://i.example");
  }

  @Test
  void shouldSkipEmptyListsAndMergeTheNonEmptyOnes() {
    final var merged =
        ContentSecurityPolicyMerger.merge(
            "default-src 'self'; connect-src 'self'",
            additions(
                CspDirective.IMG_SRC,
                List.of(),
                CspDirective.CONNECT_SRC,
                List.of("https://a.example")));

    assertThat(merged).isEqualTo("default-src 'self'; connect-src 'self' https://a.example");
  }

  @Test
  void shouldDropDuplicatesWhenItAddsANewDirective() {
    final var merged =
        ContentSecurityPolicyMerger.merge(
            "default-src 'self'",
            additions(
                CspDirective.IMG_SRC, List.of("https://i.example", "'self'", "https://i.example")));

    assertThat(merged).isEqualTo("default-src 'self'; img-src 'self' https://i.example");
  }

  @Test
  void shouldAppendWhenNoneIsNotTheOnlySource() {
    final var merged =
        ContentSecurityPolicyMerger.merge(
            "img-src 'none' https://x.example",
            additions(CspDirective.IMG_SRC, List.of("https://i.example")));

    assertThat(merged).isEqualTo("img-src 'none' https://x.example https://i.example");
  }

  @Test
  void shouldUseTheFirstDirectiveWhenTheBasePolicyRepeatsIt() {
    final var merged =
        ContentSecurityPolicyMerger.merge(
            "connect-src 'self'; connect-src https://ignored.example",
            additions(CspDirective.CONNECT_SRC, List.of("https://a.example")));

    assertThat(merged).isEqualTo("connect-src 'self' https://a.example");
  }

  @Test
  void shouldParseATrailingSemicolonAndExtraSpaces() {
    final var merged =
        ContentSecurityPolicyMerger.merge(
            "  default-src   'self' ;  connect-src  'self'  ; ",
            additions(CspDirective.CONNECT_SRC, List.of("https://a.example")));

    assertThat(merged).isEqualTo("default-src 'self'; connect-src 'self' https://a.example");
  }

  @Test
  void shouldSeedAMissingElemDirectiveFromTheScriptSrcDirective() {
    final var merged =
        ContentSecurityPolicyMerger.merge(
            "default-src 'none'; script-src 'self' https://s.example",
            additions(CspDirective.SCRIPT_SRC_ELEM, List.of("https://e.example")));

    assertThat(merged)
        .isEqualTo(
            "default-src 'none'; script-src 'self' https://s.example;"
                + " script-src-elem 'self' https://s.example https://e.example");
  }

  @Test
  void shouldSeedAMissingStyleElemDirectiveFromDefaultSrcWithoutStyleSrc() {
    final var merged =
        ContentSecurityPolicyMerger.merge(
            "default-src 'self'",
            additions(CspDirective.STYLE_SRC_ELEM, List.of("https://cdn.example")));

    assertThat(merged).isEqualTo("default-src 'self'; style-src-elem 'self' https://cdn.example");
  }

  @Test
  void shouldNotSeedFromALaterFallbackWhenAnEarlierOneIsPresentAndEmpty() {
    final var merged =
        ContentSecurityPolicyMerger.merge(
            "default-src 'self'; script-src 'self'; child-src;",
            additions(CspDirective.WORKER_SRC, List.of("https://w.example")));

    assertThat(merged)
        .isEqualTo(
            "default-src 'self'; script-src 'self'; child-src; worker-src https://w.example");
  }

  @Test
  void shouldSeedAMissingFrameSrcFromDefaultSrcWhenChildSrcIsMissing() {
    final var merged =
        ContentSecurityPolicyMerger.merge(
            "default-src 'self'", additions(CspDirective.FRAME_SRC, List.of("https://f.example")));

    assertThat(merged).isEqualTo("default-src 'self'; frame-src 'self' https://f.example");
  }

  @Test
  void shouldMergeInDeclarationOrderForAnyMapOrder() {
    final Map<CspDirective, List<String>> additions = new LinkedHashMap<>();
    additions.put(CspDirective.FRAME_SRC, List.of("https://f.example"));
    additions.put(CspDirective.CHILD_SRC, List.of("https://c.example"));

    final var merged = ContentSecurityPolicyMerger.merge("default-src 'self'", additions);

    assertThat(merged)
        .isEqualTo(
            "default-src 'self'; child-src 'self' https://c.example; "
                + "frame-src 'self' https://c.example https://f.example");
  }

  @Test
  void shouldSeedFrameSrcAndWorkerSrcFromTheExtendedChildSrc() {
    final var merged =
        ContentSecurityPolicyMerger.merge(
            "default-src 'self'",
            additions(
                CspDirective.CHILD_SRC,
                List.of("https://c.example"),
                CspDirective.FRAME_SRC,
                List.of("https://f.example"),
                CspDirective.WORKER_SRC,
                List.of("https://w.example")));

    assertThat(merged)
        .isEqualTo(
            "default-src 'self'; child-src 'self' https://c.example; "
                + "frame-src 'self' https://c.example https://f.example; "
                + "worker-src 'self' https://c.example https://w.example");
  }

  @Test
  void shouldNotCopyANoneFallback() {
    final var merged =
        ContentSecurityPolicyMerger.merge(
            "default-src 'none'",
            additions(CspDirective.CONNECT_SRC, List.of("https://a.example")));

    assertThat(merged).isEqualTo("default-src 'none'; connect-src https://a.example");
  }

  @Test
  void shouldNotSeedADirectiveWithoutAFallback() {
    final var merged =
        ContentSecurityPolicyMerger.merge(
            "default-src 'self'", additions(CspDirective.BASE_URI, List.of("https://b.example")));

    assertThat(merged).isEqualTo("default-src 'self'; base-uri https://b.example");
  }

  @Test
  void shouldAddOnlyTheHostSourcesWhenNoFallbackIsInThePolicy() {
    final var merged =
        ContentSecurityPolicyMerger.merge(
            "img-src 'self'", additions(CspDirective.CONNECT_SRC, List.of("https://a.example")));

    assertThat(merged).isEqualTo("img-src 'self'; connect-src https://a.example");
  }

  @Test
  void shouldKeepALaterPolicyDirectiveWhenMergingAPolicyList() {
    final var merged =
        ContentSecurityPolicyMerger.merge(
            TWO_POLICIES_CONNECT,
            additions(CspDirective.IMG_SRC, List.of("https://img.example.com")));

    assertThat(merged)
        .isEqualTo(
            "default-src 'self'; connect-src 'self'; img-src 'self' https://img.example.com, "
                + "default-src 'self'; connect-src 'none'; img-src 'self' https://img.example.com");
  }

  @Test
  void shouldKeepALaterScriptSrcNoneWhenMergingAPolicyList() {
    final var merged =
        ContentSecurityPolicyMerger.merge(
            "default-src 'self'; script-src https:, default-src 'self'; script-src 'none'",
            additions(CspDirective.IMG_SRC, List.of("https://img.example.com")));

    assertThat(merged)
        .isEqualTo(
            "default-src 'self'; script-src https:; img-src 'self' https://img.example.com, "
                + "default-src 'self'; script-src 'none'; img-src 'self' https://img.example.com");
  }

  @Test
  void shouldAddSourcesToEachPolicyAndReplaceANoneInALaterPolicy() {
    final var merged =
        ContentSecurityPolicyMerger.merge(
            TWO_POLICIES_CONNECT,
            additions(CspDirective.CONNECT_SRC, List.of("https://api.example.com")));

    assertThat(merged)
        .isEqualTo(
            "default-src 'self'; connect-src 'self' https://api.example.com, "
                + "default-src 'self'; connect-src https://api.example.com");
  }

  @Test
  void shouldReturnTheSameInstanceWhenThereAreNoAdditionsForAPolicyList() {
    assertThat(ContentSecurityPolicyMerger.merge(TWO_POLICIES_CONNECT, Map.of()))
        .isSameAs(TWO_POLICIES_CONNECT);
  }

  @Test
  void shouldNotCreateAnEmptyPolicyFromBlankPartsOrATrailingComma() {
    final var merged =
        ContentSecurityPolicyMerger.merge(
            "a-src x, , default-src 'self',",
            additions(CspDirective.IMG_SRC, List.of("https://i.example")));

    assertThat(merged)
        .isEqualTo(
            "a-src x; img-src https://i.example, "
                + "default-src 'self'; img-src 'self' https://i.example");
  }

  @Test
  void shouldReturnThePolicyUnchangedWhenItHasOnlyCommas() {
    final var policy = " , ,";

    assertThat(
            ContentSecurityPolicyMerger.merge(
                policy, additions(CspDirective.IMG_SRC, List.of("https://i.example"))))
        .isSameAs(policy);
  }

  @Test
  void shouldSplitAPolicyWithoutACommaIntoOnePart() {
    assertThat(ContentSecurityPolicyMerger.splitPolicies("default-src 'self'; img-src x"))
        .containsExactly("default-src 'self'; img-src x");
  }
}
