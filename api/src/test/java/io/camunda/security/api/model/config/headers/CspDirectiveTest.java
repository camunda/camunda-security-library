/*
 * Copyright Camunda Services GmbH and/or licensed to Camunda Services GmbH under
 * one or more contributor license agreements. See the NOTICE file distributed
 * with this work for additional information regarding copyright ownership.
 * Licensed under the Camunda License 1.0. You may not use this file
 * except in compliance with the Camunda License 1.0.
 */
package io.camunda.security.api.model.config.headers;

import static io.camunda.security.api.model.config.headers.CspDirective.*;
import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.MethodSource;

class CspDirectiveTest {

  @ParameterizedTest
  @CsvSource({
    "DEFAULT_SRC,default-src",
    "SCRIPT_SRC,script-src",
    "SCRIPT_SRC_ELEM,script-src-elem",
    "SCRIPT_SRC_ATTR,script-src-attr",
    "STYLE_SRC,style-src",
    "STYLE_SRC_ELEM,style-src-elem",
    "STYLE_SRC_ATTR,style-src-attr",
    "IMG_SRC,img-src",
    "CONNECT_SRC,connect-src",
    "FONT_SRC,font-src",
    "FRAME_SRC,frame-src",
    "CHILD_SRC,child-src",
    "WORKER_SRC,worker-src",
    "OBJECT_SRC,object-src",
    "MEDIA_SRC,media-src",
    "MANIFEST_SRC,manifest-src",
    "BASE_URI,base-uri",
    "FORM_ACTION,form-action",
    "FRAME_ANCESTORS,frame-ancestors"
  })
  void shouldNameTheDirectiveInLowerCaseWithHyphens(
      final CspDirective directive, final String name) {
    assertThat(directive.directiveName()).isEqualTo(name);
  }

  @Test
  void shouldCoverEveryConstantInTheNameTable() {
    assertThat(CspDirective.values()).hasSize(19);
  }

  static Stream<Arguments> fallbackChains() {
    return Stream.of(
        Arguments.of(SCRIPT_SRC_ELEM, List.of(SCRIPT_SRC, DEFAULT_SRC)),
        Arguments.of(SCRIPT_SRC_ATTR, List.of(SCRIPT_SRC, DEFAULT_SRC)),
        Arguments.of(STYLE_SRC_ELEM, List.of(STYLE_SRC, DEFAULT_SRC)),
        Arguments.of(STYLE_SRC_ATTR, List.of(STYLE_SRC, DEFAULT_SRC)),
        Arguments.of(WORKER_SRC, List.of(CHILD_SRC, SCRIPT_SRC, DEFAULT_SRC)),
        Arguments.of(FRAME_SRC, List.of(CHILD_SRC, DEFAULT_SRC)),
        Arguments.of(SCRIPT_SRC, List.of(DEFAULT_SRC)),
        Arguments.of(STYLE_SRC, List.of(DEFAULT_SRC)),
        Arguments.of(IMG_SRC, List.of(DEFAULT_SRC)),
        Arguments.of(CONNECT_SRC, List.of(DEFAULT_SRC)),
        Arguments.of(FONT_SRC, List.of(DEFAULT_SRC)),
        Arguments.of(CHILD_SRC, List.of(DEFAULT_SRC)),
        Arguments.of(OBJECT_SRC, List.of(DEFAULT_SRC)),
        Arguments.of(MEDIA_SRC, List.of(DEFAULT_SRC)),
        Arguments.of(MANIFEST_SRC, List.of(DEFAULT_SRC)),
        Arguments.of(DEFAULT_SRC, List.of()),
        Arguments.of(BASE_URI, List.of()),
        Arguments.of(FORM_ACTION, List.of()),
        Arguments.of(FRAME_ANCESTORS, List.of()));
  }

  @ParameterizedTest
  @MethodSource("fallbackChains")
  void shouldReturnTheCsp3FallbackChain(
      final CspDirective directive, final List<CspDirective> chain) {
    assertThat(directive.fallbacks()).containsExactlyElementsOf(chain);
  }

  @ParameterizedTest
  @MethodSource("fallbackChains")
  void shouldDeclareEachFallbackBeforeTheDirective(
      final CspDirective directive, final List<CspDirective> chain) {
    // the merger seeds a new directive from fallbacks that it already extended
    assertThat(chain).allSatisfy(fallback -> assertThat(fallback).isLessThan(directive));
  }

  @Test
  void shouldCoverEveryConstantInTheFallbackTable() {
    assertThat(fallbackChains().map(arguments -> arguments.get()[0]))
        .containsExactlyInAnyOrder((Object[]) CspDirective.values());
  }
}
