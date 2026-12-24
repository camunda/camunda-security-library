/*
 * Copyright Camunda Services GmbH and/or licensed to Camunda Services GmbH under
 * one or more contributor license agreements. See the NOTICE file distributed
 * with this work for additional information regarding copyright ownership.
 * Licensed under the Camunda License 1.0. You may not use this file
 * except in compliance with the Camunda License 1.0.
 */
package io.camunda.security.api.model.config.headers;

import java.util.List;
import java.util.Locale;

/**
 * A Content-Security-Policy directive that a host can extend with {@link
 * ContentSecurityPolicyConfig#getAdditionalSources()}.
 *
 * <p>The property key is an enum so that Spring binds {@code connect-src} (YAML), {@code
 * CONNECT_SRC} and {@code connectsrc} (environment variable form) to one constant. A key that is
 * not in this enum stops the start of the host. Without this, a typo would become a directive that
 * the browser ignores without a message.
 *
 * <p>Each constant comes after the directives in its {@link #fallbacks()}. The merger adds the
 * sources in declaration order, so a new directive gets the sources that the host added to its
 * fallback.
 */
public enum CspDirective {
  DEFAULT_SRC,
  SCRIPT_SRC,
  SCRIPT_SRC_ELEM,
  SCRIPT_SRC_ATTR,
  STYLE_SRC,
  STYLE_SRC_ELEM,
  STYLE_SRC_ATTR,
  IMG_SRC,
  CONNECT_SRC,
  FONT_SRC,
  CHILD_SRC,
  FRAME_SRC,
  WORKER_SRC,
  OBJECT_SRC,
  MEDIA_SRC,
  MANIFEST_SRC,
  BASE_URI,
  FORM_ACTION,
  FRAME_ANCESTORS;

  /** Returns the name of the directive in the header, for example {@code connect-src}. */
  public String directiveName() {
    return name().toLowerCase(Locale.ROOT).replace('_', '-');
  }

  /**
   * Returns the directives that a browser uses, in order, when the policy does not have this
   * directive. The chains follow CSP level 3. The list is empty for a directive that has no
   * fallback.
   */
  public List<CspDirective> fallbacks() {
    return switch (this) {
      case SCRIPT_SRC_ELEM, SCRIPT_SRC_ATTR -> List.of(SCRIPT_SRC, DEFAULT_SRC);
      case STYLE_SRC_ELEM, STYLE_SRC_ATTR -> List.of(STYLE_SRC, DEFAULT_SRC);
      case WORKER_SRC -> List.of(CHILD_SRC, SCRIPT_SRC, DEFAULT_SRC);
      case FRAME_SRC -> List.of(CHILD_SRC, DEFAULT_SRC);
      case SCRIPT_SRC,
          STYLE_SRC,
          IMG_SRC,
          CONNECT_SRC,
          FONT_SRC,
          CHILD_SRC,
          OBJECT_SRC,
          MEDIA_SRC,
          MANIFEST_SRC ->
          List.of(DEFAULT_SRC);
      case DEFAULT_SRC, BASE_URI, FORM_ACTION, FRAME_ANCESTORS -> List.of();
    };
  }
}
