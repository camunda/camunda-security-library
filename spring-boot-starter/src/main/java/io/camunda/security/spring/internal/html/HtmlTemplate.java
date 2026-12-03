/*
 * Copyright Camunda Services GmbH and/or licensed to Camunda Services GmbH under
 * one or more contributor license agreements. See the NOTICE file distributed
 * with this work for additional information regarding copyright ownership.
 * Licensed under the Camunda License 1.0. You may not use this file
 * except in compliance with the Camunda License 1.0.
 */
package io.camunda.security.spring.internal.html;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.web.util.HtmlUtils;

/**
 * Loads and fills the classpath HTML templates that the starter renders itself, such as the login
 * picker and the failed-login page. A template is plain HTML with {@code {{name}}} placeholders.
 *
 * <p>Not API: a helper for the starter's own classes, not a contract for hosts.
 *
 * <p>{@link #render} HTML-escapes every text value, so a caller never escapes by hand. A value that
 * is already HTML, such as a fragment rendered from another template, is passed separately and
 * inserted as it is. Substitution is a single pass, so a value that contains a placeholder is never
 * substituted again.
 */
public final class HtmlTemplate {

  /** Rendered, HTML-escaped, in place of a placeholder that has no value. */
  static final String MISSING_VALUE = "<missing value>";

  private static final Logger LOG = LoggerFactory.getLogger(HtmlTemplate.class);
  private static final Pattern PLACEHOLDER = Pattern.compile("\\{\\{(\\w+)}}");

  private HtmlTemplate() {}

  /**
   * Reads a template from {@code anchor}'s package. Never throws and never logs: the caller logs a
   * {@link Missing} or {@link Unreadable} result with its own logger, together with what it does
   * instead of rendering the template.
   */
  public static LoadResult load(final Class<?> anchor, final String resource) {
    return read(resource, anchor.getResourceAsStream(resource));
  }

  /** Reads an opened resource; a {@code null} stream means the resource does not exist. */
  static LoadResult read(final String resource, final @Nullable InputStream stream) {
    if (stream == null) {
      return new Missing(resource);
    }
    try (stream) {
      return new Loaded(new String(stream.readAllBytes(), StandardCharsets.UTF_8));
    } catch (final IOException | UncheckedIOException e) {
      return new Unreadable(resource, e);
    }
  }

  /**
   * Fills {@code template}'s placeholders: those named in {@code text} with the HTML-escaped value,
   * those named in {@code html} with the value as it is. A placeholder that neither map names is
   * rendered as the escaped text {@value #MISSING_VALUE} and logged at WARN, so a template that
   * gained a placeholder its caller does not fill still renders.
   *
   * @throws IllegalArgumentException if a name is in both maps
   */
  public static String render(
      final String template, final Map<String, String> text, final Map<String, String> html) {
    final Map<String, String> values = new HashMap<>(html);
    text.forEach(
        (name, value) -> {
          if (values.put(name, HtmlUtils.htmlEscape(value)) != null) {
            throw new IllegalArgumentException("Placeholder " + name + " is both text and HTML");
          }
        });
    return PLACEHOLDER
        .matcher(template)
        .replaceAll(
            placeholder -> {
              final String value = values.get(placeholder.group(1));
              if (value == null) {
                LOG.warn(
                    "No value for placeholder {}; rendering '{}' in its place.",
                    placeholder.group(),
                    MISSING_VALUE);
                return Matcher.quoteReplacement(HtmlUtils.htmlEscape(MISSING_VALUE));
              }
              return Matcher.quoteReplacement(value);
            });
  }

  /** {@link #render(String, Map, Map)} for a template whose values are all text. */
  public static String render(final String template, final Map<String, String> text) {
    return render(template, text, Map.of());
  }

  /** The outcome of {@link #load}. */
  public sealed interface LoadResult permits Loaded, Missing, Unreadable {}

  /** The template's content. */
  public record Loaded(String template) implements LoadResult {}

  /** No resource of that name exists in the anchor's package. */
  public record Missing(String resource) implements LoadResult {}

  /** The resource exists, but reading it failed with {@code cause}. */
  public record Unreadable(String resource, Exception cause) implements LoadResult {}
}
