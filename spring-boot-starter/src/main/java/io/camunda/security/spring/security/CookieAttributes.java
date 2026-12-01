/*
 * Copyright Camunda Services GmbH and/or licensed to Camunda Services GmbH under
 * one or more contributor license agreements. See the NOTICE file distributed
 * with this work for additional information regarding copyright ownership.
 * Licensed under the Camunda License 1.0. You may not use this file
 * except in compliance with the Camunda License 1.0.
 */
package io.camunda.security.spring.security;

import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import java.util.Objects;
import org.jspecify.annotations.Nullable;
import org.springframework.core.env.Environment;

/**
 * The {@code SameSite} and {@code Secure} attributes that the CSL chains set on the CSRF cookie and
 * on the cookies that logout clears.
 *
 * @param sameSite the {@code SameSite} value
 * @param secure the {@code Secure} flag, or {@code null} to use {@link
 *     HttpServletRequest#isSecure()}
 */
public record CookieAttributes(String sameSite, @Nullable Boolean secure) {

  /** {@code SameSite=Lax}, and {@code Secure} from the request. */
  public static final CookieAttributes DEFAULT = new CookieAttributes("Lax", null);

  private static final String SAME_SITE_PROPERTY = "server.servlet.session.cookie.same-site";
  private static final String SECURE_PROPERTY = "server.servlet.session.cookie.secure";
  private static final String SAME_SITE_ATTRIBUTE = "SameSite";

  public CookieAttributes {
    Objects.requireNonNull(sameSite, "sameSite must not be null");
  }

  /**
   * Reads {@code server.servlet.session.cookie.same-site} and {@code
   * server.servlet.session.cookie.secure}. The default session cookie uses the same properties.
   */
  public static CookieAttributes from(final Environment environment) {
    return new CookieAttributes(
        environment.getProperty(SAME_SITE_PROPERTY, DEFAULT.sameSite()),
        environment.getProperty(SECURE_PROPERTY, Boolean.class));
  }

  boolean isSecure(final HttpServletRequest request) {
    return secure != null ? secure : request.isSecure();
  }

  void applyTo(final Cookie cookie, final HttpServletRequest request) {
    cookie.setSecure(isSecure(request));
    cookie.setAttribute(SAME_SITE_ATTRIBUTE, sameSite);
  }
}
