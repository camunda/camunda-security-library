/*
 * Copyright Camunda Services GmbH and/or licensed to Camunda Services GmbH under
 * one or more contributor license agreements. See the NOTICE file distributed
 * with this work for additional information regarding copyright ownership.
 * Licensed under the Camunda License 1.0. You may not use this file
 * except in compliance with the Camunda License 1.0.
 */
package io.camunda.security.spring.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.assertj.core.api.Assertions.assertThatIllegalStateException;
import static org.assertj.core.api.Assertions.assertThatNullPointerException;

import io.camunda.security.core.port.out.SecurityPathPort;
import io.camunda.security.spring.CamundaSecurityLibraryProperties;
import io.camunda.security.spring.testsupport.StubSecurityPaths;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.web.authentication.logout.CookieClearingLogoutHandler;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;

/** Unit tests for {@link SecurityFilterChainSupport}. */
final class SecurityFilterChainSupportTest {

  private static CamundaSecurityLibraryProperties csrfEnabledProperties() {
    final var props = new CamundaSecurityLibraryProperties();
    props.getCsrf().setEnabled(true);
    props.getCsrf().setCookieHttpOnly(false);
    return props;
  }

  /** Minimal stub that returns empty sets for all path groups. */
  private static SecurityPathPort emptyPathPort() {
    return StubSecurityPaths.builder()
        .apiPaths()
        .unprotectedApiPaths()
        .unprotectedPaths()
        .webappPaths()
        .webComponentNames()
        .build();
  }

  @Test
  void shouldSetCsrfCookiePathWhenCookiePathProvided() {
    // given
    final var properties = csrfEnabledProperties();
    final var cookiePath = "/physical-tenants/t1";

    // when
    final var repository =
        SecurityFilterChainSupport.cookieCsrfTokenRepository(properties, cookiePath);
    final var request = new MockHttpServletRequest();
    final var response = new MockHttpServletResponse();
    final var token = repository.generateToken(request);
    repository.saveToken(token, request, response);

    // then
    final var cookie = response.getCookie("X-CSRF-TOKEN");
    assertThat(cookie).as("CSRF cookie must be set").isNotNull();
    assertThat(cookie.getPath())
        .as("CSRF cookie must have Path=" + cookiePath)
        .isEqualTo(cookiePath);
  }

  @Test
  void shouldNotSetCookiePathWhenNullCookiePathProvided() {
    // given
    final var properties = csrfEnabledProperties();

    // when
    final var repository = SecurityFilterChainSupport.cookieCsrfTokenRepository(properties, null);
    final var request = new MockHttpServletRequest();
    final var response = new MockHttpServletResponse();
    final var token = repository.generateToken(request);
    repository.saveToken(token, request, response);

    // then
    final var cookie = response.getCookie("X-CSRF-TOKEN");
    assertThat(cookie).as("CSRF cookie must be set").isNotNull();
    // No path set — Spring uses request context path or "/" by default
    assertThat(cookie.getPath())
        .as("CSRF cookie must not have the scoped cookie path")
        .doesNotContain("/physical-tenants");
  }

  @Test
  void shouldNotSetCookiePathWhenSingleArgOverloadUsed() {
    // given
    final var properties = csrfEnabledProperties();

    // when
    final var repository = SecurityFilterChainSupport.cookieCsrfTokenRepository(properties);
    final var request = new MockHttpServletRequest();
    final var response = new MockHttpServletResponse();
    final var token = repository.generateToken(request);
    repository.saveToken(token, request, response);

    // then
    final var cookie = response.getCookie("X-CSRF-TOKEN");
    assertThat(cookie).as("CSRF cookie must be set").isNotNull();
    assertThat(cookie.getPath())
        .as("primary chain CSRF cookie must not have a scoped path")
        .doesNotContain("/physical-tenants");
  }

  @Test
  void shouldIncludePrefixedLogoutPathWhenCookiePathProvided() {
    // given
    final var properties = csrfEnabledProperties();
    final var pathPort = emptyPathPort();
    final var cookiePath = "/physical-tenants/t1";

    // when
    final var allowedPaths =
        SecurityFilterChainSupport.csrfAllowedPaths(properties, pathPort, cookiePath);

    // then
    assertThat(allowedPaths)
        .as("must contain unprefixed /logout (primary chain compatibility)")
        .contains("/logout")
        .as("must contain scoped /physical-tenants/t1/logout")
        .contains("/physical-tenants/t1/logout")
        .as("must NOT contain /login — login always requires CSRF, see csrfEnforcedPaths")
        .noneMatch(p -> p.endsWith("/login"));
  }

  @Test
  void shouldNotIncludePrefixedPathsWhenCookiePathIsNull() {
    // given
    final var properties = csrfEnabledProperties();
    final var pathPort = emptyPathPort();

    // when
    final var allowedPaths =
        SecurityFilterChainSupport.csrfAllowedPaths(properties, pathPort, null);

    // then
    assertThat(allowedPaths)
        .as("must contain /logout")
        .contains("/logout")
        .as("must NOT contain /login — login always requires CSRF, see csrfEnforcedPaths")
        .noneMatch(p -> p.endsWith("/login"))
        .as("must not contain any scoped login path")
        .noneMatch(p -> p.contains("/physical-tenants"));
  }

  @Test
  void shouldIncludePrefixedLoginPathInEnforcedPathsWhenCookiePathProvided() {
    // given
    final var cookiePath = "/physical-tenants/t1";

    // when
    final var enforcedPaths = SecurityFilterChainSupport.csrfEnforcedPaths(cookiePath);

    // then
    assertThat(enforcedPaths)
        .as("must contain unprefixed /login (primary chain compatibility)")
        .contains("/login")
        .as("must contain scoped /physical-tenants/t1/login")
        .contains("/physical-tenants/t1/login")
        .as("must not enforce /logout")
        .noneMatch(p -> p.endsWith("/logout"));
  }

  @Test
  void shouldNotIncludePrefixedLoginPathInEnforcedPathsWhenCookiePathIsNull() {
    // when
    final var enforcedPaths = SecurityFilterChainSupport.csrfEnforcedPaths(null);

    // then
    assertThat(enforcedPaths)
        .as("must contain /login")
        .contains("/login")
        .as("must not contain any scoped login path")
        .noneMatch(p -> p.contains("/physical-tenants"));
  }

  @Test
  void shouldIncludePrefixedLogoutPathInLogoutPathsWhenCookiePathProvided() {
    // given
    final var cookiePath = "/physical-tenants/t1";

    // when
    final var logoutPaths = SecurityFilterChainSupport.csrfLogoutPaths(cookiePath);

    // then
    assertThat(logoutPaths)
        .as("must contain unprefixed /logout (primary chain compatibility)")
        .contains("/logout")
        .as("must contain scoped /physical-tenants/t1/logout")
        .contains("/physical-tenants/t1/logout")
        .as("must not enforce /login")
        .noneMatch(p -> p.endsWith("/login"));
  }

  @Test
  void shouldNotIncludePrefixedLogoutPathInLogoutPathsWhenCookiePathIsNull() {
    // when
    final var logoutPaths = SecurityFilterChainSupport.csrfLogoutPaths(null);

    // then
    assertThat(logoutPaths)
        .as("must contain /logout")
        .contains("/logout")
        .as("must not contain any scoped logout path")
        .noneMatch(p -> p.contains("/physical-tenants"));
  }

  @Test
  void shouldStripTrailingSlashFromCookiePathOnCsrfCookie() {
    // given
    final var properties = csrfEnabledProperties();
    final var cookiePath = "/physical-tenants/t1/"; // trailing slash

    // when
    final var repository =
        SecurityFilterChainSupport.cookieCsrfTokenRepository(properties, cookiePath);
    final var request = new MockHttpServletRequest();
    final var response = new MockHttpServletResponse();
    final var token = repository.generateToken(request);
    repository.saveToken(token, request, response);

    // then
    final var cookie = response.getCookie("X-CSRF-TOKEN");
    assertThat(cookie).as("CSRF cookie must be set").isNotNull();
    assertThat(cookie.getPath())
        .as("CSRF cookie Path must have trailing slash stripped")
        .isEqualTo("/physical-tenants/t1")
        .doesNotEndWith("/");
  }

  @Test
  void shouldSetCookiePathToSlashWhenRootBasePathProvided() {
    // given — root "/" is the cluster / non-PT default; cookie Path cannot be empty
    final var properties = csrfEnabledProperties();

    // when
    final var repository = SecurityFilterChainSupport.cookieCsrfTokenRepository(properties, "/");
    final var request = new MockHttpServletRequest();
    final var response = new MockHttpServletResponse();
    final var token = repository.generateToken(request);
    repository.saveToken(token, request, response);

    // then — normalize("/" ) → "" → cookie Path must be set to "/"
    final var cookie = response.getCookie("X-CSRF-TOKEN");
    assertThat(cookie).as("CSRF cookie must be set").isNotNull();
    assertThat(cookie.getPath()).as("root basePath must produce cookie Path=/").isEqualTo("/");
  }

  @Test
  void shouldIncludeUnprefixedLogoutWhenRootBasePathProvided() {
    // given — root "/" normalizes to "" so the prefixed path collapses to /logout
    final var properties = csrfEnabledProperties();
    final var pathPort = emptyPathPort();

    // when
    final var allowedPaths = SecurityFilterChainSupport.csrfAllowedPaths(properties, pathPort, "/");

    // then — base="" so "" + "/logout" = "/logout"; deduped by Set, still present
    assertThat(allowedPaths)
        .as("must contain /logout")
        .contains("/logout")
        .as("must NOT contain /login")
        .noneMatch(p -> p.endsWith("/login"))
        .as("must not produce double-slash paths")
        .noneMatch(p -> p.contains("//"));
  }

  @Test
  void shouldIncludeUnprefixedLoginInEnforcedPathsWhenRootBasePathProvided() {
    // when — base="" so "" + "/login" = "/login"; deduped by Set, still present
    final var enforcedPaths = SecurityFilterChainSupport.csrfEnforcedPaths("/");

    // then
    assertThat(enforcedPaths)
        .as("must contain /login")
        .contains("/login")
        .as("must not produce double-slash paths")
        .noneMatch(p -> p.contains("//"));
  }

  @Test
  void shouldPrependContextPathToCsrfCookiePath() {
    // given
    final var properties = csrfEnabledProperties();
    final var basePath = "/physical-tenants/t1";

    // when — wrapping happens in applyCsrfConfiguration; construct it directly here
    final var repository =
        new ContextPathScopedCsrfTokenRepository(
            SecurityFilterChainSupport.cookieCsrfTokenRepository(properties, basePath), basePath);
    final var request = new MockHttpServletRequest();
    request.setContextPath("/ctx");
    final var response = new MockHttpServletResponse();
    final var token = repository.generateToken(request);
    repository.saveToken(token, request, response);

    // then
    final var cookie = response.getCookie("X-CSRF-TOKEN");
    assertThat(cookie).as("CSRF cookie must be set").isNotNull();
    assertThat(cookie.getPath())
        .as("CSRF cookie Path must be contextPath + basePath")
        .isEqualTo("/ctx/physical-tenants/t1");
  }

  @Test
  void shouldUseScopedCookieNameWhenCookieNameIsProvided() {
    // given
    final var properties = csrfEnabledProperties();
    final var cookiePath = "/physical-tenants/t1";
    final var cookieName = "X-CSRF-TOKEN-physical-tenants-t1";

    // when
    final var repository =
        SecurityFilterChainSupport.cookieCsrfTokenRepository(properties, cookiePath, cookieName);
    final var request = new MockHttpServletRequest();
    final var response = new MockHttpServletResponse();
    final var token = repository.generateToken(request);
    repository.saveToken(token, request, response);

    // then
    assertThat(response.getCookie("X-CSRF-TOKEN"))
        .as("no cookie named X-CSRF-TOKEN must be present for a scoped chain")
        .isNull();
    final var cookie = response.getCookie(cookieName);
    assertThat(cookie).as("scoped CSRF cookie must be set with the per-scope name").isNotNull();
    assertThat(cookie.getPath())
        .as("scoped CSRF cookie must still have the scoped path")
        .isEqualTo(cookiePath);
  }

  @Test
  void primaryChainCookieNameRemainsXCsrfToken() {
    // given
    final var properties = csrfEnabledProperties();

    // when
    final var repository = SecurityFilterChainSupport.cookieCsrfTokenRepository(properties);
    final var request = new MockHttpServletRequest();
    final var response = new MockHttpServletResponse();
    final var token = repository.generateToken(request);
    repository.saveToken(token, request, response);

    // then
    assertThat(response.getCookie("X-CSRF-TOKEN"))
        .as("primary chain must still use the X-CSRF-TOKEN cookie name")
        .isNotNull();
  }

  @Test
  void cookieCsrfTokenRepositoryRejectsNullCookieName() {
    final var properties = csrfEnabledProperties();
    assertThatNullPointerException()
        .isThrownBy(
            () -> SecurityFilterChainSupport.cookieCsrfTokenRepository(properties, null, null))
        .withMessageContaining("cookieName");
  }

  @Test
  void cookieCsrfTokenRepositoryRejectsBlankCookieName() {
    final var properties = csrfEnabledProperties();
    assertThatIllegalArgumentException()
        .isThrownBy(
            () -> SecurityFilterChainSupport.cookieCsrfTokenRepository(properties, null, "   "))
        .withMessageContaining("cookieName");
  }

  @Test
  void shouldStripTrailingSlashFromCookiePathBeforeComputingPrefixedPaths() {
    // given
    final var properties = csrfEnabledProperties();
    final var pathPort = emptyPathPort();
    final var cookiePath = "/physical-tenants/t1/"; // trailing slash

    // when
    final var allowedPaths =
        SecurityFilterChainSupport.csrfAllowedPaths(properties, pathPort, cookiePath);
    final var enforcedPaths = SecurityFilterChainSupport.csrfEnforcedPaths(cookiePath);

    // then
    assertThat(allowedPaths)
        .as("must contain /physical-tenants/t1/logout without double slash")
        .contains("/physical-tenants/t1/logout")
        .as("must not contain a double-slash path")
        .noneMatch(p -> p.contains("//"));
    assertThat(enforcedPaths)
        .as("must contain /physical-tenants/t1/login without double slash")
        .contains("/physical-tenants/t1/login")
        .as("must not contain a double-slash path")
        .noneMatch(p -> p.contains("//"));
  }

  @Test
  void rejectScopedLoginOverlapDoesNothingWhenNoOverlap() {
    assertThatCode(
            () ->
                SecurityFilterChainSupport.rejectScopedLoginOverlap(
                    Set.of("/error", "/actuator/**"),
                    SecurityFilterChainSupport.csrfEnforcedPaths("/physical-tenants/t1")))
        .doesNotThrowAnyException();
  }

  @Test
  void rejectScopedLoginOverlapIgnoresUnscopedLogin() {
    assertThatCode(
            () ->
                SecurityFilterChainSupport.rejectScopedLoginOverlap(
                    Set.of("/login"), SecurityFilterChainSupport.csrfEnforcedPaths(null)))
        .doesNotThrowAnyException();
    assertThatCode(
            () ->
                SecurityFilterChainSupport.rejectScopedLoginOverlap(
                    Set.of("/login"),
                    SecurityFilterChainSupport.csrfEnforcedPaths("/physical-tenants/t1")))
        .doesNotThrowAnyException();
  }

  @Test
  void rejectScopedLoginOverlapDoesNotMutateEnforcedPaths() {
    final var enforcedPaths = SecurityFilterChainSupport.csrfEnforcedPaths("/physical-tenants/t1");

    SecurityFilterChainSupport.rejectScopedLoginOverlap(Set.of("/error"), enforcedPaths);

    assertThat(enforcedPaths).contains("/login", "/physical-tenants/t1/login");
  }

  @Test
  void rejectScopedLoginOverlapRejectsScopedLoginPathReachableThroughABroaderPattern() {
    // Regression for the exact bypass a reviewer flagged on PR #680 (camunda-security-library):
    // "/physical-tenants/**" does not match the literal "/login", but it does match the scoped
    // login path "/physical-tenants/t1/login" that a scoped chain actually enforces CSRF on.
    final var enforcedPaths = SecurityFilterChainSupport.csrfEnforcedPaths("/physical-tenants/t1");

    assertThatIllegalStateException()
        .isThrownBy(
            () ->
                SecurityFilterChainSupport.rejectScopedLoginOverlap(
                    Set.of("/physical-tenants/**"), enforcedPaths))
        .withMessageContaining("/physical-tenants/t1/login")
        .withMessageContaining("/physical-tenants/**")
        .withMessageContaining("ADR-0032");
  }

  @Test
  void findUnprotectedPathOverlapsReturnsEmptyWhenNoOverlap() {
    assertThat(
            SecurityFilterChainSupport.findUnprotectedPathOverlaps(
                Set.of("/error", "/actuator/**"), Set.of("/login")))
        .isEmpty();
  }

  @Test
  void findUnprotectedPathOverlapsReturnsEnforcedPathForExactAndWildcardPattern() {
    assertThat(
            SecurityFilterChainSupport.findUnprotectedPathOverlaps(
                Set.of("/login"), Set.of("/login")))
        .containsExactly("/login");
    assertThat(
            SecurityFilterChainSupport.findUnprotectedPathOverlaps(
                Set.of("/log*"), Set.of("/login")))
        .containsExactly("/login");
  }

  @Test
  void findUnprotectedPathOverlapsReturnsScopedLoginPath() {
    assertThat(
            SecurityFilterChainSupport.findUnprotectedPathOverlaps(
                Set.of("/physical-tenants/**"),
                SecurityFilterChainSupport.csrfEnforcedPaths("/physical-tenants/t1")))
        .containsExactly("/physical-tenants/t1/login");
  }

  @Test
  void stateChangingRequestToMatchesUnsafeMethodsOnPath() {
    final var matcher = SecurityFilterChainSupport.stateChangingRequestTo(Set.of("/login"));

    assertThat(matcher.matches(new MockHttpServletRequest("POST", "/login"))).isTrue();
    assertThat(matcher.matches(new MockHttpServletRequest("PUT", "/login"))).isTrue();
    assertThat(matcher.matches(new MockHttpServletRequest("DELETE", "/login"))).isTrue();
  }

  @Test
  void stateChangingRequestToIgnoresSafeMethodsAndOtherPaths() {
    final var matcher = SecurityFilterChainSupport.stateChangingRequestTo(Set.of("/login"));

    assertThat(matcher.matches(new MockHttpServletRequest("GET", "/login"))).isFalse();
    assertThat(matcher.matches(new MockHttpServletRequest("HEAD", "/login"))).isFalse();
    assertThat(matcher.matches(new MockHttpServletRequest("OPTIONS", "/login"))).isFalse();
    assertThat(matcher.matches(new MockHttpServletRequest("POST", "/other"))).isFalse();
  }

  @Test
  void stateChangingRequestToHonoursBuilderBasePath() {
    final var matcher =
        SecurityFilterChainSupport.stateChangingRequestTo(
            PathPatternRequestMatcher.withDefaults().basePath("/app"), Set.of("/login"));

    assertThat(matcher.matches(new MockHttpServletRequest("POST", "/app/login"))).isTrue();
    assertThat(matcher.matches(new MockHttpServletRequest("GET", "/app/login"))).isFalse();
    assertThat(matcher.matches(new MockHttpServletRequest("POST", "/login"))).isFalse();
  }

  @Test
  void shouldSetLaxOnCsrfCookieFromPublicFactory() {
    // given
    final var repository =
        SecurityFilterChainSupport.cookieCsrfTokenRepository(csrfEnabledProperties());
    final var request = new MockHttpServletRequest();
    final var response = new MockHttpServletResponse();

    // when
    repository.saveToken(repository.generateToken(request), request, response);

    // then
    assertThat(response.getCookie("X-CSRF-TOKEN").getAttribute("SameSite")).isEqualTo("Lax");
  }

  @ParameterizedTest
  @CsvSource({"'', false", "'', true", "/operate, false", "/operate, true"})
  void shouldClearCookiesLikeSpringSecurityWithSameSite(
      final String contextPath, final boolean secure) {
    // given
    final var request = new MockHttpServletRequest("POST", contextPath + "/logout");
    request.setContextPath(contextPath);
    request.setSecure(secure);
    final var expected = new MockHttpServletResponse();
    new CookieClearingLogoutHandler("camunda-session").logout(request, expected, null);
    final var actual = new MockHttpServletResponse();

    // when
    SecurityFilterChainSupport.cookieClearingLogoutHandler(
            new CookieAttributes("Strict", null), "camunda-session")
        .logout(request, actual, null);

    // then
    final var expectedCookie = expected.getCookie("camunda-session");
    final var actualCookie = actual.getCookie("camunda-session");
    assertThat(actualCookie.getValue()).isEqualTo(expectedCookie.getValue());
    assertThat(actualCookie.getPath()).isEqualTo(expectedCookie.getPath());
    assertThat(actualCookie.getMaxAge()).isEqualTo(expectedCookie.getMaxAge());
    assertThat(actualCookie.getSecure()).isEqualTo(expectedCookie.getSecure());
    assertThat(actualCookie.getAttribute("SameSite")).isEqualTo("Strict");
  }

  @Test
  void shouldSetSameSiteOnPathScopedClearedCookie() {
    // given
    final var request = new MockHttpServletRequest("POST", "/physical-tenants/a/logout");
    final var response = new MockHttpServletResponse();

    // when
    SecurityFilterChainSupport.pathScopedCookieClearingLogoutHandler(
            "camunda-session-physical-tenants-a", "/physical-tenants/a")
        .logout(request, response, null);

    // then
    assertThat(response.getCookie("camunda-session-physical-tenants-a").getAttribute("SameSite"))
        .isEqualTo("Lax");
  }

  @ParameterizedTest
  @CsvSource({"false", "true"})
  void shouldSetSecureOnPathScopedClearedCookieFromRequest(final boolean secure) {
    // given
    final var request = new MockHttpServletRequest("POST", "/physical-tenants/a/logout");
    request.setSecure(secure);
    final var response = new MockHttpServletResponse();

    // when
    SecurityFilterChainSupport.pathScopedCookieClearingLogoutHandler(
            "camunda-session-physical-tenants-a",
            "/physical-tenants/a",
            new CookieAttributes("None", null))
        .logout(request, response, null);

    // then
    final var cookie = response.getCookie("camunda-session-physical-tenants-a");
    assertThat(cookie.getSecure()).isEqualTo(secure);
    assertThat(cookie.getAttribute("SameSite")).isEqualTo("None");
  }
}
