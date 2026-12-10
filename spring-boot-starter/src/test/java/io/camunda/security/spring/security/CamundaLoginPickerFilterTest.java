/*
 * Copyright Camunda Services GmbH and/or licensed to Camunda Services GmbH under
 * one or more contributor license agreements. See the NOTICE file distributed
 * with this work for additional information regarding copyright ownership.
 * Licensed under the Camunda License 1.0. You may not use this file
 * except in compliance with the Camunda License 1.0.
 */
package io.camunda.security.spring.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;

import jakarta.servlet.FilterChain;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.time.Year;
import java.util.Arrays;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.registration.InMemoryClientRegistrationRepository;
import org.springframework.security.oauth2.core.AuthorizationGrantType;

/**
 * Unit coverage for {@link CamundaLoginPickerFilter} in isolation (no Spring Security filter
 * chain), complementing the filter-chain-level assertions in {@link OidcWebappLoginPickerTest} and
 * {@link ScopedWebappSecurityChainBuilderScopedTest}.
 */
@ExtendWith(MockitoExtension.class)
class CamundaLoginPickerFilterTest {

  @Mock private FilterChain filterChain;

  @Test
  void fallsThroughForNonLoginPaths() throws Exception {
    final var filter =
        new CamundaLoginPickerFilter(registrations("oidc", "oidc-secondary"), "/login");
    final var request = new MockHttpServletRequest("GET", "/some-other-path");
    final var response = new MockHttpServletResponse();

    filter.doFilter(request, response, filterChain);

    verify(filterChain).doFilter(request, response);
    assertThat(response.getStatus()).isEqualTo(200);
    assertThat(response.getContentAsString()).isEmpty();
  }

  @Test
  void fallsThroughForNonGetRequestsToTheLoginPath() throws Exception {
    final var filter =
        new CamundaLoginPickerFilter(registrations("oidc", "oidc-secondary"), "/login");
    final var request = new MockHttpServletRequest("POST", "/login");
    final var response = new MockHttpServletResponse();

    filter.doFilter(request, response, filterChain);

    verify(filterChain).doFilter(request, response);
  }

  @Test
  void fallsThroughForANonIterableClientRegistrationRepository() throws Exception {
    // A host-supplied ClientRegistrationRepository that does not implement Iterable cannot be
    // enumerated by LoginLinksBuilder.buildLoginLinks, which then returns an empty map — the same
    // "no links" outcome as zero registrations, exercised via the one repository shape that's
    // actually constructible with no registrations (InMemoryClientRegistrationRepository rejects
    // an empty collection).
    final ClientRegistrationRepository nonIterable =
        new ClientRegistrationRepository() {
          @Override
          public ClientRegistration findByRegistrationId(final String registrationId) {
            return null;
          }
        };
    final var filter = new CamundaLoginPickerFilter(nonIterable, "/login");
    final var request = new MockHttpServletRequest("GET", "/login");
    final var response = new MockHttpServletResponse();

    filter.doFilter(request, response, filterChain);

    verify(filterChain).doFilter(request, response);
  }

  @Test
  void redirectsStraightToTheSoleProviderInsteadOfRenderingAPicker() throws Exception {
    final var filter = new CamundaLoginPickerFilter(registrations("oidc"), "/login");
    final var request = new MockHttpServletRequest("GET", "/login");
    final var response = new MockHttpServletResponse();

    filter.doFilter(request, response, filterChain);

    verify(filterChain, never()).doFilter(request, response);
    assertThat(response.getStatus()).isEqualTo(302);
    assertThat(response.getRedirectedUrl()).isEqualTo("/oauth2/authorization/oidc");
  }

  @Test
  void rendersACamundaBrandedPickerForMultipleProviders() throws Exception {
    final var filter =
        new CamundaLoginPickerFilter(registrations("oidc", "oidc-secondary"), "/login");
    final var request = new MockHttpServletRequest("GET", "/login");
    final var response = new MockHttpServletResponse();

    filter.doFilter(request, response, filterChain);

    verify(filterChain, never()).doFilter(request, response);
    assertThat(response.getStatus()).isEqualTo(200);
    assertThat(response.getContentType()).startsWith("text/html");
    final var body = response.getContentAsString();
    assertThat(body)
        .contains("Sign in to Camunda")
        .contains("/oauth2/authorization/oidc\"")
        .contains("/oauth2/authorization/oidc-secondary\"")
        .contains("oidc")
        .contains("oidc-secondary");
  }

  @Test
  void rendersLinksPrefixedWithTheServletContextPath() throws Exception {
    final var filter =
        new CamundaLoginPickerFilter(registrations("oidc", "oidc-secondary"), "/login");
    final var request = new MockHttpServletRequest("GET", "/some-context/login");
    request.setContextPath("/some-context");
    final var response = new MockHttpServletResponse();

    filter.doFilter(request, response, filterChain);

    assertThat(response.getStatus()).isEqualTo(200);
    final var body = response.getContentAsString();
    assertThat(body)
        .contains("href=\"/some-context/oauth2/authorization/oidc\"")
        .contains("href=\"/some-context/oauth2/authorization/oidc-secondary\"")
        .as("the unprefixed form must not appear — this is the 404 this test guards against")
        .doesNotContain("href=\"/oauth2/authorization/oidc\"")
        .doesNotContain("href=\"/oauth2/authorization/oidc-secondary\"");
  }

  @Test
  void rendersScopedLinksWithTheContextPathOuterAndTheScopePrefixInner() throws Exception {
    final var filter =
        new CamundaLoginPickerFilter(
            registrations("oidc", "oidc-secondary"),
            "/physical-tenants/t1/login",
            "/physical-tenants/t1");
    final var request =
        new MockHttpServletRequest("GET", "/some-context/physical-tenants/t1/login");
    request.setContextPath("/some-context");
    final var response = new MockHttpServletResponse();

    filter.doFilter(request, response, filterChain);

    final var body = response.getContentAsString();
    assertThat(body)
        .contains("href=\"/some-context/physical-tenants/t1/oauth2/authorization/oidc\"")
        .contains("href=\"/some-context/physical-tenants/t1/oauth2/authorization/oidc-secondary\"");
  }

  @Test
  void doesNotDoublePrefixTheSingleProviderRedirectWhenAContextPathIsSet() throws Exception {
    // DefaultRedirectStrategy already prepends the context path for this branch; the fix above
    // must only touch the multi-provider HTML-rendering branch, or this would become
    // "/some-context/some-context/oauth2/authorization/oidc".
    final var filter = new CamundaLoginPickerFilter(registrations("oidc"), "/login");
    final var request = new MockHttpServletRequest("GET", "/some-context/login");
    request.setContextPath("/some-context");
    final var response = new MockHttpServletResponse();

    filter.doFilter(request, response, filterChain);

    assertThat(response.getStatus()).isEqualTo(302);
    assertThat(response.getRedirectedUrl()).isEqualTo("/some-context/oauth2/authorization/oidc");
  }

  @Test
  void escapesProviderDisplayNamesToPreventMarkupInjection() throws Exception {
    final var registration =
        ClientRegistration.withRegistrationId("oidc")
            .clientId("client")
            .clientName("<script>alert(1)</script>")
            .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
            .redirectUri("{baseUrl}/sso-callback")
            .authorizationUri("https://idp/authorize")
            .tokenUri("https://idp/token")
            .build();
    final var registrationTwo =
        ClientRegistration.withRegistrationId("oidc-secondary")
            .clientId("client-2")
            .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
            .redirectUri("{baseUrl}/sso-callback")
            .authorizationUri("https://idp2/authorize")
            .tokenUri("https://idp2/token")
            .build();
    final var filter =
        new CamundaLoginPickerFilter(
            new InMemoryClientRegistrationRepository(registration, registrationTwo), "/login");
    final var request = new MockHttpServletRequest("GET", "/login");
    final var response = new MockHttpServletResponse();

    filter.doFilter(request, response, filterChain);

    final var body = response.getContentAsString();
    assertThat(body)
        .as("a host-configured client name must never be written to the page unescaped")
        .doesNotContain("<script>alert(1)</script>")
        .contains("&lt;script&gt;");
  }

  @Test
  void fallsThroughWhenTheDefaultTemplatesAreMissing() throws Exception {
    final var filter =
        new CamundaLoginPickerFilter(registrations("oidc", "oidc-secondary"), "/login") {
          @Override
          Optional<PickerTemplates> defaultTemplates() {
            return Optional.empty();
          }
        };
    final var request = new MockHttpServletRequest("GET", "/login");
    final var response = new MockHttpServletResponse();

    filter.doFilter(request, response, filterChain);

    verify(filterChain).doFilter(request, response);
    assertThat(response.getContentAsString()).isEmpty();
  }

  @Test
  void rendersAHostOverrideEvenWhenTheDefaultTemplatesAreMissing() throws Exception {
    // A host brands the picker by overriding renderPickerHtml; its markup must not depend on
    // CSL's own templates being on the classpath.
    final var filter =
        new CamundaLoginPickerFilter(registrations("oidc", "oidc-secondary"), "/login") {
          @Override
          Optional<PickerTemplates> defaultTemplates() {
            return Optional.empty();
          }

          @Override
          protected String renderPickerHtml(final Map<String, String> links) {
            return "<p>host picker: " + String.join(",", links.keySet()) + "</p>";
          }
        };
    final var request = new MockHttpServletRequest("GET", "/login");
    final var response = new MockHttpServletResponse();

    filter.doFilter(request, response, filterChain);

    verify(filterChain, never()).doFilter(request, response);
    assertThat(response.getStatus()).isEqualTo(200);
    assertThat(response.getContentAsString())
        .startsWith("<p>host picker: ")
        .containsPattern("/oauth2/authorization/oidc[,<]")
        .contains("/oauth2/authorization/oidc-secondary");
  }

  @Test
  void rendersTwoProvidersExactlyAsTheGoldenPage() throws Exception {
    final var filter =
        new CamundaLoginPickerFilter(
            new InMemoryClientRegistrationRepository(
                named("oidc", "Camunda SSO"), named("partner", "Acme & <Partners>")),
            "/login");
    final var request = new MockHttpServletRequest("GET", "/cluster-1/login");
    request.setContextPath("/cluster-1");
    final var response = new MockHttpServletResponse();

    filter.doFilter(request, response, filterChain);

    // The golden page leaves the footer's year as {{year}} so the file doesn't change every year.
    final String expected =
        golden("login-picker-two-providers.golden.html")
            .replace("{{year}}", String.valueOf(Year.now().getValue()));
    assertThat(response.getContentAsString()).isEqualTo(expected);
  }

  private static String golden(final String resource) throws Exception {
    try (final InputStream golden =
        CamundaLoginPickerFilterTest.class.getResourceAsStream(resource)) {
      assertThat(golden).as("test resource %s", resource).isNotNull();
      return new String(golden.readAllBytes(), StandardCharsets.UTF_8);
    }
  }

  private static ClientRegistration named(final String id, final String name) {
    return ClientRegistration.withRegistrationId(id)
        .clientId(id + "-client")
        .clientName(name)
        .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
        .redirectUri("{baseUrl}/sso-callback")
        .authorizationUri("https://idp/" + id + "/authorize")
        .tokenUri("https://idp/" + id + "/token")
        .build();
  }

  private static ClientRegistrationRepository registrations(final String... registrationIds) {
    final var registrations =
        Arrays.stream(registrationIds).map(CamundaLoginPickerFilterTest::registration).toList();
    return new InMemoryClientRegistrationRepository(registrations);
  }

  private static ClientRegistration registration(final String id) {
    return ClientRegistration.withRegistrationId(id)
        .clientId(id + "-client")
        .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
        .redirectUri("{baseUrl}/sso-callback")
        .authorizationUri("https://idp/" + id + "/authorize")
        .tokenUri("https://idp/" + id + "/token")
        .build();
  }
}
