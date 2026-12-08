/*
 * Copyright Camunda Services GmbH and/or licensed to Camunda Services GmbH under
 * one or more contributor license agreements. See the NOTICE file distributed
 * with this work for additional information regarding copyright ownership.
 * Licensed under the Camunda License 1.0. You may not use this file
 * except in compliance with the Camunda License 1.0.
 */
package io.camunda.security.spring.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.awaitility.Awaitility.await;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.camunda.security.core.port.out.SecurityPathPort;
import io.camunda.security.spring.CamundaSecurityConfiguration;
import io.camunda.security.spring.handler.AuthFailureHandlerConfiguration;
import io.camunda.security.spring.handler.LoggingAuthenticationFailureHandler;
import io.camunda.security.spring.oidc.DeferredOidcResolution;
import io.camunda.security.spring.oidc.JWSKeySelectorFactory;
import io.camunda.security.spring.oidc.OidcBeansConfiguration;
import io.camunda.security.spring.oidc.OidcTestServer;
import io.camunda.security.spring.oidc.OidcWebappClientBeansConfiguration;
import io.camunda.security.spring.oidc.ScopedOidcInfrastructureConfiguration;
import io.camunda.security.spring.oidc.UrlRedaction;
import io.camunda.security.spring.testsupport.StubSecurityPaths;
import io.camunda.security.spring.testsupport.TimedJWSKeySelectorFactory;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpHeaders;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.web.FilterChainProxy;
import org.springframework.security.web.SecurityFilterChain;

/**
 * A bearer token that arrives while the identity provider is unreachable gets a 503 from the API
 * chain, not an unhandled exception. The next request retries the provider.
 */
class OidcApiUnreachableIssuerTest {

  private static final String API_CHAIN_BEAN = "oidcApiSecurityFilterChain";
  private static final String JWKS_FAILURE_LOGGER =
      "io.camunda.security.spring.oidc.JwksFailureLoggingSource";

  private OidcTestServer server;
  private OidcTestServer otherServer;
  private Logger handlerLogger;
  private Logger resolutionLogger;
  private ListAppender<ILoggingEvent> logs;

  @BeforeEach
  void attachAppender() {
    handlerLogger = (Logger) LoggerFactory.getLogger(LoggingAuthenticationFailureHandler.class);
    resolutionLogger = (Logger) LoggerFactory.getLogger(DeferredOidcResolution.class);
    logs = new ListAppender<>();
    logs.start();
    handlerLogger.addAppender(logs);
    resolutionLogger.addAppender(logs);
  }

  @AfterEach
  void cleanUp() {
    handlerLogger.detachAppender(logs);
    resolutionLogger.detachAppender(logs);
    if (server != null) {
      server.stop();
    }
    if (otherServer != null) {
      otherServer.stop();
    }
  }

  @Test
  void shouldAnswer503WithoutLeakingAnExceptionWhileTheIssuerIsUnreachable() throws Exception {
    // given an issuer that does not answer discovery
    server = OidcTestServer.startRsa("key");
    server.failNextDiscoveryRequests(1);

    runner(server.issuerUri())
        .run(
            ctx -> {
              final var proxy = proxyOf(ctx.getBean(API_CHAIN_BEAN, SecurityFilterChain.class));
              final var response = new MockHttpServletResponse();

              // when a request carries a bearer token
              proxy.doFilter(
                  bearerRequest(server.sign(server.issuerUri())), response, new MockFilterChain());

              // then the chain answers 503 and no exception escapes it
              assertIdentityProviderUnavailable(response);
            });
  }

  @Test
  void shouldReportTheOutageOnceAtWarnWhileTheIssuerIsUnreachable() throws Exception {
    // given an issuer that does not answer discovery
    server = OidcTestServer.startRsa("key");
    server.failNextDiscoveryRequests(1);

    runner(server.issuerUri())
        .run(
            ctx -> {
              final var proxy = proxyOf(ctx.getBean(API_CHAIN_BEAN, SecurityFilterChain.class));

              // when a request carries a bearer token
              proxy.doFilter(
                  bearerRequest(server.sign(server.issuerUri())),
                  new MockHttpServletResponse(),
                  new MockFilterChain());

              // then the rate-limited resolution log is the one WARN, and the handler adds none
              final var warnings =
                  logs.list.stream().filter(event -> event.getLevel() == Level.WARN).toList();
              assertThat(warnings).hasSize(1);
              assertThat(warnings.get(0).getLoggerName())
                  .isEqualTo(DeferredOidcResolution.class.getName());
            });
  }

  @Test
  void shouldAnswer503WithoutLeakingAnExceptionWhenOneOfSeveralIssuersIsUnreachable()
      throws Exception {
    // given two providers, one of which does not answer discovery
    server = OidcTestServer.startRsa("key");
    otherServer = OidcTestServer.startRsa("other-key");
    server.failNextDiscoveryRequests(1);

    multiProviderRunner(server.issuerUri(), otherServer.issuerUri())
        .run(
            ctx -> {
              final var proxy = proxyOf(ctx.getBean(API_CHAIN_BEAN, SecurityFilterChain.class));
              final var unavailable = new MockHttpServletResponse();

              // when a token of the unreachable provider arrives
              proxy.doFilter(
                  bearerRequest(server.sign(server.issuerUri())),
                  unavailable,
                  new MockFilterChain());

              // then the chain answers 503 and no exception escapes it
              assertThat(unavailable.getStatus()).isEqualTo(503);
              assertThat(unavailable.getErrorMessage())
                  .isEqualTo("Identity provider is unavailable");

              // when the provider answers and the same request arrives again
              final var retried = new MockHttpServletResponse();
              proxy.doFilter(
                  bearerRequest(server.sign(server.issuerUri())), retried, new MockFilterChain());

              // then discovery ran again and the request no longer fails as unavailable
              assertThat(retried.getStatus()).isEqualTo(200);
            });
  }

  @Test
  void shouldRetryDiscoveryOnTheNextRequestOnceTheIssuerAnswers() throws Exception {
    // given a first request that failed because the issuer did not answer
    server = OidcTestServer.startRsa("key");
    server.failNextDiscoveryRequests(1);

    runner(server.issuerUri())
        .run(
            ctx -> {
              final var proxy = proxyOf(ctx.getBean(API_CHAIN_BEAN, SecurityFilterChain.class));
              final var failed = new MockHttpServletResponse();
              proxy.doFilter(
                  bearerRequest(server.sign(server.issuerUri())), failed, new MockFilterChain());
              assertThat(failed.getStatus()).isEqualTo(503);

              // when the issuer answers and the same request arrives again
              final var retried = new MockHttpServletResponse();
              proxy.doFilter(
                  bearerRequest(server.sign(server.issuerUri())), retried, new MockFilterChain());

              // then discovery ran again and the request no longer fails as unavailable
              assertThat(server.discoveryRequestCount()).isGreaterThan(1);
              assertThat(retried.getStatus()).isEqualTo(200);
            });
  }

  @Test
  void shouldAnswer503WithRetryAfterWhileTheJwksEndpointFailsAndKeepTheEndpointOutOfTheResponse()
      throws Exception {
    // given an issuer whose discovery works, but whose JWKS endpoint answers with an error
    server = OidcTestServer.startRsa("key");
    server.failJwksRequests();

    runner(server.issuerUri())
        .run(
            ctx -> {
              final var proxy = proxyOf(ctx.getBean(API_CHAIN_BEAN, SecurityFilterChain.class));
              final var response = new MockHttpServletResponse();

              // when a request carries a validly signed bearer token
              proxy.doFilter(
                  bearerRequest(server.sign(server.issuerUri())), response, new MockFilterChain());

              // then the chain answers 503 with Retry-After, not 401 or 500, and the error message
              // is the fixed text, so it cannot name the endpoint
              assertIdentityProviderUnavailable(response);
            });
  }

  @Test
  void shouldAnswer503WithRetryAfterWhenTheJwksEndpointNeverAnswersWithinTheReadTimeout()
      throws Exception {
    // given an issuer whose discovery works, but whose JWKS endpoint accepts the request and never
    // answers, and a JWKS read timeout short enough for the test
    server = OidcTestServer.startRsa("key");
    server.hangJwksRequests();

    runner(server.issuerUri())
        .withUserConfiguration(ShortJwksTimeouts.class)
        .run(
            ctx -> {
              final var proxy = proxyOf(ctx.getBean(API_CHAIN_BEAN, SecurityFilterChain.class));
              final var response = new MockHttpServletResponse();

              // when a request carries a validly signed bearer token and the fetch times out
              proxy.doFilter(
                  bearerRequest(server.sign(server.issuerUri())), response, new MockFilterChain());

              // then the chain answers 503 with Retry-After, not 401 or 500
              assertIdentityProviderUnavailable(response);
            });
  }

  @Test
  void shouldAnswer503WithRetryAfterWhenARequestTimesOutWaitingForTheCacheRefreshOfAnother()
      throws Exception {
    // given a JWKS endpoint that never answers, and a cache refresh timeout far below the read
    // timeout, so a second request gives up waiting for the refresh long before the first one
    // gives up reading
    server = OidcTestServer.startRsa("key");
    server.hangJwksRequests();

    runner(server.issuerUri())
        .withUserConfiguration(ContendedJwksFetch.class)
        .run(
            ctx -> {
              final var proxy = proxyOf(ctx.getBean(API_CHAIN_BEAN, SecurityFilterChain.class));
              final var firstResponse = new MockHttpServletResponse();
              final var first =
                  CompletableFuture.runAsync(
                      () -> {
                        try {
                          proxy.doFilter(
                              bearerRequest(server.sign(server.issuerUri())),
                              firstResponse,
                              new MockFilterChain());
                        } catch (final Exception e) {
                          throw new IllegalStateException(e);
                        }
                      });

              // when a first request is fetching the keys, and a second one arrives meanwhile
              await().atMost(Duration.ofSeconds(5)).until(() -> server.jwksRequestCount() >= 1);
              final var secondResponse = new MockHttpServletResponse();
              final var start = System.nanoTime();
              proxy.doFilter(
                  bearerRequest(server.sign(server.issuerUri())),
                  secondResponse,
                  new MockFilterChain());
              final var elapsed = Duration.ofNanos(System.nanoTime() - start);

              // then the second request got 503 with Retry-After while the first was still
              // reading, so its failure was the wait for the cache refresh and not a read timeout
              assertThat(first).isNotDone();
              assertThat(elapsed).isLessThan(Duration.ofSeconds(10));
              assertIdentityProviderUnavailable(secondResponse);

              // and once the server drops the hung fetch, the first request ends as 503 too,
              // without the test waiting out its read timeout
              server.stop();
              first.get(10, TimeUnit.SECONDS);
              assertIdentityProviderUnavailable(firstResponse);
            });
  }

  @ParameterizedTest
  @ValueSource(strings = {"key", "unknown-key"})
  void shouldKeepAnswering401ForATokenTheIssuerDoesNotVouchFor(final String kidOfTheToken)
      throws Exception {
    // given an issuer that serves its keys under the kid "key", and a token signed by another key
    // pair. With the kid "key" the signature does not verify, with another kid no key matches
    server = OidcTestServer.startRsa("key");
    otherServer = OidcTestServer.startRsa(kidOfTheToken);

    runner(server.issuerUri())
        .run(
            ctx -> {
              final var proxy = proxyOf(ctx.getBean(API_CHAIN_BEAN, SecurityFilterChain.class));
              final var response = new MockHttpServletResponse();

              // when the token arrives
              proxy.doFilter(
                  bearerRequest(otherServer.sign(server.issuerUri())),
                  response,
                  new MockFilterChain());

              // then it is refused as a bad credential, not reported as an outage
              assertThat(response.getStatus()).isEqualTo(401);
              assertThat(response.getHeader(HttpHeaders.RETRY_AFTER)).isNull();
            });
  }

  @Test
  void shouldAnswer503AndWarnOnceWhenTheJwksEndpointRefusesTheConnection() throws Exception {
    // given an issuer whose keys a first request caches for a short time, and a JWKS endpoint that
    // is gone afterwards, so that the next fetch is refused
    server = OidcTestServer.startRsa("key");
    final var keysLogger = (Logger) LoggerFactory.getLogger(JWKS_FAILURE_LOGGER);
    final var keysLogs = new ListAppender<ILoggingEvent>();
    keysLogs.start();
    keysLogger.addAppender(keysLogs);

    try {
      runner(server.issuerUri())
          .withUserConfiguration(ExpiringJwksCache.class)
          .run(
              ctx -> {
                final var proxy = proxyOf(ctx.getBean(API_CHAIN_BEAN, SecurityFilterChain.class));
                final var warm = new MockHttpServletResponse();
                proxy.doFilter(
                    bearerRequest(server.sign(server.issuerUri())), warm, new MockFilterChain());
                assertThat(warm.getStatus()).isEqualTo(200);
                server.stop();

                // when requests keep arriving until the cached keys have expired
                final var refused = new AtomicReference<MockHttpServletResponse>();
                await()
                    .atMost(Duration.ofSeconds(10))
                    .untilAsserted(
                        () -> {
                          final var response = new MockHttpServletResponse();
                          proxy.doFilter(
                              bearerRequest(server.sign(server.issuerUri())),
                              response,
                              new MockFilterChain());
                          assertThat(response.getStatus()).isEqualTo(503);
                          refused.set(response);
                        });

                // then the answer is 503 with Retry-After, and one WARN names the endpoint and the
                // refused connection, without a stack trace
                assertIdentityProviderUnavailable(refused.get());
                final var warnings =
                    keysLogs.list.stream().filter(event -> event.getLevel() == Level.WARN).toList();
                assertThat(warnings).hasSize(1);
                assertThat(warnings.get(0).getFormattedMessage())
                    .contains(UrlRedaction.redact(server.jwksUri()))
                    .contains("ConnectException");
                assertThat(warnings.get(0).getThrowableProxy()).isNull();
              });
    } finally {
      keysLogger.detachAppender(keysLogs);
    }
  }

  @Test
  void shouldAnswer500AndWarnOnceWhenTheJwksEndpointReturnsAnHtmlPage() throws Exception {
    // given a JWKS endpoint that answers an HTML page with 200, like a proxy error page
    server = OidcTestServer.startRsa("key");
    server.serveHtmlForJwks();
    final var rootLogger = (Logger) LoggerFactory.getLogger(Logger.ROOT_LOGGER_NAME);
    final var allLogs = new ListAppender<ILoggingEvent>();

    runner(server.issuerUri())
        .run(
            ctx -> {
              final var proxy = proxyOf(ctx.getBean(API_CHAIN_BEAN, SecurityFilterChain.class));
              allLogs.start();
              rootLogger.addAppender(allLogs);
              try {
                // when several requests arrive
                for (int i = 0; i < 3; i++) {
                  final var response = new MockHttpServletResponse();
                  proxy.doFilter(
                      bearerRequest(server.sign(server.issuerUri())),
                      response,
                      new MockFilterChain());

                  // then each is a server error that a client is not told to retry
                  assertThat(response.getStatus()).isEqualTo(500);
                  assertThat(response.getHeader(HttpHeaders.RETRY_AFTER)).isNull();
                }
              } finally {
                rootLogger.detachAppender(allLogs);
              }

              // and one WARN in total names the endpoint, without a stack trace
              final var warnings =
                  allLogs.list.stream().filter(event -> event.getLevel() == Level.WARN).toList();
              assertThat(warnings).hasSize(1);
              assertThat(warnings.get(0).getFormattedMessage())
                  .contains(UrlRedaction.redact(server.jwksUri()))
                  .contains("unparsable");
              assertThat(warnings.get(0).getThrowableProxy()).isNull();
            });
  }

  private static void assertIdentityProviderUnavailable(final MockHttpServletResponse response) {
    assertThat(response.getStatus()).isEqualTo(503);
    assertThat(response.getHeader(HttpHeaders.RETRY_AFTER)).isEqualTo("5");
    assertThat(response.getHeader(HttpHeaders.WWW_AUTHENTICATE)).isNull();
    assertThat(response.getErrorMessage()).isEqualTo("Identity provider is unavailable");
  }

  private static MockHttpServletRequest bearerRequest(final String token) {
    final var request = new MockHttpServletRequest("GET", "/api/anything");
    request.addHeader(HttpHeaders.AUTHORIZATION, "Bearer " + token);
    return request;
  }

  private static FilterChainProxy proxyOf(final SecurityFilterChain chain) {
    return new FilterChainProxy(List.of(chain));
  }

  private static WebApplicationContextRunner runner(final String issuerUri) {
    return baseRunner()
        .withPropertyValues(
            "camunda.security.authentication.oidc.client-id=test-client",
            "camunda.security.authentication.oidc.client-secret=secret",
            "camunda.security.authentication.oidc.redirect-uri=http://localhost/sso-callback",
            "camunda.security.authentication.oidc.issuer-uri=" + issuerUri);
  }

  private static WebApplicationContextRunner multiProviderRunner(
      final String firstIssuerUri, final String secondIssuerUri) {
    return baseRunner()
        .withPropertyValues(
            "camunda.security.authentication.providers.oidc.first.client-id=first-client",
            "camunda.security.authentication.providers.oidc.first.client-secret=secret",
            "camunda.security.authentication.providers.oidc.first.redirect-uri=http://localhost/sso-callback",
            "camunda.security.authentication.providers.oidc.first.issuer-uri=" + firstIssuerUri,
            "camunda.security.authentication.providers.oidc.second.client-id=second-client",
            "camunda.security.authentication.providers.oidc.second.client-secret=secret",
            "camunda.security.authentication.providers.oidc.second.redirect-uri=http://localhost/sso-callback",
            "camunda.security.authentication.providers.oidc.second.issuer-uri=" + secondIssuerUri);
  }

  private static WebApplicationContextRunner baseRunner() {
    return new WebApplicationContextRunner()
        .withUserConfiguration(ObjectMapperConfig.class, StubPaths.class)
        .withConfiguration(
            AutoConfigurations.of(
                CamundaSecurityConfiguration.class,
                BaseSecurityConfiguration.class,
                OidcApiSecurityConfiguration.class,
                AuthFailureHandlerConfiguration.class,
                OidcBeansConfiguration.class,
                OidcWebappClientBeansConfiguration.class,
                ScopedOidcInfrastructureConfiguration.class))
        .withPropertyValues("camunda.security.authentication.method=oidc");
  }

  @Configuration
  static class ObjectMapperConfig {

    @Bean
    ObjectMapper objectMapper() {
      return new ObjectMapper();
    }
  }

  /** A JWKS read timeout short enough for a test that lets the fetch hang. */
  @Configuration
  static class ShortJwksTimeouts {

    @Bean
    JWSKeySelectorFactory jwsKeySelectorFactory() {
      return new TimedJWSKeySelectorFactory(60_000L, 5_000L, 1_000L, 300);
    }
  }

  /**
   * A cache refresh timeout far below the read timeout, so a request that waits for the refresh of
   * another gives up long before that one gives up reading.
   */
  @Configuration
  static class ContendedJwksFetch {

    @Bean
    JWSKeySelectorFactory jwsKeySelectorFactory() {
      return new TimedJWSKeySelectorFactory(60_000L, 200L, 1_000L, 30_000);
    }
  }

  /** Cached keys that expire within a second, and bounded HTTP timeouts. */
  @Configuration
  static class ExpiringJwksCache {

    @Bean
    JWSKeySelectorFactory jwsKeySelectorFactory() {
      return new TimedJWSKeySelectorFactory(500L, 300L, 100L, 300);
    }
  }

  @Configuration
  static class StubPaths {

    @Bean
    SecurityPathPort securityPathPort() {
      return StubSecurityPaths.builder().apiPaths("/api/**").build();
    }
  }
}
