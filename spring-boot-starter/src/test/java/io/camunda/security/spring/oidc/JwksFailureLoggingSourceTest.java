/*
 * Copyright Camunda Services GmbH and/or licensed to Camunda Services GmbH under
 * one or more contributor license agreements. See the NOTICE file distributed
 * with this work for additional information regarding copyright ownership.
 * Licensed under the Camunda License 1.0. You may not use this file
 * except in compliance with the Camunda License 1.0.
 */
package io.camunda.security.spring.oidc;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.when;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.nimbusds.jose.KeySourceException;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKMatcher;
import com.nimbusds.jose.jwk.JWKSelector;
import com.nimbusds.jose.jwk.OctetSequenceKey;
import com.nimbusds.jose.jwk.source.JWKSetParseException;
import com.nimbusds.jose.jwk.source.JWKSetRetrievalException;
import com.nimbusds.jose.jwk.source.JWKSetUnavailableException;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import java.net.SocketTimeoutException;
import java.net.URI;
import java.text.ParseException;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.slf4j.LoggerFactory;

@ExtendWith(MockitoExtension.class)
final class JwksFailureLoggingSourceTest {

  private static final String JWK_SET_URI = "https://user:pw@idp.example.com/jwks?sig=secret";
  private static final JWKSelector SELECTOR = new JWKSelector(new JWKMatcher.Builder().build());

  @Mock private JWKSource<SecurityContext> delegate;
  private final LogRateLimiter warnings =
      new LogRateLimiter(LogRateLimiter.INTERVAL, LogRateLimiter.MAX_TRACKED_KEYS, () -> 0L);
  private JwksFailureLoggingSource<SecurityContext> source;
  private Logger logger;
  private ListAppender<ILoggingEvent> logs;

  @BeforeEach
  void setUp() throws Exception {
    source = new JwksFailureLoggingSource<>(delegate, URI.create(JWK_SET_URI).toURL(), warnings);
    logger = (Logger) LoggerFactory.getLogger(JwksFailureLoggingSource.class);
    logs = new ListAppender<>();
    logs.start();
    logger.addAppender(logs);
  }

  @AfterEach
  void tearDown() {
    logger.detachAppender(logs);
  }

  @Test
  void shouldReturnTheKeysOfTheDelegateWithoutLogging() throws Exception {
    // given
    final List<JWK> keys =
        new ArrayList<>(List.of(new OctetSequenceKey.Builder(new byte[32]).build()));
    when(delegate.get(any(), any())).thenReturn(keys);

    // when
    final var result = source.get(SELECTOR, null);

    // then
    assertThat(result).isSameAs(keys);
    assertThat(logs.list).isEmpty();
  }

  @Test
  void shouldNameTheRedactedEndpointWhenPrintedSoACompositeLogLineSaysWhichSourceFailed() {
    // given a source for an endpoint with user-info and a query secret

    // when
    final var printed = source.toString();

    // then
    assertThat(printed)
        .isEqualTo(UrlRedaction.redact(JWK_SET_URI))
        .doesNotContain("pw")
        .doesNotContain("secret");
  }

  @Test
  void shouldWarnOnceWithTheRedactedEndpointAndRethrowARetrievalFailure() throws Exception {
    // given
    final var failure =
        new JWKSetRetrievalException("Couldn't retrieve JWK set", new SocketTimeoutException());
    when(delegate.get(any(), any())).thenThrow(failure);

    // when the endpoint fails on two requests in a row
    final var first = catchThrowable(() -> source.get(SELECTOR, null));
    final var second = catchThrowable(() -> source.get(SELECTOR, null));

    // then both requests see the failure unchanged, and one WARN names the endpoint
    assertThat(first).isSameAs(failure);
    assertThat(second).isSameAs(failure);
    assertThat(logs.list)
        .singleElement()
        .satisfies(
            event -> {
              assertThat(event.getLevel()).isEqualTo(Level.WARN);
              assertThat(event.getFormattedMessage())
                  .contains("'" + UrlRedaction.redact(JWK_SET_URI) + "'")
                  .contains("could not be retrieved")
                  .doesNotContain("unparsable")
                  .contains("JWKSetRetrievalException <- SocketTimeoutException")
                  .doesNotContain("pw@")
                  .doesNotContain("secret");
              assertThat(event.getThrowableProxy()).isNull();
            });
  }

  @Test
  void shouldWarnForEachEndpointThatDiffersOnlyInItsQuery() throws Exception {
    // given two endpoints that redact to the same text, and share one rate limiter
    final var failure =
        new JWKSetRetrievalException("Couldn't retrieve JWK set", new SocketTimeoutException());
    when(delegate.get(any(), any())).thenThrow(failure);
    final var realmA =
        new JwksFailureLoggingSource<>(
            delegate, URI.create("https://idp.example.com/jwks?realm=a").toURL(), warnings);
    final var realmB =
        new JwksFailureLoggingSource<>(
            delegate, URI.create("https://idp.example.com/jwks?realm=b").toURL(), warnings);

    // when both endpoints fail
    catchThrowable(() -> realmA.get(SELECTOR, null));
    catchThrowable(() -> realmB.get(SELECTOR, null));

    // then each endpoint gets its own WARN, and neither shows its query
    assertThat(logs.list)
        .hasSize(2)
        .allSatisfy(
            event -> {
              assertThat(event.getLevel()).isEqualTo(Level.WARN);
              assertThat(event.getFormattedMessage()).doesNotContain("realm=");
            });
  }

  @Test
  void shouldWarnAgainWhenTheEndpointChangesFromUnreachableToUnparsable() throws Exception {
    // given an endpoint that first cannot be reached, and then answers an unparsable set, within
    // one interval of the rate limit
    when(delegate.get(any(), any()))
        .thenThrow(
            new JWKSetRetrievalException("Couldn't retrieve JWK set", new SocketTimeoutException()))
        .thenThrow(
            new JWKSetParseException("Unable to parse JWK set", new ParseException("bad", 0)));

    // when
    catchThrowable(() -> source.get(SELECTOR, null));
    catchThrowable(() -> source.get(SELECTOR, null));

    // then each kind of failure gets its own WARN
    assertThat(logs.list)
        .extracting(ILoggingEvent::getFormattedMessage)
        .satisfiesExactly(
            first -> assertThat(first).contains("could not be retrieved"),
            second -> assertThat(second).contains("returned an unparsable JWK Set"));
  }

  @Test
  void shouldWarnAndRethrowWhenTheWaitForACacheRefreshRunsOut() throws Exception {
    // given the failure Nimbus throws, as no subclass, to a request that waited for a refresh
    final var failure =
        new JWKSetUnavailableException(
            "Timeout while waiting for cache refresh (15000 ms exceeded)");
    when(delegate.get(any(), any())).thenThrow(failure);

    // when
    final var thrown = catchThrowable(() -> source.get(SELECTOR, null));

    // then
    assertThat(thrown).isSameAs(failure);
    assertThat(logs.list)
        .singleElement()
        .satisfies(
            event -> {
              assertThat(event.getLevel()).isEqualTo(Level.WARN);
              assertThat(event.getFormattedMessage()).contains("JWKSetUnavailableException");
            });
  }

  @Test
  void shouldWarnOnceAndRethrowAnUnparsableJwkSet() throws Exception {
    // given
    final var failure =
        new JWKSetParseException("Unable to parse JWK set", new ParseException("bad", 0));
    when(delegate.get(any(), any())).thenThrow(failure);

    // when the endpoint answers with an unparsable set on two requests in a row
    final var first = catchThrowable(() -> source.get(SELECTOR, null));
    final var second = catchThrowable(() -> source.get(SELECTOR, null));

    // then both requests see the failure unchanged, and one WARN names the endpoint
    assertThat(first).isSameAs(failure);
    assertThat(second).isSameAs(failure);
    assertThat(logs.list)
        .singleElement()
        .satisfies(
            event -> {
              assertThat(event.getLevel()).isEqualTo(Level.WARN);
              assertThat(event.getFormattedMessage())
                  .contains("'" + UrlRedaction.redact(JWK_SET_URI) + "'")
                  .contains("returned an unparsable JWK Set")
                  .contains("JWKSetParseException <- ParseException");
              assertThat(event.getThrowableProxy()).isNull();
            });
  }

  @Test
  void shouldRethrowAKeySourceFailureThatIsNotARetrievalFailureWithoutLogging() throws Exception {
    // given
    final var failure = new KeySourceException("no key source");
    when(delegate.get(any(), any())).thenThrow(failure);

    // when
    final var thrown = catchThrowable(() -> source.get(SELECTOR, null));

    // then
    assertThat(thrown).isSameAs(failure);
    assertThat(logs.list).isEmpty();
  }
}
