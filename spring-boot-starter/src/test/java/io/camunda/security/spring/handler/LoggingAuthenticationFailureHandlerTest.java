/*
 * Copyright Camunda Services GmbH and/or licensed to Camunda Services GmbH under
 * one or more contributor license agreements. See the NOTICE file distributed
 * with this work for additional information regarding copyright ownership.
 * Licensed under the Camunda License 1.0. You may not use this file
 * except in compliance with the Camunda License 1.0.
 */
package io.camunda.security.spring.handler;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;
import static org.mockito.Mockito.verifyNoInteractions;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.nimbusds.jose.jwk.source.JWKSetParseException;
import com.nimbusds.jose.jwk.source.JWKSetRetrievalException;
import io.camunda.security.spring.oidc.DeferredJwtDecoder;
import io.camunda.security.spring.oidc.IdentityProviderUnavailableException;
import jakarta.servlet.RequestDispatcher;
import java.net.ConnectException;
import java.net.SocketTimeoutException;
import java.text.ParseException;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.slf4j.LoggerFactory;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.authentication.AuthenticationServiceException;
import org.springframework.security.oauth2.jwt.JwtException;
import org.springframework.security.web.authentication.AuthenticationFailureHandler;
import org.springframework.web.client.ResourceAccessException;

/**
 * Covers how the failure handler answers a decoder that reports an unavailable identity provider,
 * and what it writes to the log for it.
 */
@ExtendWith(MockitoExtension.class)
class LoggingAuthenticationFailureHandlerTest {

  @Mock private AuthenticationFailureHandler delegate;
  @InjectMocks private LoggingAuthenticationFailureHandler handler;
  private Logger handlerLogger;
  private Level originalLevel;
  private ListAppender<ILoggingEvent> logs;

  @BeforeEach
  void attachAppender() {
    handlerLogger = (Logger) LoggerFactory.getLogger(LoggingAuthenticationFailureHandler.class);
    originalLevel = handlerLogger.getLevel();
    handlerLogger.setLevel(Level.DEBUG);
    logs = new ListAppender<>();
    logs.start();
    handlerLogger.addAppender(logs);
  }

  @AfterEach
  void detachAppender() {
    handlerLogger.detachAppender(logs);
    handlerLogger.setLevel(originalLevel);
  }

  @Test
  void shouldAnswer503AndKeepTheTextOfTheFailureOutOfTheLog() throws Exception {
    // given a decoder that fails with a message that quotes an endpoint with credentials, wrapped
    // by Spring Security into an AuthenticationServiceException as the bearer filter hands it over
    final var decoder =
        new DeferredJwtDecoder(
            () -> {
              throw new ResourceAccessException(
                  "GET https://user:s3cret@idp.example.com/discovery",
                  new ConnectException("refused"));
            });
    final var unavailable = catchThrowable(() -> decoder.decode("token"));
    assertThat(unavailable).isInstanceOf(IdentityProviderUnavailableException.class);
    final var failure = new AuthenticationServiceException(unavailable.getMessage(), unavailable);
    final var response = new MockHttpServletResponse();

    // when the handler answers the failure
    handler.onAuthenticationFailure(new MockHttpServletRequest(), response, failure);

    // then the status is 503, and no log line of the handler holds the text of the failure
    assertThat(response.getStatus()).isEqualTo(503);
    assertThat(logs.list).isNotEmpty();
    assertThat(logs.list)
        .allSatisfy(
            event -> {
              assertThat(event.getFormattedMessage()).doesNotContain("s3cret");
              assertThat(event.getThrowableProxy()).isNull();
            });
  }

  @Test
  void shouldAnswer503WithRetryAfterWhenTheJwkSetCannotBeRetrieved() throws Exception {
    // given the failure the decoder reports for a JWK Set fetch that timed out, with a cause whose
    // message quotes the endpoint with credentials
    final var cause =
        new JWKSetRetrievalException(
            "GET https://user:s3cret@idp.example.com/jwks failed",
            new SocketTimeoutException("Read timed out"));
    final var unavailable =
        new IdentityProviderUnavailableException(
            "The JWK Set of the identity provider cannot be retrieved", cause);
    final var failure = new AuthenticationServiceException(unavailable.getMessage(), unavailable);
    final var response = new MockHttpServletResponse();

    // when the handler answers the failure
    handler.onAuthenticationFailure(new MockHttpServletRequest(), response, failure);

    // then it is a 503 that a client may retry, with a message that names no endpoint, and no log
    // line of the handler holds the text of the cause
    assertThat(response.getStatus()).isEqualTo(503);
    assertThat(response.getHeader("Retry-After")).isEqualTo("5");
    assertThat(response.getErrorMessage()).isEqualTo("Identity provider is unavailable");
    assertThat(logs.list).isNotEmpty();
    assertThat(logs.list)
        .allSatisfy(
            event -> {
              assertThat(event.getFormattedMessage()).doesNotContain("s3cret");
              assertThat(event.getThrowableProxy()).isNull();
            });
  }

  @Test
  void shouldKeepAnswering500ForOtherTechnicalFailures() throws Exception {
    // given a technical failure that is not an unavailable identity provider
    final var failure =
        new AuthenticationServiceException("broken", new IllegalStateException("broken"));
    final var response = new MockHttpServletResponse();

    // when the handler answers the failure
    handler.onAuthenticationFailure(new MockHttpServletRequest(), response, failure);

    // then the answer stays a server error that a client is not told to retry, and the failure is
    // logged at WARN
    assertThat(response.getStatus()).isEqualTo(500);
    assertThat(response.getHeader("Retry-After")).isNull();
    assertThat(logs.list).anyMatch(event -> event.getLevel() == Level.WARN);
    verifyNoInteractions(delegate);
  }

  @Test
  void shouldAnswer500AndLogOnlyAtDebugWhenTheJwkSetCannotBeParsed() throws Exception {
    // given the failure Spring Security hands over for a JWK Set that cannot be parsed, which the
    // JWK Set source has already reported at WARN
    final var unparsable =
        new JWKSetParseException("Unable to parse JWK set", new ParseException("<html>", 0));
    final var decoderFailure = new JwtException("An error occurred", unparsable);
    final var failure = new AuthenticationServiceException("An error occurred", decoderFailure);
    final var request = new MockHttpServletRequest();
    final var response = new MockHttpServletResponse();

    // when the handler answers the failure
    handler.onAuthenticationFailure(request, response, failure);

    // then the answer stays a server error that a client is not told to retry, and the handler
    // logs it at DEBUG only, without a stack trace
    assertThat(response.getStatus()).isEqualTo(500);
    assertThat(response.getHeader("Retry-After")).isNull();
    assertThat(request.getAttribute(RequestDispatcher.ERROR_EXCEPTION)).isSameAs(failure);
    assertThat(logs.list)
        .singleElement()
        .satisfies(
            event -> {
              assertThat(event.getLevel()).isEqualTo(Level.DEBUG);
              assertThat(event.getFormattedMessage()).contains("JWKSetParseException");
              assertThat(event.getThrowableProxy()).isNull();
            });
    verifyNoInteractions(delegate);
  }
}
