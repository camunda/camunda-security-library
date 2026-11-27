/*
 * Copyright Camunda Services GmbH and/or licensed to Camunda Services GmbH under
 * one or more contributor license agreements. See the NOTICE file distributed
 * with this work for additional information regarding copyright ownership.
 * Licensed under the Camunda License 1.0. You may not use this file
 * except in compliance with the Camunda License 1.0.
 */
package io.camunda.security.spring.session;

import static io.camunda.security.spring.context.holder.HttpSessionBasedAuthenticationHolder.CAMUNDA_AUTHENTICATION_SESSION_HOLDER_KEY;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.camunda.security.api.model.CamundaAuthentication;
import io.camunda.security.api.model.session.PersistentSession;
import io.camunda.security.spring.session.WebSessionMapper.SpringBasedWebSessionAttributeConverter;
import java.io.Serializable;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.core.convert.support.GenericConversionService;

public class WebSessionMapperTest {

  private WebSessionMapper webSessionMapper;
  private WebSessionAttributeConverter webSessionAttributeConverter;

  @BeforeEach
  void setUp() {
    final var conversionService = new GenericConversionService();
    webSessionAttributeConverter = new SpringBasedWebSessionAttributeConverter(conversionService);
    webSessionMapper = new WebSessionMapper(webSessionAttributeConverter);
  }

  @Test
  void springBasedConverterRejectsAnAttributeThatDeserializesToNull() {
    // given
    final var conversionService = new GenericConversionService();
    final var converter = new SpringBasedWebSessionAttributeConverter(conversionService);
    conversionService.addConverter(byte[].class, Object.class, bytes -> null);

    // when / then
    assertThatThrownBy(() -> converter.deserialize(new byte[] {1}))
        .isInstanceOf(IllegalStateException.class)
        .hasMessage("The session attribute deserialized to null");
  }

  @Test
  void springBasedConverterRejectsAnAttributeThatSerializesToNull() {
    // given
    final var conversionService = new GenericConversionService();
    final var converter = new SpringBasedWebSessionAttributeConverter(conversionService);
    conversionService.addConverter(Object.class, byte[].class, value -> null);

    // when / then
    assertThatThrownBy(() -> converter.serialize("foo"))
        .isInstanceOf(IllegalStateException.class)
        .hasMessage("The session attribute serialized to null");
  }

  @Test
  void toPersistentSessionWithCamundaAuthentication() {
    // given
    final CamundaAuthentication authentication = CamundaAuthentication.of(a -> a.user("foo"));

    final WebSession webSession = new WebSession("sessionId");
    webSession.setAttribute(CAMUNDA_AUTHENTICATION_SESSION_HOLDER_KEY, authentication);

    // when
    final var persistentSession = webSessionMapper.toPersistentSession(webSession);

    assertThat(persistentSession).isNotNull();
    assertThat(persistentSession.id()).isEqualTo("sessionId");
    assertThat(persistentSession.attributes()).hasSize(1);
    assertThat(persistentSession.attributes().get(CAMUNDA_AUTHENTICATION_SESSION_HOLDER_KEY))
        .isEqualTo(webSessionAttributeConverter.serialize(authentication));
  }

  @Test
  void toPersistentSession() {
    // given
    final var now = Instant.now();
    final var maxInactiveInterval = Duration.ofSeconds(1800);
    final var testAttribute = new TestAttribute("foo", "bar");

    final WebSession webSession = new WebSession("sessionId");
    webSession.setCreationTime(now);
    webSession.setLastAccessedTime(now);
    webSession.setMaxInactiveInterval(maxInactiveInterval);
    webSession.setAttribute("attribute1", "value1");
    webSession.setAttribute("attribute2", testAttribute);

    // when
    final var persistentSession = webSessionMapper.toPersistentSession(webSession);

    assertThat(persistentSession).isNotNull();
    assertThat(persistentSession.id()).isEqualTo("sessionId");
    assertThat(persistentSession.creationTime()).isEqualTo(now.toEpochMilli());
    assertThat(persistentSession.lastAccessedTime()).isEqualTo(now.toEpochMilli());
    assertThat(persistentSession.maxInactiveIntervalInSeconds())
        .isEqualTo(maxInactiveInterval.getSeconds());
    assertThat(persistentSession.attributes()).hasSize(2);
    assertThat(persistentSession.attributes().get("attribute1"))
        .isEqualTo(webSessionAttributeConverter.serialize("value1"));
    assertThat(persistentSession.attributes().get("attribute2"))
        .isEqualTo(webSessionAttributeConverter.serialize(testAttribute));
  }

  @Test
  void fromPersistentSession() {
    // given
    final var now = Instant.now();
    final var maxInactiveInterval = Duration.ofSeconds(1800);
    final var testAttribute = new TestAttribute("foo", "bar");

    final var persistentSession =
        new PersistentSession(
            "sessionId",
            now.toEpochMilli(),
            now.toEpochMilli(),
            maxInactiveInterval.toSeconds(),
            Map.of(
                "attribute1",
                webSessionAttributeConverter.serialize("value1"),
                "attribute2",
                webSessionAttributeConverter.serialize(testAttribute)));

    // when
    final var webSession = webSessionMapper.fromPersistentSession(persistentSession);

    assertThat(webSession).isNotNull();
    assertThat(webSession.getId()).isEqualTo("sessionId");
    assertThat(webSession.getCreationTime().toEpochMilli()).isEqualTo(now.toEpochMilli());
    assertThat(webSession.getLastAccessedTime().toEpochMilli()).isEqualTo(now.toEpochMilli());
    assertThat(webSession.getMaxInactiveInterval()).isEqualTo(maxInactiveInterval);
    assertThat(webSession.getAttributeNames()).hasSize(2);
    assertThat((String) webSession.getAttribute("attribute1")).isEqualTo("value1");
    assertThat((TestAttribute) webSession.getAttribute("attribute2")).isEqualTo(testAttribute);
  }

  @Test
  void fromPersistentSessionWithCamundaAuthentication() {
    // given
    final var now = Instant.now();
    final var maxInactiveInterval = Duration.ofSeconds(1800);
    final CamundaAuthentication authentication = CamundaAuthentication.of(a -> a.user("foo"));

    final var persistentSession =
        new PersistentSession(
            "sessionId",
            now.toEpochMilli(),
            now.toEpochMilli(),
            maxInactiveInterval.toSeconds(),
            Map.of(
                CAMUNDA_AUTHENTICATION_SESSION_HOLDER_KEY,
                webSessionAttributeConverter.serialize(authentication)));

    // when
    final var webSession = webSessionMapper.fromPersistentSession(persistentSession);

    assertThat(webSession).isNotNull();
    assertThat(webSession.getId()).isEqualTo("sessionId");
    assertThat(webSession.getCreationTime().toEpochMilli()).isEqualTo(now.toEpochMilli());
    assertThat(webSession.getLastAccessedTime().toEpochMilli()).isEqualTo(now.toEpochMilli());
    assertThat(webSession.getMaxInactiveInterval()).isEqualTo(maxInactiveInterval);
    assertThat(webSession.getAttributeNames()).hasSize(1);
    assertThat(
            (CamundaAuthentication)
                webSession.getAttribute(CAMUNDA_AUTHENTICATION_SESSION_HOLDER_KEY))
        .isEqualTo(authentication);
  }

  private record TestAttribute(String attribute, String value) implements Serializable {}
}
