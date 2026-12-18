/*
 * Copyright Camunda Services GmbH and/or licensed to Camunda Services GmbH under
 * one or more contributor license agreements. See the NOTICE file distributed
 * with this work for additional information regarding copyright ownership.
 * Licensed under the Camunda License 1.0. You may not use this file
 * except in compliance with the Camunda License 1.0.
 */
package io.camunda.security.spring.discovery;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.tuple;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class DiscoveryDocumentSchemaTest {

  @ParameterizedTest
  @ValueSource(
      strings = {
        "public-client.json",
        "shared-saas-client.json",
        "two-clients-same-issuer.json",
        "no-clients.json"
      })
  void exampleIsValid(String example) {
    final String json =
        DiscoveryDocumentSchema.readResource(DiscoveryDocumentSchema.EXAMPLES_DIRECTORY + example);

    DiscoveryDocumentSchema.assertValid(json);
  }

  @Test
  void allowsUnknownMembersAndUnknownRequestParameters() {
    final String json =
        """
        {"version": 1, "future": true, "clients": [{"id": "cli", "issuer": "https://idp.example.com",
         "client_id": "c8ctl", "type": "device", "authorization_request":
         {"login_hint": "a", "ui_locales": ["de", "en"]}}]}
        """;

    DiscoveryDocumentSchema.assertValid(json);
  }

  @Test
  void rejectsDocumentWithoutVersion() {
    assertInvalid("{\"clients\": []}", "required", "");
  }

  @Test
  void rejectsDocumentWithoutClients() {
    assertInvalid("{\"version\": 1}", "required", "");
  }

  @Test
  void rejectsVersionZero() {
    assertInvalid("{\"version\": 0, \"clients\": []}", "minimum", "/version");
  }

  @Test
  void rejectsFractionalVersion() {
    assertInvalid("{\"version\": 1.5, \"clients\": []}", "type", "/version");
  }

  @Test
  void rejectsClientWithoutId() {
    assertInvalid(
        documentWithClient("{\"issuer\": \"https://idp.example.com\", \"client_id\": \"c8ctl\"}"),
        "required",
        "/clients/0");
  }

  @Test
  void rejectsClientWithoutIssuer() {
    assertInvalid(
        documentWithClient("{\"id\": \"cli\", \"client_id\": \"c8ctl\"}"),
        "required",
        "/clients/0");
  }

  @Test
  void rejectsClientWithoutClientId() {
    assertInvalid(
        documentWithClient("{\"id\": \"cli\", \"issuer\": \"https://idp.example.com\"}"),
        "required",
        "/clients/0");
  }

  @Test
  void rejectsIssuerThatIsNotAnAbsoluteUri() {
    assertInvalid(
        documentWithClient(
            "{\"id\": \"cli\", \"issuer\": \"idp.example.com\", \"client_id\": \"c8ctl\"}"),
        "format",
        "/clients/0/issuer");
  }

  @Test
  void rejectsResourceThatIsNotAnAbsoluteUri() {
    assertInvalid(
        withAuthorizationRequest("{\"resource\": [\"api.example.com/camunda\"]}"),
        "format",
        "/clients/0/authorization_request/resource/0");
  }

  @Test
  void rejectsResourceThatIsAString() {
    assertInvalid(
        withAuthorizationRequest("{\"resource\": \"https://api.example.com\"}"),
        "type",
        "/clients/0/authorization_request/resource");
  }

  @Test
  void rejectsScopeThatIsAnArray() {
    assertInvalid(
        withAuthorizationRequest("{\"scope\": [\"openid\", \"offline_access\"]}"),
        "type",
        "/clients/0/authorization_request/scope");
  }

  @Test
  void rejectsRequestParameterThatIsANumber() {
    assertInvalid(
        withAuthorizationRequest("{\"max_age\": 300}"),
        "oneOf",
        "/clients/0/authorization_request/max_age");
  }

  @Test
  void rejectsRequestParameterThatIsAnArrayOfNumbers() {
    assertInvalid(
        withAuthorizationRequest("{\"ui_locales\": [1]}"),
        "oneOf",
        "/clients/0/authorization_request/ui_locales");
  }

  @Test
  void rejectsAcceptedAudiencesThatIsAString() {
    assertInvalid(
        documentWithClient(
            "{\"id\": \"cli\", \"issuer\": \"https://idp.example.com\", \"client_id\": \"c8ctl\","
                + " \"accepted_audiences\": \"camunda-api\"}"),
        "type",
        "/clients/0/accepted_audiences");
  }

  private static String withAuthorizationRequest(String authorizationRequest) {
    return documentWithClient(
        "{\"id\": \"cli\", \"issuer\": \"https://idp.example.com\", \"client_id\": \"c8ctl\","
            + " \"authorization_request\": "
            + authorizationRequest
            + "}");
  }

  private static String documentWithClient(String client) {
    return "{\"version\": 1, \"clients\": [" + client + "]}";
  }

  /**
   * Expects a violation of {@code keyword} at {@code instanceLocation}, and no violation outside
   * that location. A {@code oneOf} violation also lists the failures of its branches below it.
   */
  private static void assertInvalid(String json, String keyword, String instanceLocation) {
    final var errors = DiscoveryDocumentSchema.validate(json);

    assertThat(errors)
        .extracting(e -> e.getKeyword(), e -> e.getInstanceLocation().toString())
        .contains(tuple(keyword, instanceLocation));
    assertThat(errors)
        .allSatisfy(
            e -> assertThat(e.getInstanceLocation().toString()).startsWith(instanceLocation));
  }
}
