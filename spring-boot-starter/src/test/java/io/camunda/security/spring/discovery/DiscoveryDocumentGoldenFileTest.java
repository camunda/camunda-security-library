/*
 * Copyright Camunda Services GmbH and/or licensed to Camunda Services GmbH under
 * one or more contributor license agreements. See the NOTICE file distributed
 * with this work for additional information regarding copyright ownership.
 * Licensed under the Camunda License 1.0. You may not use this file
 * except in compliance with the Camunda License 1.0.
 */
package io.camunda.security.spring.discovery;

import static org.assertj.core.api.Assertions.assertThat;

import com.fasterxml.jackson.databind.ObjectMapper;
import io.camunda.security.api.model.config.AuthenticationConfiguration;
import io.camunda.security.api.model.config.AuthenticationMethod;
import io.camunda.security.api.model.config.oidc.AuthorizeRequestConfiguration;
import io.camunda.security.api.model.config.oidc.OidcConfiguration;
import io.camunda.security.spring.oidc.ScopedClientRegistrationFactory;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;

/**
 * Compares a complete document with a fixed file. A change that removes or renames a member of
 * version 1, or that changes the order of the members, fails this test. Change the golden file only
 * with a decision in the PDP repository (ADR-0056).
 */
class DiscoveryDocumentGoldenFileTest {

  private static final String GOLDEN_FILE = "discovery/camunda-auth-v1-complete.json";

  @Test
  void shouldMakeTheDocumentOfTheGoldenFile() throws Exception {
    final var json =
        new DiscoveryDocumentBuilder(new ScopedClientRegistrationFactory())
            .build(completeConfiguration())
            .toJson();

    final var mapper = new ObjectMapper();
    final var golden = mapper.readTree(DiscoveryDocumentSchema.readResource(GOLDEN_FILE));
    // The comparison of the text also compares the order of the members.
    assertThat(json).isEqualTo(mapper.writeValueAsString(golden));
    DiscoveryDocumentSchema.assertValid(json);
  }

  private static AuthenticationConfiguration completeConfiguration() {
    final var parameters = new LinkedHashMap<String, Object>();
    parameters.put("audience", "cloud.dev");
    parameters.put("prompt", "login");
    parameters.put("max_age", 300);
    parameters.put("acr_values", List.of("a", "b"));
    final var cli =
        OidcConfiguration.builder()
            .type("public")
            .advertise(true)
            .clientName("Command line")
            .clientId("c8ctl")
            .issuerUri("https://idp.example.com/realms/camunda")
            .scope(List.of("openid", "offline_access", "camunda-api"))
            .audiences(Set.of("camunda-api", "camunda-web"))
            .authorizeRequestConfiguration(
                AuthorizeRequestConfiguration.builder().additionalParameters(parameters).build())
            .build();
    cli.setResource(List.of("https://api.camunda.example.com", "https://api2.camunda.example.com"));
    final var modeler =
        OidcConfiguration.builder()
            .type("hybrid")
            .clientSecret("not-in-the-document")
            .advertise(true)
            .clientName("Desktop Modeler")
            .clientId("desktop-modeler")
            .issuerUri("https://idp.example.com/realms/camunda/")
            .scope(List.of("openid"))
            .audiences(Set.of("ignored-the-first-registration-wins"))
            .build();
    final var authentication = new AuthenticationConfiguration();
    authentication.setMethod(AuthenticationMethod.OIDC);
    authentication.getProviders().getOidc().put("cli", cli);
    authentication.getProviders().getOidc().put("modeler", modeler);
    return authentication;
  }
}
