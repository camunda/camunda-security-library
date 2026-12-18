/*
 * Copyright Camunda Services GmbH and/or licensed to Camunda Services GmbH under
 * one or more contributor license agreements. See the NOTICE file distributed
 * with this work for additional information regarding copyright ownership.
 * Licensed under the Camunda License 1.0. You may not use this file
 * except in compliance with the Camunda License 1.0.
 */
package io.camunda.security.spring.discovery;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.annotation.JsonPropertyOrder;
import java.util.List;
import org.jspecify.annotations.Nullable;

/**
 * One client registration at one issuer.
 *
 * @param id the registration ID in CSL, which a host uses to select a client
 * @param name the name that a client picker shows
 * @param issuer the issuer of the identity provider
 * @param clientId the ID of the public client at the identity provider
 * @param authorizationRequest the request parameters with constant values for the identity provider
 * @param acceptedAudiences the {@code aud} values that the component accepts for the issuer
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
@JsonPropertyOrder({
  "id",
  "name",
  "issuer",
  "client_id",
  "authorization_request",
  "accepted_audiences"
})
public record DiscoveryClient(
    String id,
    @Nullable String name,
    String issuer,
    @JsonProperty("client_id") String clientId,
    @JsonProperty("authorization_request") @Nullable AuthorizationRequest authorizationRequest,
    @JsonProperty("accepted_audiences") @Nullable List<String> acceptedAudiences) {}
