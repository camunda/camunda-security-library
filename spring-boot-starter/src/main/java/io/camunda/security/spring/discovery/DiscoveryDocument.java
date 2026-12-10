/*
 * Copyright Camunda Services GmbH and/or licensed to Camunda Services GmbH under
 * one or more contributor license agreements. See the NOTICE file distributed
 * with this work for additional information regarding copyright ownership.
 * Licensed under the Camunda License 1.0. You may not use this file
 * except in compliance with the Camunda License 1.0.
 */
package io.camunda.security.spring.discovery;

import com.fasterxml.jackson.annotation.JsonPropertyOrder;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.List;

/**
 * Version 1 of the discovery document that a component serves at {@code /.well-known/camunda-auth}.
 * ADR 0003 of the PDP repository defines the members.
 *
 * @param version the version of the document, always {@link #VERSION}
 * @param clients the public clients that the component advertises. The list can be empty.
 */
@JsonPropertyOrder({"version", "clients"})
public record DiscoveryDocument(int version, List<DiscoveryClient> clients) {

  public static final int VERSION = 1;

  /**
   * The mapper is private and not configurable, so a setting of the host application cannot change
   * the shape of a public contract. The records carry all the rules of the shape.
   */
  private static final ObjectMapper MAPPER = new ObjectMapper();

  /** A document that advertises no client. */
  public static DiscoveryDocument empty() {
    return new DiscoveryDocument(VERSION, List.of());
  }

  /** Writes the document as JSON. An optional member that has no value is not in the JSON. */
  public String toJson() {
    try {
      return MAPPER.writeValueAsString(this);
    } catch (final JsonProcessingException e) {
      // The records hold strings, lists of strings and maps of them. This cannot happen.
      throw new IllegalStateException("The discovery document cannot be written as JSON", e);
    }
  }
}
