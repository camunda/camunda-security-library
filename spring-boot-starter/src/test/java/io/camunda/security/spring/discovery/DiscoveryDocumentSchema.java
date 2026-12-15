/*
 * Copyright Camunda Services GmbH and/or licensed to Camunda Services GmbH under
 * one or more contributor license agreements. See the NOTICE file distributed
 * with this work for additional information regarding copyright ownership.
 * Licensed under the Camunda License 1.0. You may not use this file
 * except in compliance with the Camunda License 1.0.
 */
package io.camunda.security.spring.discovery;

import com.networknt.schema.InputFormat;
import com.networknt.schema.Schema;
import com.networknt.schema.SchemaRegistry;
import com.networknt.schema.SchemaRegistryConfig;
import com.networknt.schema.SpecificationVersion;
import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.List;

/**
 * Validates JSON text against the schema of version 1 of the discovery document. The schema file is
 * in the top-level {@code schemas} directory, which the build adds to the test class path.
 *
 * <p>Format assertion is on. In draft 2020-12 the keyword {@code format} is only an annotation by
 * default, so without it {@code "format": "uri"} would accept any string.
 */
public final class DiscoveryDocumentSchema {

  static final String EXAMPLES_DIRECTORY = "schemas/camunda-auth/v1/examples/";

  private static final String SCHEMA_RESOURCE = "schemas/camunda-auth/v1/schema.json";
  private static final Schema SCHEMA = load();

  private DiscoveryDocumentSchema() {}

  /** Returns the violations of {@code json}. The list is empty when the document is valid. */
  static List<com.networknt.schema.Error> validate(String json) {
    return SCHEMA.validate(json, InputFormat.JSON);
  }

  /** Fails with the list of violations in the message when {@code json} is not valid. */
  public static void assertValid(String json) {
    final List<com.networknt.schema.Error> errors = validate(json);
    if (!errors.isEmpty()) {
      throw new AssertionError("Expected a valid discovery document but got: " + errors);
    }
  }

  /** Reads a resource of the test class path as UTF-8 text. */
  static String readResource(String path) {
    try (InputStream in =
        DiscoveryDocumentSchema.class.getClassLoader().getResourceAsStream(path)) {
      if (in == null) {
        throw new IllegalStateException("Test resource not found on the class path: " + path);
      }
      return new String(in.readAllBytes(), StandardCharsets.UTF_8);
    } catch (IOException e) {
      throw new UncheckedIOException("Cannot read test resource " + path, e);
    }
  }

  private static Schema load() {
    final SchemaRegistryConfig config =
        SchemaRegistryConfig.builder().formatAssertionsEnabled(true).build();
    final SchemaRegistry registry =
        SchemaRegistry.withDefaultDialect(
            SpecificationVersion.DRAFT_2020_12, builder -> builder.schemaRegistryConfig(config));
    return registry.getSchema(readResource(SCHEMA_RESOURCE), InputFormat.JSON);
  }
}
