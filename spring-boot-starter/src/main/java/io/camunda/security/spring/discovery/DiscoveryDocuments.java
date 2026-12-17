/*
 * Copyright Camunda Services GmbH and/or licensed to Camunda Services GmbH under
 * one or more contributor license agreements. See the NOTICE file distributed
 * with this work for additional information regarding copyright ownership.
 * Licensed under the Camunda License 1.0. You may not use this file
 * except in compliance with the Camunda License 1.0.
 */
package io.camunda.security.spring.discovery;

import io.camunda.security.api.model.config.AuthenticationConfiguration;
import io.camunda.security.spring.scope.BasePaths;
import io.camunda.security.spring.scope.ScopedSecurityDescriptors;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * The discovery documents of the root and of each scope, as JSON bytes. {@link #create} makes each
 * document one time, so the work and the log messages of the {@link DiscoveryDocumentBuilder}
 * happen at startup and not for each request (ADR-0056, D8: the scopes do not change after
 * startup).
 */
public final class DiscoveryDocuments {

  private static final Logger LOG = LoggerFactory.getLogger(DiscoveryDocuments.class);

  private final byte[] root;
  private final Map<String, byte[]> byBasePath;

  private DiscoveryDocuments(final byte[] root, final Map<String, byte[]> byBasePath) {
    this.root = root;
    this.byBasePath = byBasePath;
  }

  /**
   * Makes the documents.
   *
   * @param builder makes a document from an authentication configuration
   * @param primary the authentication configuration of the root
   * @param scopes the scopes. Use {@link ScopedSecurityDescriptors#empty()} when the host has no
   *     scopes, then only the root has a document.
   * @return the documents
   */
  public static DiscoveryDocuments create(
      final DiscoveryDocumentBuilder builder,
      final AuthenticationConfiguration primary,
      final ScopedSecurityDescriptors scopes) {
    final var documents = new LinkedHashMap<String, byte[]>();
    for (final var descriptor : scopes.all()) {
      documents.put(
          BasePaths.normalize(descriptor.basePath(), "basePath"),
          json(builder.build(descriptor.authentication())));
    }
    final var result = new DiscoveryDocuments(json(builder.build(primary)), Map.copyOf(documents));
    LOG.info("Built the discovery documents for the root and {} scopes", documents.size());
    return result;
  }

  /**
   * Finds the document of a base path.
   *
   * @param basePath the base path of the request, with no trailing slash. An empty string is the
   *     root.
   * @return the JSON bytes, or an empty {@link Optional} when no scope has this base path. The
   *     caller must not change the bytes.
   */
  public Optional<byte[]> find(final String basePath) {
    return basePath.isEmpty() ? Optional.of(root) : Optional.ofNullable(byBasePath.get(basePath));
  }

  private static byte[] json(final DiscoveryDocument document) {
    return document.toJson().getBytes(StandardCharsets.UTF_8);
  }
}
