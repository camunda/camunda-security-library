/*
 * Copyright Camunda Services GmbH and/or licensed to Camunda Services GmbH under
 * one or more contributor license agreements. See the NOTICE file distributed
 * with this work for additional information regarding copyright ownership.
 * Licensed under the Camunda License 1.0. You may not use this file
 * except in compliance with the Camunda License 1.0.
 */
package io.camunda.security.spring.testsupport;

import io.camunda.security.spring.oidc.JWSKeySelectorFactory;

/**
 * A {@link JWSKeySelectorFactory} with the cache and HTTP timings of a test, scaled down from the
 * real defaults. The refresh-ahead time plus the cache refresh timeout must stay below the time to
 * live, or the factory refuses to build a source.
 */
public final class TimedJWSKeySelectorFactory extends JWSKeySelectorFactory {

  private final long timeToLiveMillis;
  private final long refreshTimeoutMillis;
  private final long refreshAheadMillis;
  private final int httpTimeoutMillis;

  /**
   * @param httpTimeoutMillis used as both the connect and the read timeout
   */
  public TimedJWSKeySelectorFactory(
      final long timeToLiveMillis,
      final long refreshTimeoutMillis,
      final long refreshAheadMillis,
      final int httpTimeoutMillis) {
    this.timeToLiveMillis = timeToLiveMillis;
    this.refreshTimeoutMillis = refreshTimeoutMillis;
    this.refreshAheadMillis = refreshAheadMillis;
    this.httpTimeoutMillis = httpTimeoutMillis;
  }

  @Override
  protected long getCacheTimeToLiveMillis() {
    return timeToLiveMillis;
  }

  @Override
  protected long getCacheRefreshTimeoutMillis() {
    return refreshTimeoutMillis;
  }

  @Override
  protected long getRefreshAheadTimeMillis() {
    return refreshAheadMillis;
  }

  @Override
  protected int getHttpConnectTimeoutMillis() {
    return httpTimeoutMillis;
  }

  @Override
  protected int getHttpReadTimeoutMillis() {
    return httpTimeoutMillis;
  }
}
