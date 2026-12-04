/*
 * Copyright Camunda Services GmbH and/or licensed to Camunda Services GmbH under
 * one or more contributor license agreements. See the NOTICE file distributed
 * with this work for additional information regarding copyright ownership.
 * Licensed under the Camunda License 1.0. You may not use this file
 * except in compliance with the Camunda License 1.0.
 */
package io.camunda.security.spring.oidc;

import java.time.Duration;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.LongSupplier;

/**
 * Permits one warning per interval for each key, so a failure that repeats on every request does
 * not fill the log. Each owner holds its own instance, so the keys of one feature cannot reset the
 * state of another.
 */
final class LogRateLimiter {

  private final long intervalNanos;
  private final int maxTrackedKeys;
  private final LongSupplier nanoClock;
  private final Map<String, AtomicLong> lastWarnNanos = new ConcurrentHashMap<>();

  /**
   * @param interval the time between two warnings for one key
   * @param maxTrackedKeys how many keys the state holds before it is dropped as a whole
   * @param nanoClock the time in nanoseconds, as {@link System#nanoTime()} gives it
   */
  LogRateLimiter(final Duration interval, final int maxTrackedKeys, final LongSupplier nanoClock) {
    intervalNanos = interval.toNanos();
    this.maxTrackedKeys = maxTrackedKeys;
    this.nanoClock = Objects.requireNonNull(nanoClock);
  }

  /** Whether a warning for {@code key} is due, and if so, records it as written. */
  boolean shouldWarn(final String key) {
    final long now = nanoClock.getAsLong();
    final var lastWarn = trackedKey(key, now);
    final long previous = lastWarn.get();
    return now - previous >= intervalNanos && lastWarn.compareAndSet(previous, now);
  }

  /**
   * The state of a key. A known key needs no lock. A new key enters the state under a lock, because
   * the limit holds only while one thread at a time adds an entry. A caller that gives a new key
   * for each scope could pass the limit inside one interval, so the state is dropped as a whole at
   * the limit. Each key that still fails then warns once more than the interval allows, which is
   * the cost of the bound.
   */
  private AtomicLong trackedKey(final String key, final long now) {
    final var tracked = lastWarnNanos.get(key);
    if (tracked != null) {
      return tracked;
    }
    synchronized (lastWarnNanos) {
      removeIdleKeys(now);
      if (lastWarnNanos.size() >= maxTrackedKeys) {
        lastWarnNanos.clear();
      }
      return lastWarnNanos.computeIfAbsent(key, k -> new AtomicLong(now - intervalNanos - 1));
    }
  }

  /**
   * Drops each key whose last warning is older than the interval. Such a key permits a warning at
   * once, so its entry holds no information.
   */
  void removeIdleKeys(final long now) {
    lastWarnNanos.values().removeIf(lastWarn -> now - lastWarn.get() >= intervalNanos);
  }

  /** The number of keys the state is held for. */
  int trackedKeyCount() {
    return lastWarnNanos.size();
  }
}
