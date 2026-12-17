/*
 * Copyright Camunda Services GmbH and/or licensed to Camunda Services GmbH under
 * one or more contributor license agreements. See the NOTICE file distributed
 * with this work for additional information regarding copyright ownership.
 * Licensed under the Camunda License 1.0. You may not use this file
 * except in compliance with the Camunda License 1.0.
 */
package io.camunda.security.spring.oidc;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Duration;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.Test;

final class LogRateLimiterTest {

  private static final Duration INTERVAL = Duration.ofMinutes(1);

  private final AtomicLong clock = new AtomicLong(1_000);
  private final LogRateLimiter limiter = new LogRateLimiter(INTERVAL, 3, clock::get);

  @Test
  void shouldPermitOneWarningPerIntervalForAKey() {
    // given
    assertThat(limiter.shouldWarn("a")).isTrue();

    // when the same key fails again just before the interval ends
    advance(INTERVAL.minusNanos(1));

    // then
    assertThat(limiter.shouldWarn("a")).isFalse();
  }

  @Test
  void shouldPermitAWarningAgainOnceTheIntervalHasPassed() {
    // given
    assertThat(limiter.shouldWarn("a")).isTrue();

    // when
    advance(INTERVAL);

    // then
    assertThat(limiter.shouldWarn("a")).isTrue();
  }

  @Test
  void shouldCountEachKeyOnItsOwn() {
    // given
    assertThat(limiter.shouldWarn("a")).isTrue();

    // when
    final var otherKey = limiter.shouldWarn("b");

    // then
    assertThat(otherKey).isTrue();
    assertThat(limiter.shouldWarn("a")).isFalse();
  }

  @Test
  void shouldNotShareStateBetweenInstances() {
    // given
    final var other = new LogRateLimiter(INTERVAL, 3, clock::get);
    assertThat(other.shouldWarn("a")).isTrue();

    // when
    final var warned = limiter.shouldWarn("a");

    // then
    assertThat(warned).isTrue();
  }

  @Test
  void shouldDropTheStateAsAWholeWhenTheLimitIsReached() {
    // given as many keys as the limit holds, each inside its interval
    assertThat(limiter.shouldWarn("a")).isTrue();
    assertThat(limiter.shouldWarn("b")).isTrue();
    assertThat(limiter.shouldWarn("c")).isTrue();

    // when one more key arrives
    assertThat(limiter.shouldWarn("d")).isTrue();

    // then the state stays bounded, and a dropped key warns again
    assertThat(limiter.trackedKeyCount()).isEqualTo(1);
    assertThat(limiter.shouldWarn("a")).isTrue();
  }

  @Test
  void shouldDropKeysWhoseLastWarningIsOlderThanTheInterval() {
    // given
    assertThat(limiter.shouldWarn("a")).isTrue();
    advance(INTERVAL.dividedBy(2));
    assertThat(limiter.shouldWarn("b")).isTrue();

    // when
    limiter.removeIdleKeys(clock.get() + INTERVAL.dividedBy(2).toNanos());

    // then only the key that warned within the interval is kept
    assertThat(limiter.trackedKeyCount()).isEqualTo(1);
    assertThat(limiter.shouldWarn("b")).isFalse();
  }

  @Test
  void shouldDropIdleKeysBeforeClearingAtTheLimit() {
    // given a full state, in which only the first key has been idle for an interval
    assertThat(limiter.shouldWarn("a")).isTrue();
    advance(INTERVAL.dividedBy(2));
    assertThat(limiter.shouldWarn("b")).isTrue();
    assertThat(limiter.shouldWarn("c")).isTrue();
    advance(INTERVAL.dividedBy(2));

    // when one more key arrives
    assertThat(limiter.shouldWarn("d")).isTrue();

    // then only the idle key is dropped, and the other keys keep their limit
    assertThat(limiter.trackedKeyCount()).isEqualTo(3);
    assertThat(limiter.shouldWarn("b")).isFalse();
    assertThat(limiter.shouldWarn("c")).isFalse();
  }

  private void advance(final Duration duration) {
    clock.addAndGet(duration.toNanos());
  }
}
