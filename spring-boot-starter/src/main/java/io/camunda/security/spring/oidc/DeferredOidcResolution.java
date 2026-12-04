/*
 * Copyright Camunda Services GmbH and/or licensed to Camunda Services GmbH under
 * one or more contributor license agreements. See the NOTICE file distributed
 * with this work for additional information regarding copyright ownership.
 * Licensed under the Camunda License 1.0. You may not use this file
 * except in compliance with the Camunda License 1.0.
 */
package io.camunda.security.spring.oidc;

import io.camunda.security.api.model.config.oidc.OidcConfiguration;
import java.time.Duration;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Supplier;
import java.util.stream.Collectors;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.util.StringUtils;

/**
 * Runs an OIDC resolution step at its first use, and limits the rate at which failures of that step
 * reach the log.
 *
 * <p>The step runs on a request thread, so an unreachable identity provider fails one request after
 * another. One entry per failure would fill the log. The class therefore writes one warning per
 * minute for each subject, and the other failures at debug level.
 *
 * <p>The original exception is thrown again without a change, so Spring Security reports an
 * unreachable provider as a server error, and not as a refused credential.
 */
public final class DeferredOidcResolution {

  static final int MAX_TRACKED_SUBJECTS = 256;

  private static final Logger LOG = LoggerFactory.getLogger(DeferredOidcResolution.class);
  private static final LogRateLimiter WARNINGS =
      new LogRateLimiter(Duration.ofMinutes(1), MAX_TRACKED_SUBJECTS, System::nanoTime);
  private static final ThreadLocal<Nesting> NESTING = ThreadLocal.withInitial(Nesting::new);

  private DeferredOidcResolution() {}

  /**
   * Calls {@code resolution}. If it throws a {@link RuntimeException}, the method writes a log
   * entry and throws the exception again.
   *
   * <p>One resolution can run inside another one. The decoder of a cluster resolves the
   * registrations of the repository, and each of those lookups is a resolution of its own. Only the
   * innermost step reports such a failure, because it names the provider that failed. The outer
   * steps write it at debug level, and they take no rate-limit state, so one failure costs one
   * warning.
   *
   * @param subject what the step resolves. The log message names it, and the rate limit counts per
   *     subject (for example {@code client registration 'camunda' (issuer
   *     https://idp/realms/camunda)}). A missing subject is rejected, because the rate limit would
   *     throw over the failure the method reports.
   */
  public static <T> T resolve(final String subject, final Supplier<T> resolution) {
    Objects.requireNonNull(subject, "subject must not be null");
    Objects.requireNonNull(resolution, "resolution must not be null");
    final var nesting = NESTING.get();
    nesting.depth++;
    try {
      return resolution.get();
    } catch (final RuntimeException failed) {
      if (nesting.reported == failed) {
        LOG.debug("Failed to resolve {}.", subject, failed);
      } else {
        nesting.reported = failed;
        report(subject, failed);
      }
      throw failed;
    } finally {
      if (--nesting.depth == 0) {
        NESTING.remove();
      }
    }
  }

  private static void report(final String subject, final RuntimeException failed) {
    if (shouldWarn(subject)) {
      LOG.warn(
          "Failed to resolve {}. This request is rejected, and the next request makes a new"
              + " attempt. An unreachable identity provider therefore needs no restart, and a"
              + " configuration error repeats until the configuration changes.",
          subject,
          failed);
    } else {
      LOG.debug("Failed to resolve {}.", subject, failed);
    }
  }

  /**
   * A supplier that calls {@code resolution} until it succeeds, and returns that result from then
   * on.
   *
   * <p>The supplier holds no lock across the resolution, unlike {@code SingletonSupplier}. A burst
   * of requests for an unreachable provider would otherwise wait one discovery timeout after
   * another, and the request threads would run out. Each caller therefore makes its own attempt,
   * and the first result wins.
   *
   * @throws NullPointerException if the resolution gives {@code null}. The supplier cannot keep
   *     such a result, and would run the resolution again at each call.
   */
  public static <T> Supplier<T> memoizeOnSuccess(final Supplier<T> resolution) {
    Objects.requireNonNull(resolution, "resolution must not be null");
    final var resolved = new AtomicReference<T>();
    return () -> {
      final var cached = resolved.get();
      if (cached != null) {
        return cached;
      }
      final var result =
          Objects.requireNonNull(resolution.get(), "an OIDC resolution must not give null");
      return resolved.compareAndSet(null, result) ? result : resolved.get();
    };
  }

  /**
   * Names one provider, as {@code 'camunda' (issuer https://idp/realms/camunda)}. The name holds
   * the issuer, because that is the endpoint a failed resolution could not reach.
   */
  public static String describeProvider(
      final String registrationId, final OidcConfiguration config) {
    final var issuerUri = config.getIssuerUri();
    return "'"
        + ScopedClientRegistrationFactory.sanitizeForLog(registrationId)
        + "'"
        + (StringUtils.hasText(issuerUri)
            ? " (issuer " + UrlRedaction.redact(issuerUri) + ")"
            : "");
  }

  /**
   * Names each provider that one resolution covers, see {@link #describeProvider(String,
   * OidcConfiguration)}.
   */
  public static String describeProviders(final Map<String, OidcConfiguration> providers) {
    return providers.entrySet().stream()
        .map(provider -> describeProvider(provider.getKey(), provider.getValue()))
        .collect(Collectors.joining(", "));
  }

  /**
   * Drops each subject whose last warning is older than the interval, see {@link
   * LogRateLimiter#removeIdleKeys(long)}.
   */
  static void removeIdleSubjects(final long now) {
    WARNINGS.removeIdleKeys(now);
  }

  /** The number of subjects the rate limit holds state for. */
  static int trackedSubjectCount() {
    return WARNINGS.trackedKeyCount();
  }

  private static boolean shouldWarn(final String subject) {
    return WARNINGS.shouldWarn(subject);
  }

  /** The resolutions that run on one thread, and the failure the innermost one reported. */
  private static final class Nesting {
    private int depth;
    private @Nullable RuntimeException reported;
  }
}
