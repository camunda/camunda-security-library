/*
 * Copyright Camunda Services GmbH and/or licensed to Camunda Services GmbH under
 * one or more contributor license agreements. See the NOTICE file distributed
 * with this work for additional information regarding copyright ownership.
 * Licensed under the Camunda License 1.0. You may not use this file
 * except in compliance with the Camunda License 1.0.
 */
package io.camunda.security.spring.oidc;

import io.camunda.security.api.model.config.oidc.OidcConfiguration;
import java.util.LinkedHashMap;
import java.util.Map;
import org.slf4j.Logger;
import org.slf4j.helpers.NOPLogger;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.util.StringUtils;

/**
 * Decides which {@link ClientRegistration} owns an issuer when several registrations declare the
 * same {@code issuer-uri}. The first registration of an issuer owns it, and every step of a request
 * asks this class, so one provider verifies, validates and maps a token.
 *
 * <p>The registrations reach a step in the order of the configuration, with the flat {@code
 * authentication.oidc} block first, so the owner of an issuer is the provider the deployment
 * declares first.
 */
public final class IssuerOwnership {

  private IssuerOwnership() {}

  /**
   * @param registrations the registrations of one scope, in the order of the configuration
   * @param log the logger of the calling step, so the warning names the step that drops the
   *     configuration
   * @param ignoredConfiguration what the calling step reads from the owning registration, in the
   *     wording of the warning, for example {@code "the JWK Set URI"}
   * @return the owning registration per issuer; a registration without an {@code issuer-uri}
   *     contributes no entry
   */
  static Map<String, ClientRegistration> byIssuer(
      final Iterable<ClientRegistration> registrations,
      final Logger log,
      final String ignoredConfiguration) {
    final Map<String, ClientRegistration> owners = new LinkedHashMap<>();
    for (final ClientRegistration registration : registrations) {
      final var issuerUri = registration.getProviderDetails().getIssuerUri();
      if (!StringUtils.hasText(issuerUri)) {
        continue;
      }
      final var owner = owners.putIfAbsent(issuerUri, registration);
      if (owner != null) {
        warn(
            log,
            issuerUri,
            owner.getRegistrationId(),
            ignoredConfiguration,
            registration.getRegistrationId());
      }
    }
    return owners;
  }

  /**
   * As {@link #registrationIdByIssuer(Map, Logger, String)}, and writes no log. For a reader that
   * only needs to know the owner of each issuer, and not to warn about the duplicates, such as the
   * discovery document. Public for that reader in another package.
   *
   * @param providers the provider configuration of one scope, keyed by registrationId, in the order
   *     of the configuration
   * @return the registrationId of the owning provider per issuer
   */
  public static Map<String, String> registrationIdByIssuer(
      final Map<String, OidcConfiguration> providers) {
    return registrationIdByIssuer(providers, NOPLogger.NOP_LOGGER, "");
  }

  /**
   * As {@link #byIssuer(Iterable, Logger, String)}, for a step that decides the owner before any
   * registration is resolved. Issuers that differ only by a trailing slash count as one issuer, see
   * {@link IssuerUris}.
   *
   * @param providers the provider configuration of one scope, keyed by registrationId, in the order
   *     of the configuration
   * @return the registrationId of the owning provider per issuer; a provider without an {@code
   *     issuer-uri} contributes no entry
   */
  static Map<String, String> registrationIdByIssuer(
      final Map<String, OidcConfiguration> providers,
      final Logger log,
      final String ignoredConfiguration) {
    return registrationIdByIssuer(providers, log, ignoredConfiguration, true);
  }

  /**
   * @param trailingSlashTwinsAreOneIssuer whether issuer-uris that differ only by a trailing slash
   *     count as one issuer. True for every step that routes by the configuration ({@link
   *     IssuerRegistrations#ofConfiguration}), where discovery settles both on the provider's
   *     issuer. False for a step that must agree with a decoder routing a host's own, already
   *     resolved registrations ({@link IssuerRegistrations#ofResolved}), which routes exactly.
   */
  static Map<String, String> registrationIdByIssuer(
      final Map<String, OidcConfiguration> providers,
      final Logger log,
      final String ignoredConfiguration,
      final boolean trailingSlashTwinsAreOneIssuer) {
    final Map<String, String> owners = new LinkedHashMap<>();
    providers.forEach(
        (registrationId, configuration) -> {
          final var issuerUri = configuration.getIssuerUri();
          if (!StringUtils.hasText(issuerUri)) {
            return;
          }
          final var owner = owners.putIfAbsent(issuerUri, registrationId);
          if (owner != null) {
            warn(log, issuerUri, owner, ignoredConfiguration, registrationId);
            return;
          }
          // Two issuer-uris that differ only by a trailing slash name one issuer: the provider
          // declares one form, discovery settles both registrations on it, and their tokens carry
          // it. So they are duplicates, and the first one owns both forms.
          if (!trailingSlashTwinsAreOneIssuer) {
            return;
          }
          final var twin = IssuerUris.withToggledTrailingSlash(issuerUri);
          final var twinOwner = twin != null ? owners.get(twin) : null;
          if (twin != null && twinOwner != null && !twinOwner.equals(registrationId)) {
            owners.put(issuerUri, twinOwner);
            warnTwin(log, twin, issuerUri, twinOwner, ignoredConfiguration, registrationId);
          }
        });
    return owners;
  }

  /** As {@link #warn}, for issuers that are duplicates because they differ only by the slash. */
  private static void warnTwin(
      final Logger log,
      final String ownerIssuerUri,
      final String ignoredIssuerUri,
      final String owner,
      final String ignoredConfiguration,
      final String ignored) {
    log.warn(
        "Issuers '{}' and '{}' differ only by a trailing slash, so they are one issuer claimed by"
            + " multiple OIDC registrations: '{}' wins, and the tokens of that issuer ignore {} of"
            + " '{}'.",
        UrlRedaction.redact(ownerIssuerUri),
        UrlRedaction.redact(ignoredIssuerUri),
        UrlRedaction.escapeControlCharacters(owner),
        ignoredConfiguration,
        UrlRedaction.escapeControlCharacters(ignored));
  }

  /**
   * An {@code issuer-uri} check elsewhere in this package is warn-only, not rejected, so a
   * malformed, credential-bearing value (for example {@code https://user:pw@idp.example.com})
   * reaches this warning too — redact it the same way a check that rejects such a value would.
   *
   * <p>{@code owner} and {@code ignored} are escaped too, for line-forging safety consistent with
   * every other place a registrationId reaches a log in this package — not because either can carry
   * a credential: a registrationId only ever comes from the operator's own configuration, never
   * from anything an external caller controls.
   */
  private static void warn(
      final Logger log,
      final String issuerUri,
      final String owner,
      final String ignoredConfiguration,
      final String ignored) {
    log.warn(
        "Issuer '{}' is claimed by multiple OIDC registrations: '{}' wins, and the tokens of that"
            + " issuer ignore {} of '{}'.",
        UrlRedaction.redact(issuerUri),
        UrlRedaction.escapeControlCharacters(owner),
        ignoredConfiguration,
        UrlRedaction.escapeControlCharacters(ignored));
  }
}
