/*
 * Copyright Camunda Services GmbH and/or licensed to Camunda Services GmbH under
 * one or more contributor license agreements. See the NOTICE file distributed
 * with this work for additional information regarding copyright ownership.
 * Licensed under the Camunda License 1.0. You may not use this file
 * except in compliance with the Camunda License 1.0.
 */
package io.camunda.security.spring.discovery;

import io.camunda.security.api.model.config.AuthenticationConfiguration;
import io.camunda.security.api.model.config.AuthenticationMethod;
import io.camunda.security.api.model.config.oidc.AuthorizeRequestConfiguration;
import io.camunda.security.api.model.config.oidc.OidcConfiguration;
import io.camunda.security.spring.oidc.EffectiveResource;
import io.camunda.security.spring.oidc.IssuerOwnership;
import io.camunda.security.spring.oidc.IssuerUris;
import io.camunda.security.spring.oidc.ScopedClientRegistrationFactory;
import java.lang.reflect.Array;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.util.StringUtils;

/**
 * Makes the discovery document from the configuration (ADR-0056, D5 and D7). The builder reads the
 * {@link AuthenticationConfiguration} only. It resolves no client registration and calls no
 * identity provider.
 *
 * <p>The builder writes log warnings, so a caller must call {@link #build} one time for each
 * configuration at startup and serve the result. A caller must not call it for each request.
 *
 * <p>The builder takes the registrations that {@link
 * ScopedClientRegistrationFactory#advertisableRegistrations} gives, in the order of the
 * configuration. If the method is not {@code oidc}, the document has no client.
 *
 * <p>The values of a registration come from the same configuration as the login of the host
 * application. The key {@code scope} of {@code authorize-request.additional-parameters} replaces
 * the property {@code scope}. The property {@code resource} replaces the key {@code resource}. Both
 * rules are the rules of {@code CamundaOidcAuthorizationRequestResolver}. The other keys follow
 * {@code scope} and {@code resource}, sorted by name.
 *
 * <p>The document leaves out {@code max_age}. The login of the host application adds it from its
 * own setting for the session of the web application. It does not apply to a client such as c8ctl.
 * An operator who wants the document to advertise {@code max_age} puts it in {@code
 * authorize-request.additional-parameters}. The builder passes it on like any other key.
 */
public final class DiscoveryDocumentBuilder {

  private static final Logger LOG = LoggerFactory.getLogger(DiscoveryDocumentBuilder.class);

  private static final String SCOPE = "scope";
  private static final String RESOURCE = "resource";

  private final ScopedClientRegistrationFactory registrationFactory;

  /**
   * @param registrationFactory flattens the configuration into the registrations, in the order of
   *     the configuration
   */
  public DiscoveryDocumentBuilder(final ScopedClientRegistrationFactory registrationFactory) {
    this.registrationFactory =
        Objects.requireNonNull(registrationFactory, "registrationFactory must not be null");
  }

  /**
   * @param authentication the authentication configuration of one scope
   * @return the document. Its {@code clients} are empty if the method is not {@code oidc}, or if no
   *     registration is advertised.
   */
  public DiscoveryDocument build(final AuthenticationConfiguration authentication) {
    if (authentication.getMethod() != AuthenticationMethod.OIDC) {
      return DiscoveryDocument.empty();
    }
    final var providers = registrationFactory.flatten(authentication);
    final var advertisable = ScopedClientRegistrationFactory.advertisableRegistrations(providers);
    final var owners =
        ownersByIssuer(ScopedClientRegistrationFactory.withoutUnusableRegistrations(providers));
    final var clients = new ArrayList<DiscoveryClient>();
    advertisable.forEach(
        (registrationId, oidc) -> clients.add(client(registrationId, oidc, owners)));
    return new DiscoveryDocument(DiscoveryDocument.VERSION, List.copyOf(clients));
  }

  // --- the shared issuer ----------------------------------------------------------------------

  /**
   * The first registration of each issuer, in the order of the configuration, as the API chains
   * choose it. {@link IssuerOwnership} decides, so the document and the token check cannot
   * disagree.
   */
  private static Map<String, IssuerOwner> ownersByIssuer(
      final Map<String, OidcConfiguration> usable) {
    final var owners = new LinkedHashMap<String, IssuerOwner>();
    IssuerOwnership.registrationIdByIssuer(usable)
        .forEach(
            (issuer, registrationId) ->
                owners.put(
                    issuer,
                    new IssuerOwner(
                        registrationId, Objects.requireNonNull(usable.get(registrationId)))));
    return owners;
  }

  private static @Nullable List<String> acceptedAudiences(final IssuerOwner owner) {
    final var audiences = owner.configuration().getAudiences();
    if (audiences == null || audiences.isEmpty()) {
      return null;
    }
    return audiences.stream().sorted().toList();
  }

  private static void warnIfAudiencesDiffer(
      final String registrationId, final OidcConfiguration oidc, final IssuerOwner owner) {
    if (owner.registrationId().equals(registrationId)) {
      return;
    }
    if (!audiencesOf(oidc).equals(audiencesOf(owner.configuration()))) {
      LOG.warn(
          "Registrations \"{}\" and \"{}\" have the same issuer, but their audiences differ. The"
              + " API chains check all tokens of this issuer with the audiences of \"{}\", so the"
              + " discovery document gives these audiences for both.",
          ScopedClientRegistrationFactory.sanitizeForLog(owner.registrationId()),
          ScopedClientRegistrationFactory.sanitizeForLog(registrationId),
          ScopedClientRegistrationFactory.sanitizeForLog(owner.registrationId()));
    }
  }

  private static Set<String> audiencesOf(final OidcConfiguration oidc) {
    final var audiences = oidc.getAudiences();
    return audiences == null ? Set.of() : audiences;
  }

  // --- one client -----------------------------------------------------------------------------

  private static DiscoveryClient client(
      final String registrationId,
      final OidcConfiguration oidc,
      final Map<String, IssuerOwner> owners) {
    final var issuer = Objects.requireNonNull(oidc.getIssuerUri(), "advertised without issuer");
    final var owner = Objects.requireNonNull(IssuerUris.lookup(owners, issuer));
    warnIfAudiencesDiffer(registrationId, oidc, owner);
    return new DiscoveryClient(
        registrationId,
        StringUtils.hasText(oidc.getClientName()) ? oidc.getClientName() : null,
        issuer,
        Objects.requireNonNull(oidc.getClientId(), "advertised without client-id"),
        authorizationRequest(registrationId, oidc),
        acceptedAudiences(owner));
  }

  // --- authorization_request ------------------------------------------------------------------

  private static @Nullable AuthorizationRequest authorizationRequest(
      final String registrationId, final OidcConfiguration oidc) {
    final Map<String, Object> additional =
        Optional.ofNullable(oidc.getAuthorizeRequest())
            .map(AuthorizeRequestConfiguration::getAdditionalParameters)
            .orElse(Map.of());
    final var parameters = new LinkedHashMap<String, Object>();
    final var scope = scope(registrationId, oidc, additional);
    if (StringUtils.hasText(scope)) {
      parameters.put(SCOPE, scope);
    }
    // The same class decides if CSL advertises the registration, so the rule and the document
    // cannot differ. The key resource of the map is not one of the other keys below.
    final var resource = EffectiveResource.of(oidc).values();
    if (!resource.isEmpty()) {
      parameters.put(RESOURCE, resource);
    }
    // Sorted, because the map of a host can be a HashMap, and the document must not change by
    // chance.
    new TreeMap<>(additional)
        .forEach(
            (key, value) -> {
              if (!SCOPE.equals(key) && !RESOURCE.equals(key)) {
                convert(registrationId, key, value)
                    .ifPresent(converted -> parameters.put(key, converted));
              }
            });
    return parameters.isEmpty() ? null : new AuthorizationRequest(parameters);
  }

  /** The key {@code scope} of the map replaces the property. A list becomes one string. */
  private static @Nullable String scope(
      final String registrationId,
      final OidcConfiguration oidc,
      final Map<String, Object> additional) {
    if (!additional.containsKey(SCOPE)) {
      // A set, as Spring's ClientRegistration keeps it, so the login sends each scope once. A null
      // property is valid: the login then sends no scope.
      return String.join(
          " ", new LinkedHashSet<>(Objects.requireNonNullElse(oidc.getScope(), List.of())));
    }
    return convert(registrationId, SCOPE, additional.get(SCOPE))
        .map(value -> value instanceof final List<?> list ? String.join(" ", strings(list)) : value)
        .map(Object::toString)
        .orElse(null);
  }

  /**
   * Converts a value of the map to a string or a list of strings (ADR-0056, D5). Any other value,
   * also {@code null}, is left out with a warning that names the registration and the key, and
   * never the value.
   */
  private static Optional<Object> convert(
      final String registrationId, final String key, final @Nullable Object value) {
    if (value == null) {
      return leftOut(registrationId, key);
    }
    final var scalar = scalar(value);
    if (scalar.isPresent()) {
      return Optional.of(scalar.get());
    }
    final var elements = elementsOf(value);
    if (elements != null) {
      final var strings = new ArrayList<String>();
      for (final var element : elements) {
        final var converted = element == null ? Optional.<String>empty() : scalar(element);
        if (converted.isEmpty()) {
          return leftOut(registrationId, key);
        }
        strings.add(converted.get());
      }
      return Optional.of(List.copyOf(strings));
    }
    return leftOut(registrationId, key);
  }

  private static Optional<Object> leftOut(final String registrationId, final String key) {
    LOG.warn(
        "Registration \"{}\" is advertised, but the value of the key \"{}\" in"
            + " authorize-request.additional-parameters is not a string, a number, a boolean, or"
            + " a list of these. The discovery document leaves the key out. The login of the host"
            + " application still sends it.",
        ScopedClientRegistrationFactory.sanitizeForLog(registrationId),
        ScopedClientRegistrationFactory.sanitizeForLog(key));
    return Optional.empty();
  }

  private static Optional<String> scalar(final Object value) {
    if (value instanceof CharSequence || value instanceof Number || value instanceof Boolean) {
      return Optional.of(value.toString());
    }
    return Optional.empty();
  }

  private static @Nullable Collection<?> elementsOf(final Object value) {
    if (value instanceof final Collection<?> collection) {
      return collection;
    }
    if (value.getClass().isArray()) {
      final var elements = new ArrayList<Object>();
      for (int index = 0; index < Array.getLength(value); index++) {
        elements.add(Array.get(value, index));
      }
      return elements;
    }
    return null;
  }

  /** The elements of a list that {@link #convert} made, so each element is a string. */
  private static List<String> strings(final List<?> list) {
    return list.stream().map(Object::toString).toList();
  }

  /** The registration that sets the audiences of an issuer for the API chains. */
  private record IssuerOwner(String registrationId, OidcConfiguration configuration) {}
}
