/*
 * Copyright Camunda Services GmbH and/or licensed to Camunda Services GmbH under
 * one or more contributor license agreements. See the NOTICE file distributed
 * with this work for additional information regarding copyright ownership.
 * Licensed under the Camunda License 1.0. You may not use this file
 * except in compliance with the Camunda License 1.0.
 */
package io.camunda.security.api.context;

import io.camunda.security.api.model.CamundaAuthentication;
import io.camunda.security.api.model.exception.CamundaAuthenticationException;
import io.camunda.security.api.model.exception.MissingCamundaAuthenticationException;

/**
 * Provides the current {@link CamundaAuthentication} representing the authentication context for a
 * user, client, or anonymous principal.
 */
public interface CamundaAuthenticationProvider {

  /**
   * Returns the current {@link CamundaAuthentication} representing the authentication context for a
   * user, client, or anonymous user.
   *
   * <p>The returned {@link CamundaAuthentication} may represent an anonymous user ({@code
   * authenticatedUsername} and {@code authenticatedClientId} will be null and {@code claims will
   * contain an entry of key:Authorization.AUTHORIZED_ANONYMOUS_USER value:true}) or a unique
   * principal (either {@code authenticatedUsername} or {@code authenticatedClientId} will be set,
   * but never both)
   *
   * <p>Callers that run on paths where no authentication may exist (for example permit-all web
   * application paths) must check {@link #hasAuthentication()} first.
   *
   * @return the current {@link CamundaAuthentication}, never {@code null}
   * @throws MissingCamundaAuthenticationException if no authentication is available for the current
   *     request
   * @throws CamundaAuthenticationException if an existing authentication cannot be converted
   */
  CamundaAuthentication getCamundaAuthentication();

  /**
   * Returns whether {@link #getCamundaAuthentication()} can currently provide an authentication.
   *
   * <p>The default implementation calls {@link #getCamundaAuthentication()} and reports {@code
   * false} only if it throws a {@link MissingCamundaAuthenticationException}. Any other {@link
   * CamundaAuthenticationException}, such as a conversion failure, propagates so that callers do
   * not treat a broken authentication as an absent one. Implementations should override it to avoid
   * the exception.
   *
   * @return {@code true} if an authentication is available for the current request
   */
  default boolean hasAuthentication() {
    try {
      getCamundaAuthentication();
      return true;
    } catch (final MissingCamundaAuthenticationException e) {
      return false;
    }
  }

  default CamundaAuthentication getAnonymousCamundaAuthentication() {
    return CamundaAuthentication.anonymous();
  }
}
