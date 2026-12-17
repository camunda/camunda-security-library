/*
 * Copyright Camunda Services GmbH and/or licensed to Camunda Services GmbH under
 * one or more contributor license agreements. See the NOTICE file distributed
 * with this work for additional information regarding copyright ownership.
 * Licensed under the Camunda License 1.0. You may not use this file
 * except in compliance with the Camunda License 1.0.
 */
package io.camunda.security.api.model.config.oidc;

import static io.camunda.security.api.model.config.AssertionConfiguration.KidDigestAlgorithm;
import static io.camunda.security.api.model.config.AssertionConfiguration.KidEncoding;
import static io.camunda.security.api.model.config.AssertionConfiguration.KidSource;

import io.camunda.security.api.model.config.AssertionConfiguration;
import io.camunda.security.api.model.config.oidc.validator.OidcGroupsClaimValidator;
import java.time.Duration;
import java.util.Arrays;
import java.util.List;
import java.util.Set;
import org.jspecify.annotations.Nullable;

public class OidcConfiguration {
  public static final String GROUPS_CLAIM_PROPERTY =
      "camunda.security.authentication.oidc.groupsClaim";

  public static final String CLIENT_AUTHENTICATION_METHOD_CLIENT_SECRET_BASIC =
      "client_secret_basic";
  public static final String CLIENT_AUTHENTICATION_METHOD_PRIVATE_KEY_JWT = "private_key_jwt";
  public static final String CLIENT_AUTHENTICATION_METHOD_NONE = "none";

  /**
   * The client authentication methods CSL supports. A value outside this list that Spring's {@code
   * ClientAuthenticationMethod} accepts is still used as configured, with a warning; see ADR-0042.
   */
  public static final List<String> CLIENT_AUTHENTICATION_METHODS =
      List.of(
          CLIENT_AUTHENTICATION_METHOD_CLIENT_SECRET_BASIC,
          CLIENT_AUTHENTICATION_METHOD_PRIVATE_KEY_JWT,
          CLIENT_AUTHENTICATION_METHOD_NONE);

  /** A client that authenticates at the token endpoint with a secret or a signed assertion. */
  public static final String CLIENT_TYPE_CONFIDENTIAL = "confidential";

  /**
   * A client that holds no secret and sends no client authentication. It is used either for the
   * session login with PKCE, or only to validate the tokens that a Camunda client application
   * obtained for itself. The type does not say which.
   */
  public static final String CLIENT_TYPE_PUBLIC = "public";

  /**
   * A confidential client whose identity provider also permits PKCE for the same client, so one
   * registration serves both the host application's own login and a Camunda client application.
   */
  public static final String CLIENT_TYPE_HYBRID = "hybrid";

  public static final List<String> CLIENT_TYPES =
      List.of(CLIENT_TYPE_CONFIDENTIAL, CLIENT_TYPE_PUBLIC, CLIENT_TYPE_HYBRID);

  public static final String DEFAULT_CLIENT_TYPE = CLIENT_TYPE_CONFIDENTIAL;
  public static final Duration DEFAULT_CLOCK_SKEW = Duration.ofSeconds(60);
  public static final String DEFAULT_GRANT_TYPE = "authorization_code";
  public static final String DEFAULT_ID_TOKEN_ALGORITHM = "RS256";
  public static final String DEFAULT_USERNAME_CLAIM = "sub";
  public static final String DEFAULT_REGISTRATION_ID = "oidc";
  public static final List<String> DEFAULT_SCOPE = Arrays.asList("openid", "profile");
  public static final boolean DEFAULT_IDP_LOGOUT_ENABLED = true;
  public static final boolean DEFAULT_POST_LOGOUT_REDIRECT_ENABLED = true;
  public static final boolean DEFAULT_USER_INFO_ENABLED = true;
  public static final boolean DEFAULT_REVOCATION_ENABLED = true;
  public static final boolean DEFAULT_USER_INFO_REQUIRED = false;
  public static final boolean DEFAULT_ADVERTISE = false;

  private @Nullable String issuerUri;
  private @Nullable String clientName;
  private @Nullable String clientId;
  private String registrationId = DEFAULT_REGISTRATION_ID;
  private @Nullable String clientSecret;
  private String idTokenAlgorithm = DEFAULT_ID_TOKEN_ALGORITHM;
  private String grantType = DEFAULT_GRANT_TYPE;
  private @Nullable String redirectUri;
  private List<String> scope = DEFAULT_SCOPE;
  private @Nullable String jwkSetUri;
  private @Nullable List<String> additionalJwkSetUris;
  private @Nullable String authorizationUri;
  private @Nullable String endSessionEndpointUri;
  private @Nullable String revocationEndpointUri;
  private boolean revocationEnabled = DEFAULT_REVOCATION_ENABLED;
  private @Nullable String tokenUri;
  private @Nullable String userInfoUri;
  private AuthorizeRequestConfiguration authorizeRequestConfiguration =
      new AuthorizeRequestConfiguration();
  private @Nullable Set<String> audiences;
  private String usernameClaim = DEFAULT_USERNAME_CLAIM;
  private @Nullable String clientIdClaim;
  private @Nullable String groupsClaim;
  private boolean preferUsernameClaim;
  // Set by the setters only. Spring calls a setter only for a property that the configuration
  // has, so these flags tell an unset claim from one set to its default value.
  private boolean usernameClaimSet;
  private boolean clientIdClaimSet;
  private boolean preferUsernameClaimSet;
  private boolean preferIdTokenClaims;
  private @Nullable String organizationId;
  private @Nullable List<String> resource;
  private String type = DEFAULT_CLIENT_TYPE;
  private String clientAuthenticationMethod = CLIENT_AUTHENTICATION_METHOD_CLIENT_SECRET_BASIC;
  // Set by the setter only, as the claim flags above are. A public client defaults the method to
  // `none`, which needs an unset value told apart from an explicit `client_secret_basic`.
  private boolean clientAuthenticationMethodSet;
  private AssertionConfiguration assertionConfiguration = new AssertionConfiguration();
  private Duration clockSkew = DEFAULT_CLOCK_SKEW;
  private boolean idpLogoutEnabled = DEFAULT_IDP_LOGOUT_ENABLED;
  private boolean postLogoutRedirectEnabled = DEFAULT_POST_LOGOUT_REDIRECT_ENABLED;
  private @Nullable String postLogoutRedirectUri;
  private boolean userInfoEnabled = DEFAULT_USER_INFO_ENABLED;
  private boolean userInfoRequired = DEFAULT_USER_INFO_REQUIRED;
  private boolean advertise = DEFAULT_ADVERTISE;
  private OidcUserInfoAugmentationConfiguration userInfoAugmentation =
      new OidcUserInfoAugmentationConfiguration();
  private OidcDiagnosticsConfiguration diagnostics = new OidcDiagnosticsConfiguration();

  public void validate() {
    if (assertionConfiguration != null) {
      assertionConfiguration.validate();
    }
  }

  public @Nullable List<String> getResource() {
    return resource;
  }

  public void setResource(final List<String> resource) {
    this.resource = resource;
  }

  public @Nullable String getIssuerUri() {
    return issuerUri;
  }

  public void setIssuerUri(final @Nullable String issuerUri) {
    this.issuerUri = issuerUri;
  }

  public String getIdTokenAlgorithm() {
    return idTokenAlgorithm;
  }

  public void setIdTokenAlgorithm(final String idTokenAlgorithm) {
    this.idTokenAlgorithm = idTokenAlgorithm;
  }

  public @Nullable String getClientName() {
    return clientName;
  }

  public void setClientName(final @Nullable String clientName) {
    this.clientName = clientName;
  }

  public @Nullable String getClientId() {
    return clientId;
  }

  public void setClientId(final @Nullable String clientId) {
    this.clientId = clientId;
  }

  public String getRegistrationId() {
    return registrationId;
  }

  public void setRegistrationId(final String registrationId) {
    this.registrationId = registrationId;
  }

  public @Nullable String getClientSecret() {
    return clientSecret;
  }

  public void setClientSecret(final @Nullable String clientSecret) {
    this.clientSecret = clientSecret;
  }

  public String getGrantType() {
    return grantType;
  }

  public void setGrantType(final String grantType) {
    this.grantType = grantType;
  }

  /**
   * The OAuth2 client {@code redirect_uri} that the application sends to the IdP. The application
   * also derives the redirection endpoint that serves the callback from this value. The two uses
   * must agree, and a caller that derives an endpoint from this value never stops the application
   * from starting over it: a value that resolves to no callback path, or one without a leading
   * slash, warns and falls back to the default callback instead; any other way a value can be
   * unusable (an unreachable port, a fragment, a path the default firewall blocks) only warns — the
   * value is still used as configured, on both sides, so the two stay in agreement either way.
   *
   * <p>If you set this property, it must expand to an absolute http(s) URL with a host, a callback
   * path and no fragment. If the URL has a port, the port must be in the range 1 to 65535. A query
   * is permitted. Spring expands only {@code {baseUrl}}, {@code {baseScheme}}, {@code {baseHost}},
   * {@code {basePort}}, {@code {basePath}}, {@code {registrationId}} and {@code {action}}. If you
   * do not set this property, the application uses the {@code {baseUrl}/sso-callback} default.
   *
   * <p>The adopters' security-filter-chains document tells you which chain serves that callback,
   * which callers apply the rule, and which values look correct but fall back to the default.
   */
  public @Nullable String getRedirectUri() {
    return redirectUri;
  }

  public void setRedirectUri(final @Nullable String redirectUri) {
    this.redirectUri = redirectUri;
  }

  public List<String> getScope() {
    return scope;
  }

  public void setScope(final List<String> scope) {
    this.scope = scope;
  }

  public @Nullable String getJwkSetUri() {
    return jwkSetUri;
  }

  public void setJwkSetUri(final @Nullable String jwkSetUri) {
    this.jwkSetUri = jwkSetUri;
  }

  public @Nullable List<String> getAdditionalJwkSetUris() {
    return additionalJwkSetUris;
  }

  public void setAdditionalJwkSetUris(final @Nullable List<String> additionalJwkSetUris) {
    this.additionalJwkSetUris = additionalJwkSetUris;
  }

  public @Nullable String getAuthorizationUri() {
    return authorizationUri;
  }

  public void setAuthorizationUri(final @Nullable String authorizationUri) {
    this.authorizationUri = authorizationUri;
  }

  public @Nullable String getEndSessionEndpointUri() {
    return endSessionEndpointUri;
  }

  public void setEndSessionEndpointUri(final @Nullable String endSessionEndpointUri) {
    this.endSessionEndpointUri = endSessionEndpointUri;
  }

  /**
   * The provider's RFC 7009 token revocation endpoint, used at logout to revoke the session's
   * refresh token (ADR-0036). Issuer discovery already supplies this as {@code
   * revocation_endpoint}, so it only needs setting when endpoints are configured explicitly.
   * Leaving it unset on a provider that publishes none, as MS Entra does, skips revocation.
   */
  public @Nullable String getRevocationEndpointUri() {
    return revocationEndpointUri;
  }

  public void setRevocationEndpointUri(final @Nullable String revocationEndpointUri) {
    this.revocationEndpointUri = revocationEndpointUri;
  }

  /**
   * Whether to revoke this provider's refresh token at logout (ADR-0036). Enabled by default.
   *
   * <p>The opt-out exists because the endpoint is usually discovered rather than configured: an IdP
   * that publishes {@code revocation_endpoint} turns revocation on for a deployment that never
   * asked for it, so the presence of an endpoint cannot stand in for operator intent. Disabling
   * wins over a configured {@code revocation-endpoint-uri} and suppresses a discovered endpoint
   * too.
   */
  public boolean isRevocationEnabled() {
    return revocationEnabled;
  }

  public void setRevocationEnabled(final boolean revocationEnabled) {
    this.revocationEnabled = revocationEnabled;
  }

  public @Nullable String getTokenUri() {
    return tokenUri;
  }

  public void setTokenUri(final @Nullable String tokenUri) {
    this.tokenUri = tokenUri;
  }

  public @Nullable String getUserInfoUri() {
    return userInfoUri;
  }

  public void setUserInfoUri(final @Nullable String userInfoUri) {
    this.userInfoUri = userInfoUri;
  }

  public AuthorizeRequestConfiguration getAuthorizeRequest() {
    return authorizeRequestConfiguration;
  }

  public void setAuthorizeRequest(
      final AuthorizeRequestConfiguration authorizeRequestConfiguration) {
    this.authorizeRequestConfiguration = authorizeRequestConfiguration;
  }

  public @Nullable Set<String> getAudiences() {
    return audiences;
  }

  public void setAudiences(final @Nullable Set<String> audiences) {
    this.audiences = audiences;
  }

  /**
   * The {@code username-claim} of this configuration only. A named provider uses the value of the
   * default slot ({@code oidc.*}) for a claim that it does not set, but this getter gives the
   * default for such a claim. To get the claim that applies to a provider, use {@link
   * io.camunda.security.api.model.config.AuthenticationConfiguration#getPrincipalClaims(String)} or
   * {@link
   * io.camunda.security.api.model.config.AuthenticationConfiguration#defaultPrincipalClaims()}.
   */
  public String getUsernameClaim() {
    return usernameClaim;
  }

  public void setUsernameClaim(final String usernameClaim) {
    this.usernameClaim = usernameClaim;
    usernameClaimSet = true;
  }

  /**
   * @return {@code true} when the configuration sets {@code username-claim}, also to its default
   */
  public boolean isUsernameClaimSet() {
    return usernameClaimSet;
  }

  /**
   * The {@code client-id-claim} of this configuration only. A named provider uses the value of the
   * default slot ({@code oidc.*}) for a claim that it does not set, but this getter gives the
   * default for such a claim. To get the claim that applies to a provider, use {@link
   * io.camunda.security.api.model.config.AuthenticationConfiguration#getPrincipalClaims(String)} or
   * {@link
   * io.camunda.security.api.model.config.AuthenticationConfiguration#defaultPrincipalClaims()}.
   */
  public @Nullable String getClientIdClaim() {
    return clientIdClaim;
  }

  public void setClientIdClaim(final @Nullable String clientIdClaim) {
    this.clientIdClaim = clientIdClaim;
    clientIdClaimSet = true;
  }

  /**
   * @return {@code true} when the configuration sets {@code client-id-claim}, also to {@code null}
   */
  public boolean isClientIdClaimSet() {
    return clientIdClaimSet;
  }

  public @Nullable String getOrganizationId() {
    return organizationId;
  }

  public void setOrganizationId(final @Nullable String organizationId) {
    this.organizationId = organizationId;
  }

  public @Nullable String getGroupsClaim() {
    return groupsClaim;
  }

  public void setGroupsClaim(final @Nullable String groupsClaim) {
    OidcGroupsClaimValidator.validate(groupsClaim);
    this.groupsClaim = groupsClaim;
  }

  public boolean isGroupsClaimConfigured() {
    return groupsClaim != null && !groupsClaim.isBlank();
  }

  /**
   * The {@code prefer-username-claim} of this configuration only. A named provider uses the value
   * of the default slot ({@code oidc.*}) for a claim that it does not set, but this getter gives
   * the default for such a claim. To get the claim that applies to a provider, use {@link
   * io.camunda.security.api.model.config.AuthenticationConfiguration#getPrincipalClaims(String)} or
   * {@link
   * io.camunda.security.api.model.config.AuthenticationConfiguration#defaultPrincipalClaims()}.
   */
  public boolean isPreferUsernameClaim() {
    return preferUsernameClaim;
  }

  public void setPreferUsernameClaim(final boolean preferUsernameClaim) {
    this.preferUsernameClaim = preferUsernameClaim;
    preferUsernameClaimSet = true;
  }

  /**
   * @return {@code true} when the configuration sets {@code prefer-username-claim}, also to {@code
   *     false}
   */
  public boolean isPreferUsernameClaimSet() {
    return preferUsernameClaimSet;
  }

  public boolean isPreferIdTokenClaims() {
    return preferIdTokenClaims;
  }

  public void setPreferIdTokenClaims(final boolean preferIdTokenClaims) {
    this.preferIdTokenClaims = preferIdTokenClaims;
  }

  /**
   * The configured client type, unparsed. CSL reads it case-insensitively and treats a value
   * outside {@link #CLIENT_TYPES} as a contradictory configuration, rather than binding an enum
   * that would fail Spring's binder before CSL can warn (ADR-0029, ADR-0042).
   */
  public String getType() {
    return type;
  }

  public void setType(final String type) {
    this.type = type;
  }

  /**
   * The configured client authentication method, unresolved. A {@code public} registration that
   * sets none defaults to {@link #CLIENT_AUTHENTICATION_METHOD_NONE}, and that default is resolved
   * where the registration is built, not here; see {@link #isClientAuthenticationMethodSet()}.
   */
  public String getClientAuthenticationMethod() {
    return clientAuthenticationMethod;
  }

  public void setClientAuthenticationMethod(final String clientAuthenticationMethod) {
    this.clientAuthenticationMethod = clientAuthenticationMethod;
    clientAuthenticationMethodSet = true;
  }

  /**
   * @return {@code true} when the configuration sets {@code client-authentication-method}, also to
   *     its default
   */
  public boolean isClientAuthenticationMethodSet() {
    return clientAuthenticationMethodSet;
  }

  public AssertionConfiguration getAssertion() {
    return assertionConfiguration;
  }

  public void setAssertion(final AssertionConfiguration assertionConfiguration) {
    this.assertionConfiguration = assertionConfiguration;
  }

  public Duration getClockSkew() {
    return clockSkew;
  }

  public void setClockSkew(final Duration clockSkew) {
    this.clockSkew = clockSkew;
  }

  public boolean isIdpLogoutEnabled() {
    return idpLogoutEnabled;
  }

  public void setIdpLogoutEnabled(final boolean idpLogoutEnabled) {
    this.idpLogoutEnabled = idpLogoutEnabled;
  }

  /**
   * Whether RP-initiated logout asks the IdP to send the browser back to the host afterwards, by
   * submitting the host's post-logout route (see {@code SecurityPathPort#postLogoutRedirectPath()})
   * as {@code post_logout_redirect_uri}. Enabled by default.
   *
   * <p>Disable it for an IdP that cannot have the resulting URL registered as an allowed
   * post-logout redirect. Auth0 matches {@code post_logout_redirect_uri} against its "Allowed
   * Logout URLs" exactly and accepts wildcards only in the subdomain position, never in the path —
   * so a deployment served under a per-tenant or per-cluster path prefix produces a URL no entry
   * can ever match, and Auth0 rejects the whole end-session request with {@code invalid_request}
   * rather than logging the user out.
   *
   * <p>{@link #isIdpLogoutEnabled()} is a separate, currently-unwired flag (no code path reads it
   * since ADR-0009 removed the host-provided {@code LogoutSuccessHandler} bean seam) — it is not an
   * orthogonal "contact the IdP at all" switch this property complements today. Disabling this
   * property still terminates the IdP session; the IdP renders its own logged-out page instead of
   * returning to the host.
   *
   * <p>See ADR-0023 for why this is configuration rather than a {@code SecurityPathPort} method.
   */
  public boolean isPostLogoutRedirectEnabled() {
    return postLogoutRedirectEnabled;
  }

  public void setPostLogoutRedirectEnabled(final boolean postLogoutRedirectEnabled) {
    this.postLogoutRedirectEnabled = postLogoutRedirectEnabled;
  }

  /**
   * The {@code post_logout_redirect_uri} to submit on this provider's RP-initiated logout request,
   * overriding the value CSL composes from the host's post-logout route. Unset by default, meaning
   * the composed value is used.
   *
   * <p>How the value is read depends on its first character:
   *
   * <ul>
   *   <li>Starting with {@code /} — a path, resolved against the chain it belongs to exactly as the
   *       host's own route is: {@code {baseUrl}} + the chain's base path + this path. Use it to
   *       land somewhere other than the host's post-logout route while keeping per-scope
   *       resolution.
   *   <li>Anything else — a URI template passed to Spring Security untouched, so an absolute {@code
   *       https://…} URL or a template such as {@code {baseUrl}/post-logout} both work. Spring
   *       expands {@code {baseUrl}}, {@code {baseScheme}}, {@code {baseHost}}, {@code {basePort}},
   *       {@code {basePath}} and {@code {registrationId}}. Notably this form does <em>not</em> pick
   *       up the chain's base path, which is the point: it is how a deployment served under a
   *       per-cluster prefix asks for a URL its IdP can actually have registered.
   * </ul>
   *
   * <p>Auth0 is the motivating case. It matches {@code post_logout_redirect_uri} against its
   * "Allowed Logout URLs" exactly, accepting wildcards only in the subdomain position and never in
   * the path, so the per-cluster URL CSL composes by default can never match an entry — and Auth0
   * answers the whole end-session request with {@code invalid_request} rather than logging the user
   * out. Setting a registerable URL here fixes that while keeping the redirect, where {@link
   * #isPostLogoutRedirectEnabled()} can only drop it.
   *
   * <p>Resolved per client registration, so each IdP in a multi-provider deployment can carry its
   * own value (or none). See ADR-0026.
   */
  public @Nullable String getPostLogoutRedirectUri() {
    return postLogoutRedirectUri;
  }

  public void setPostLogoutRedirectUri(final @Nullable String postLogoutRedirectUri) {
    this.postLogoutRedirectUri = postLogoutRedirectUri;
  }

  public boolean isUserInfoEnabled() {
    return userInfoEnabled;
  }

  public void setUserInfoEnabled(final boolean userInfoEnabled) {
    this.userInfoEnabled = userInfoEnabled;
  }

  /**
   * Whether a failed UserInfo fetch must fail login instead of degrading to ID-token-only claims.
   * Defaults to {@code false}: the starter's default {@code OidcUserService} degrades on a
   * transport or audience failure and logs a WARN. Set {@code true} for a provider whose
   * authorization-relevant claims (e.g. groups) are only available via UserInfo.
   *
   * <p>Has no effect when {@link #isUserInfoEnabled()} is {@code false} — login then never attempts
   * the call this flag would make mandatory. {@code ScopedClientRegistrationFactory} rejects that
   * combination at startup.
   */
  public boolean isUserInfoRequired() {
    return userInfoRequired;
  }

  public void setUserInfoRequired(final boolean userInfoRequired) {
    this.userInfoRequired = userInfoRequired;
  }

  /**
   * Tells if CSL lists this registration in the public client discovery document (ADR-0056). The
   * default is {@code false}. CSL lists the registration only if it also passes the rules of {@code
   * ScopedClientRegistrationFactory#advertisableRegistrations}. This property does not change the
   * login or the token check.
   */
  public boolean isAdvertise() {
    return advertise;
  }

  public void setAdvertise(final boolean advertise) {
    this.advertise = advertise;
  }

  public OidcUserInfoAugmentationConfiguration getUserInfoAugmentation() {
    return userInfoAugmentation;
  }

  public void setUserInfoAugmentation(
      final OidcUserInfoAugmentationConfiguration userInfoAugmentation) {
    this.userInfoAugmentation = userInfoAugmentation;
  }

  public OidcDiagnosticsConfiguration getDiagnostics() {
    return diagnostics;
  }

  public void setDiagnostics(final OidcDiagnosticsConfiguration diagnostics) {
    this.diagnostics = diagnostics != null ? diagnostics : new OidcDiagnosticsConfiguration();
  }

  /**
   * Returns whether any OIDC property deviates from the default configuration.
   *
   * <p>This includes direct OIDC fields as well as nested assertion/keystore settings. The method
   * is used by higher-level configuration validation to detect when OIDC settings are present and
   * should therefore be considered active.
   *
   * @return {@code true} when at least one property is non-default; {@code false} otherwise
   */
  public boolean isAnyPropertySet() {
    final AssertionConfiguration currentAssertionConfiguration = assertionConfiguration;
    final var currentKeystoreConfiguration =
        currentAssertionConfiguration != null ? currentAssertionConfiguration.getKeystore() : null;
    return issuerUri != null
        || clientId != null
        || clientName != null
        || clientSecret != null
        || !DEFAULT_ID_TOKEN_ALGORITHM.equals(idTokenAlgorithm)
        || !DEFAULT_GRANT_TYPE.equals(grantType)
        || redirectUri != null
        || !DEFAULT_SCOPE.equals(scope)
        || jwkSetUri != null
        || additionalJwkSetUris != null
        || authorizationUri != null
        || endSessionEndpointUri != null
        || revocationEndpointUri != null
        || revocationEnabled != DEFAULT_REVOCATION_ENABLED
        || tokenUri != null
        || userInfoUri != null
        || authorizeRequestConfiguration == null
        || authorizeRequestConfiguration.isSet()
        || !DEFAULT_USERNAME_CLAIM.equals(usernameClaim)
        || audiences != null
        || clientIdClaim != null
        || groupsClaim != null
        || preferUsernameClaim
        || preferIdTokenClaims
        || organizationId != null
        || !CLIENT_AUTHENTICATION_METHOD_CLIENT_SECRET_BASIC.equals(clientAuthenticationMethod)
        || !DEFAULT_CLIENT_TYPE.equals(type)
        || currentAssertionConfiguration == null
        || currentKeystoreConfiguration == null
        || currentKeystoreConfiguration.getPath() != null
        || currentKeystoreConfiguration.getPassword() != null
        || currentKeystoreConfiguration.getKeyAlias() != null
        || currentKeystoreConfiguration.getKeyPassword() != null
        || currentAssertionConfiguration.getKidSource() != KidSource.PUBLIC_KEY
        || currentAssertionConfiguration.getKidDigestAlgorithm() != KidDigestAlgorithm.SHA256
        || currentAssertionConfiguration.getKidEncoding() != KidEncoding.BASE64URL
        || currentAssertionConfiguration.getKidCase() != null
        || !DEFAULT_CLOCK_SKEW.equals(clockSkew)
        || postLogoutRedirectEnabled != DEFAULT_POST_LOGOUT_REDIRECT_ENABLED
        || postLogoutRedirectUri != null
        || userInfoEnabled != DEFAULT_USER_INFO_ENABLED
        || userInfoRequired != DEFAULT_USER_INFO_REQUIRED
        || advertise != DEFAULT_ADVERTISE
        || diagnostics.isEnabled();
  }

  public static Builder builder() {
    return new Builder();
  }

  public static class Builder {
    private @Nullable String issuerUri;
    private @Nullable String clientId;
    private @Nullable String clientName;
    private String registrationId = DEFAULT_REGISTRATION_ID;
    private @Nullable String clientSecret;
    private String idTokenAlgorithm = DEFAULT_ID_TOKEN_ALGORITHM;
    private String grantType = DEFAULT_GRANT_TYPE;
    private @Nullable String redirectUri;
    private List<String> scope = DEFAULT_SCOPE;
    private @Nullable String jwkSetUri;
    private @Nullable List<String> additionalJwkSetUris;
    private @Nullable String authorizationUri;
    private @Nullable String endSessionEndpointUri;
    private @Nullable String revocationEndpointUri;
    private boolean revocationEnabled = DEFAULT_REVOCATION_ENABLED;
    private @Nullable String tokenUri;
    private @Nullable String userInfoUri;
    private AuthorizeRequestConfiguration authorizeRequestConfiguration =
        new AuthorizeRequestConfiguration();
    private @Nullable Set<String> audiences;
    private String usernameClaim = DEFAULT_USERNAME_CLAIM;
    private @Nullable String clientIdClaim;
    private @Nullable String groupsClaim;
    private boolean preferUsernameClaim;
    private boolean usernameClaimSet;
    private boolean clientIdClaimSet;
    private boolean preferUsernameClaimSet;
    private boolean preferIdTokenClaims;
    private @Nullable String organizationId;
    private String type = DEFAULT_CLIENT_TYPE;
    private String clientAuthenticationMethod = CLIENT_AUTHENTICATION_METHOD_CLIENT_SECRET_BASIC;
    private boolean clientAuthenticationMethodSet;
    private AssertionConfiguration assertionConfiguration = new AssertionConfiguration();
    private Duration clockSkew = DEFAULT_CLOCK_SKEW;
    private boolean idpLogoutEnabled = DEFAULT_IDP_LOGOUT_ENABLED;
    private boolean postLogoutRedirectEnabled = DEFAULT_POST_LOGOUT_REDIRECT_ENABLED;
    private @Nullable String postLogoutRedirectUri;
    private boolean userInfoEnabled = DEFAULT_USER_INFO_ENABLED;
    private boolean userInfoRequired = DEFAULT_USER_INFO_REQUIRED;
    private boolean advertise = DEFAULT_ADVERTISE;
    private OidcUserInfoAugmentationConfiguration userInfoAugmentation =
        new OidcUserInfoAugmentationConfiguration();
    private OidcDiagnosticsConfiguration diagnostics = new OidcDiagnosticsConfiguration();

    public Builder issuerUri(final String issuerUri) {
      this.issuerUri = issuerUri;
      return this;
    }

    public Builder clientId(final String clientId) {
      this.clientId = clientId;
      return this;
    }

    public Builder clientName(final String clientName) {
      this.clientName = clientName;
      return this;
    }

    public Builder registrationId(final String registrationId) {
      this.registrationId = registrationId;
      return this;
    }

    public Builder clientSecret(final String clientSecret) {
      this.clientSecret = clientSecret;
      return this;
    }

    public Builder idTokenAlgorithm(final String idTokenAlgorithm) {
      this.idTokenAlgorithm = idTokenAlgorithm;
      return this;
    }

    public Builder grantType(final String grantType) {
      this.grantType = grantType;
      return this;
    }

    public Builder redirectUri(final String redirectUri) {
      this.redirectUri = redirectUri;
      return this;
    }

    public Builder scope(final List<String> scope) {
      this.scope = scope;
      return this;
    }

    public Builder jwkSetUri(final String jwkSetUri) {
      this.jwkSetUri = jwkSetUri;
      return this;
    }

    public Builder additionalJwkSetUris(final List<String> additionalJwkSetUris) {
      this.additionalJwkSetUris = additionalJwkSetUris;
      return this;
    }

    public Builder authorizationUri(final String authorizationUri) {
      this.authorizationUri = authorizationUri;
      return this;
    }

    public Builder endSessionEndpointUri(final String endSessionEndpointUri) {
      this.endSessionEndpointUri = endSessionEndpointUri;
      return this;
    }

    public Builder revocationEndpointUri(final String revocationEndpointUri) {
      this.revocationEndpointUri = revocationEndpointUri;
      return this;
    }

    public Builder revocationEnabled(final boolean revocationEnabled) {
      this.revocationEnabled = revocationEnabled;
      return this;
    }

    public Builder tokenUri(final String tokenUri) {
      this.tokenUri = tokenUri;
      return this;
    }

    public Builder userInfoUri(final String userInfoUri) {
      this.userInfoUri = userInfoUri;
      return this;
    }

    public Builder authorizeRequestConfiguration(
        final AuthorizeRequestConfiguration authorizeRequestConfiguration) {
      this.authorizeRequestConfiguration = authorizeRequestConfiguration;
      return this;
    }

    public Builder audiences(final Set<String> audiences) {
      this.audiences = audiences;
      return this;
    }

    public Builder usernameClaim(final String usernameClaim) {
      this.usernameClaim = usernameClaim;
      usernameClaimSet = true;
      return this;
    }

    public Builder clientIdClaim(final String clientIdClaim) {
      this.clientIdClaim = clientIdClaim;
      clientIdClaimSet = true;
      return this;
    }

    public Builder groupsClaim(final String groupsClaim) {
      OidcGroupsClaimValidator.validate(groupsClaim);
      this.groupsClaim = groupsClaim;
      return this;
    }

    public Builder preferUsernameClaim(final boolean preferUsernameClaim) {
      this.preferUsernameClaim = preferUsernameClaim;
      preferUsernameClaimSet = true;
      return this;
    }

    public Builder preferIdTokenClaims(final boolean preferIdTokenClaims) {
      this.preferIdTokenClaims = preferIdTokenClaims;
      return this;
    }

    public Builder organizationId(final String organizationId) {
      this.organizationId = organizationId;
      return this;
    }

    public Builder type(final String type) {
      this.type = type;
      return this;
    }

    public Builder clientAuthenticationMethod(final String clientAuthenticationMethod) {
      this.clientAuthenticationMethod = clientAuthenticationMethod;
      clientAuthenticationMethodSet = true;
      return this;
    }

    public Builder assertionConfiguration(final AssertionConfiguration assertionConfiguration) {
      this.assertionConfiguration = assertionConfiguration;
      return this;
    }

    public Builder clockSkew(final Duration clockSkew) {
      this.clockSkew = clockSkew;
      return this;
    }

    public Builder idpLogoutEnabled(final boolean idpLogoutEnabled) {
      this.idpLogoutEnabled = idpLogoutEnabled;
      return this;
    }

    public Builder postLogoutRedirectEnabled(final boolean postLogoutRedirectEnabled) {
      this.postLogoutRedirectEnabled = postLogoutRedirectEnabled;
      return this;
    }

    public Builder postLogoutRedirectUri(final String postLogoutRedirectUri) {
      this.postLogoutRedirectUri = postLogoutRedirectUri;
      return this;
    }

    public Builder userInfoEnabled(final boolean userInfoEnabled) {
      this.userInfoEnabled = userInfoEnabled;
      return this;
    }

    public Builder userInfoRequired(final boolean userInfoRequired) {
      this.userInfoRequired = userInfoRequired;
      return this;
    }

    public Builder advertise(final boolean advertise) {
      this.advertise = advertise;
      return this;
    }

    public Builder userInfoAugmentation(
        final OidcUserInfoAugmentationConfiguration userInfoAugmentation) {
      this.userInfoAugmentation = userInfoAugmentation;
      return this;
    }

    public OidcConfiguration build() {
      final OidcConfiguration config = new OidcConfiguration();
      config.setIssuerUri(issuerUri);
      config.setClientId(clientId);
      config.setClientName(clientName);
      config.setRegistrationId(registrationId);
      config.setClientSecret(clientSecret);
      config.setIdTokenAlgorithm(idTokenAlgorithm);
      config.setGrantType(grantType);
      config.setRedirectUri(redirectUri);
      config.setEndSessionEndpointUri(endSessionEndpointUri);
      config.setRevocationEndpointUri(revocationEndpointUri);
      config.setRevocationEnabled(revocationEnabled);
      config.setScope(scope);
      config.setJwkSetUri(jwkSetUri);
      config.setAdditionalJwkSetUris(additionalJwkSetUris);
      config.setAuthorizationUri(authorizationUri);
      config.setTokenUri(tokenUri);
      config.setUserInfoUri(userInfoUri);
      config.setAuthorizeRequest(authorizeRequestConfiguration);
      config.setAudiences(audiences);
      if (usernameClaimSet) {
        config.setUsernameClaim(usernameClaim);
      }
      if (clientIdClaimSet) {
        config.setClientIdClaim(clientIdClaim);
      }
      config.setGroupsClaim(groupsClaim);
      if (preferUsernameClaimSet) {
        config.setPreferUsernameClaim(preferUsernameClaim);
      }
      config.setPreferIdTokenClaims(preferIdTokenClaims);
      config.setOrganizationId(organizationId);
      config.setType(type);
      if (clientAuthenticationMethodSet) {
        config.setClientAuthenticationMethod(clientAuthenticationMethod);
      }
      config.setAssertion(assertionConfiguration);
      config.setClockSkew(clockSkew);
      config.setIdpLogoutEnabled(idpLogoutEnabled);
      config.setPostLogoutRedirectEnabled(postLogoutRedirectEnabled);
      config.setPostLogoutRedirectUri(postLogoutRedirectUri);
      config.setUserInfoEnabled(userInfoEnabled);
      config.setUserInfoRequired(userInfoRequired);
      config.setAdvertise(advertise);
      config.setUserInfoAugmentation(userInfoAugmentation);
      config.setDiagnostics(diagnostics);
      return config;
    }
  }
}
