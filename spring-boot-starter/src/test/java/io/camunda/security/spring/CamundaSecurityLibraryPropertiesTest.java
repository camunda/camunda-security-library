/*
 * Copyright Camunda Services GmbH and/or licensed to Camunda Services GmbH under
 * one or more contributor license agreements. See the NOTICE file distributed
 * with this work for additional information regarding copyright ownership.
 * Licensed under the Camunda License 1.0. You may not use this file
 * except in compliance with the Camunda License 1.0.
 */
package io.camunda.security.spring;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.tuple;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import io.camunda.security.api.model.config.AuthenticationConfiguration;
import io.camunda.security.api.model.config.headers.CspDirective;
import io.camunda.security.api.model.config.oidc.OidcProvidersConfiguration;
import java.time.Duration;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.core.env.StandardEnvironment;
import org.springframework.core.env.SystemEnvironmentPropertySource;

class CamundaSecurityLibraryPropertiesTest {

  private static final String CSP_PROPERTY =
      "camunda.security.http-headers.content-security-policy.";
  private static final String CSP_PREFIX = CSP_PROPERTY + "additional-sources.";

  private final ApplicationContextRunner runner =
      new ApplicationContextRunner()
          .withConfiguration(AutoConfigurations.of(CamundaSecurityConfiguration.class));

  @Test
  void shouldValidateNestedOidcAssertionConfigurationAfterBinding() {
    runner
        .withPropertyValues(
            "camunda.security.authentication.oidc.assertion.kid-encoding=BASE64URL",
            "camunda.security.authentication.oidc.assertion.kid-case=LOWER")
        .run(
            context -> {
              assertThat(context).hasFailed();
              assertThat(context.getStartupFailure())
                  .hasRootCauseInstanceOf(IllegalStateException.class)
                  .hasRootCauseMessage("kidCase can only be set when kidEncoding is HEX");
            });
  }

  /**
   * The assertion check runs in {@code @PostConstruct}, where a throw stops the start. A block that
   * CSL drops must not reach it (ADR-0042, ADR-0029).
   */
  @Test
  void shouldNotValidateTheAssertionConfigurationOfADroppedFlatBlock() {
    runner
        .withPropertyValues(
            "camunda.security.authentication.oidc.type=public",
            "camunda.security.authentication.oidc.client-secret=s3cret",
            "camunda.security.authentication.oidc.assertion.kid-encoding=BASE64URL",
            "camunda.security.authentication.oidc.assertion.kid-case=LOWER")
        .run(context -> assertThat(context).hasNotFailed());
  }

  @Test
  void shouldNotLetADroppedProviderStopTheStartOfAValidOne() {
    runner
        .withPropertyValues(
            "camunda.security.authentication.providers.oidc.dropped.type=public",
            "camunda.security.authentication.providers.oidc.dropped.client-secret=s3cret",
            "camunda.security.authentication.providers.oidc.dropped.assertion.kid-encoding=BASE64URL",
            "camunda.security.authentication.providers.oidc.dropped.assertion.kid-case=LOWER",
            "camunda.security.authentication.providers.oidc.valid.client-id=valid-client",
            "camunda.security.authentication.providers.oidc.valid.issuer-uri=https://idp.example.com")
        .run(
            context -> {
              assertThat(context).hasNotFailed();
              final var properties = context.getBean(CamundaSecurityLibraryProperties.class);
              assertThat(properties.getAuthentication().getProviders().getOidc())
                  .containsKeys("dropped", "valid");
            });
  }

  @Test
  void shouldStillValidateTheAssertionConfigurationOfAUsableProvider() {
    runner
        .withPropertyValues(
            "camunda.security.authentication.providers.oidc.valid.client-id=valid-client",
            "camunda.security.authentication.providers.oidc.valid.assertion.kid-encoding=BASE64URL",
            "camunda.security.authentication.providers.oidc.valid.assertion.kid-case=LOWER")
        .run(
            context -> {
              assertThat(context).hasFailed();
              assertThat(context.getStartupFailure())
                  .hasRootCauseInstanceOf(IllegalStateException.class)
                  .hasRootCauseMessage("kidCase can only be set when kidEncoding is HEX");
            });
  }

  @Test
  void shouldDefaultProvidersOidcToEmptyMap() {
    runner.run(
        context -> {
          final var properties = context.getBean(CamundaSecurityLibraryProperties.class);
          assertThat(properties.getAuthentication().getProviders()).isNotNull();
          assertThat(properties.getAuthentication().getProviders().getOidc()).isEmpty();
        });
  }

  @Test
  void shouldDefaultPersistentSessionToDisabled() {
    runner.run(
        context -> {
          final var properties = context.getBean(CamundaSecurityLibraryProperties.class);
          assertThat(properties.getSession()).isNotNull();
          assertThat(properties.getSession().getPersistent().isEnabled()).isFalse();
        });
  }

  @Test
  void shouldBindPersistentSessionEnabled() {
    runner
        .withPropertyValues("camunda.security.session.persistent.enabled=true")
        .run(
            context -> {
              final var properties = context.getBean(CamundaSecurityLibraryProperties.class);
              assertThat(properties.getSession().getPersistent().isEnabled()).isTrue();
            });
  }

  @Test
  void shouldDefaultMaxInactiveIntervalToThirtyMinutes() {
    runner.run(
        context -> {
          final var properties = context.getBean(CamundaSecurityLibraryProperties.class);
          assertThat(properties.getSession().getMaxInactiveInterval())
              .isEqualTo(java.time.Duration.ofMinutes(30));
        });
  }

  @Test
  void shouldBindMaxInactiveIntervalUsingRelaxedDurationSyntax() {
    runner
        .withPropertyValues("camunda.security.session.max-inactive-interval=45m")
        .run(
            context -> {
              final var properties = context.getBean(CamundaSecurityLibraryProperties.class);
              assertThat(properties.getSession().getMaxInactiveInterval())
                  .isEqualTo(java.time.Duration.ofMinutes(45));
            });
  }

  @Test
  void shouldFailFastOnNonPositiveMaxInactiveInterval() {
    runner
        .withPropertyValues("camunda.security.session.max-inactive-interval=0s")
        .run(
            context -> {
              assertThat(context).hasFailed();
              assertThat(context.getStartupFailure())
                  .hasRootCauseInstanceOf(IllegalArgumentException.class)
                  .rootCause()
                  .hasMessageContaining("must be a positive duration");
            });
  }

  @Test
  void shouldDefaultHeartbeatToDisabled() {
    runner.run(
        context -> {
          final var properties = context.getBean(CamundaSecurityLibraryProperties.class);
          assertThat(properties.getSession().getHeartbeat().isEnabled()).isFalse();
        });
  }

  @Test
  void shouldBindHeartbeatEnabled() {
    runner
        .withPropertyValues("camunda.security.session.heartbeat.enabled=true")
        .run(
            context -> {
              final var properties = context.getBean(CamundaSecurityLibraryProperties.class);
              assertThat(properties.getSession().getHeartbeat().isEnabled()).isTrue();
            });
  }

  @Test
  void shouldWarnWhenHeartbeatEnabledWithTooShortMaxInactiveInterval() {
    final var appender = attachAppender();
    try {
      runner
          .withPropertyValues(
              "camunda.security.session.heartbeat.enabled=true",
              "camunda.security.session.max-inactive-interval=60s")
          .run(context -> assertThat(context).hasNotFailed());
    } finally {
      detachAppender(appender);
    }

    assertThat(appender.list)
        .anySatisfy(
            event -> {
              assertThat(event.getLevel()).isEqualTo(Level.WARN);
              assertThat(event.getFormattedMessage())
                  .contains("max-inactive-interval is set to")
                  .contains("heartbeat.enabled=true");
            });
  }

  @Test
  void shouldNotWarnWhenHeartbeatEnabledWithLongEnoughMaxInactiveInterval() {
    final var appender = attachAppender();
    try {
      runner
          .withPropertyValues(
              "camunda.security.session.heartbeat.enabled=true",
              "camunda.security.session.max-inactive-interval=10m")
          .run(context -> assertThat(context).hasNotFailed());
    } finally {
      detachAppender(appender);
    }

    assertThat(appender.list)
        .noneSatisfy(
            event -> assertThat(event.getFormattedMessage()).contains("max-inactive-interval"));
  }

  @Test
  void shouldNotWarnWhenHeartbeatDisabledEvenWithShortMaxInactiveInterval() {
    final var appender = attachAppender();
    try {
      runner
          .withPropertyValues("camunda.security.session.max-inactive-interval=60s")
          .run(context -> assertThat(context).hasNotFailed());
    } finally {
      detachAppender(appender);
    }

    assertThat(appender.list)
        .noneSatisfy(
            event -> assertThat(event.getFormattedMessage()).contains("max-inactive-interval"));
  }

  private static ListAppender<ILoggingEvent> attachAppender() {
    final Logger logger = (Logger) LoggerFactory.getLogger(CamundaSecurityLibraryProperties.class);
    final ListAppender<ILoggingEvent> appender = new ListAppender<>();
    appender.start();
    logger.addAppender(appender);
    return appender;
  }

  private static void detachAppender(final ListAppender<ILoggingEvent> appender) {
    final Logger logger = (Logger) LoggerFactory.getLogger(CamundaSecurityLibraryProperties.class);
    logger.detachAppender(appender);
    appender.stop();
  }

  @Test
  void shouldRestoreEmptyProvidersWhenSetterCalledWithNull() {
    final var authentication = new AuthenticationConfiguration();
    authentication.setProviders(null);
    assertThat(authentication.getProviders()).isNotNull();
    assertThat(authentication.getProviders().getOidc()).isEmpty();
  }

  @Test
  void shouldRestoreEmptyOidcMapWhenProvidersSetterCalledWithNull() {
    final var providers = new OidcProvidersConfiguration();
    providers.setOidc(null);
    assertThat(providers.getOidc()).isNotNull().isEmpty();
  }

  @Test
  void shouldBindSingleProviderUnderProvidersOidc() {
    runner
        .withPropertyValues(
            "camunda.security.authentication.providers.oidc.foo.client-id=abc",
            "camunda.security.authentication.providers.oidc.foo.issuer-uri=https://example.com")
        .run(
            context -> {
              final var properties = context.getBean(CamundaSecurityLibraryProperties.class);
              final var providers = properties.getAuthentication().getProviders().getOidc();
              assertThat(providers).containsOnlyKeys("foo");
              assertThat(providers.get("foo").getClientId()).isEqualTo("abc");
              assertThat(providers.get("foo").getIssuerUri()).isEqualTo("https://example.com");
            });
  }

  @Test
  void shouldBindMultipleProvidersUnderProvidersOidc() {
    runner
        .withPropertyValues(
            "camunda.security.authentication.providers.oidc.keycloak.client-id=kc-id",
            "camunda.security.authentication.providers.oidc.keycloak.issuer-uri=https://kc.example.com",
            "camunda.security.authentication.providers.oidc.azure.client-id=az-id",
            "camunda.security.authentication.providers.oidc.azure.issuer-uri=https://az.example.com")
        .run(
            context -> {
              final var properties = context.getBean(CamundaSecurityLibraryProperties.class);
              final var providers = properties.getAuthentication().getProviders().getOidc();
              assertThat(providers).containsOnlyKeys("keycloak", "azure");
              assertThat(providers.get("keycloak").getClientId()).isEqualTo("kc-id");
              assertThat(providers.get("azure").getClientId()).isEqualTo("az-id");
            });
  }

  @Test
  void shouldStillBindFlatOidcShape() {
    runner
        .withPropertyValues(
            "camunda.security.authentication.oidc.client-id=flat-id",
            "camunda.security.authentication.oidc.issuer-uri=https://flat.example.com")
        .run(
            context -> {
              final var properties = context.getBean(CamundaSecurityLibraryProperties.class);
              assertThat(properties.getAuthentication().getOidc().getClientId())
                  .isEqualTo("flat-id");
              assertThat(properties.getAuthentication().getOidc().getIssuerUri())
                  .isEqualTo("https://flat.example.com");
              assertThat(properties.getAuthentication().getProviders().getOidc()).isEmpty();
            });
  }

  @Test
  void shouldAllowBothFlatAndProvidersShapesToBindWithoutFailing() {
    runner
        .withPropertyValues(
            "camunda.security.authentication.oidc.client-id=flat-id",
            "camunda.security.authentication.providers.oidc.foo.client-id=foo-id")
        .run(
            context -> {
              assertThat(context).hasNotFailed();
              final var properties = context.getBean(CamundaSecurityLibraryProperties.class);
              assertThat(properties.getAuthentication().getOidc().getClientId())
                  .isEqualTo("flat-id");
              assertThat(
                      properties
                          .getAuthentication()
                          .getProviders()
                          .getOidc()
                          .get("foo")
                          .getClientId())
                  .isEqualTo("foo-id");
            });
  }

  @Test
  void shouldAcceptIdWithTilde() {
    runner.run(
        context -> {
          final var securityConfiguration = context.getBean(CamundaSecurityLibraryProperties.class);
          final var pattern = securityConfiguration.getCompiledIdValidationPattern();

          assertThat(pattern.matcher("id_with_special_char~").matches()).isTrue();
        });
  }

  @Test
  void shouldDenyIdWithExclamationMark() {
    runner.run(
        context -> {
          final var securityConfiguration = context.getBean(CamundaSecurityLibraryProperties.class);
          final var pattern = securityConfiguration.getCompiledIdValidationPattern();

          assertThat(pattern.matcher("id_with_not_allowed_special_char!").matches()).isFalse();
        });
  }

  @Test
  void shouldFailFastWhenIdValidationPatternIsInvalidRegex() {
    runner
        .withPropertyValues("camunda.security.id-validation-pattern=[")
        .run(
            context -> {
              assertThat(context).hasFailed();
              assertThat(context.getStartupFailure())
                  .hasCauseInstanceOf(IllegalStateException.class);
              assertThat(context.getStartupFailure().getCause())
                  .hasMessage("Invalid regex for camunda.security.id-validation-pattern: [");
            });
  }

  @Test
  void shouldFailFastWhenIdValidationPatternIsNull() throws Exception {
    final var properties = new CamundaSecurityLibraryProperties();
    final var field =
        CamundaSecurityLibraryProperties.class.getDeclaredField("idValidationPattern");
    field.setAccessible(true);
    field.set(properties, null);

    assertThatThrownBy(properties::validate)
        .isInstanceOf(IllegalStateException.class)
        .hasMessage("camunda.security.id-validation-pattern must not be null");
  }

  @Test
  void shouldReturnPermissiveGroupPatternWhenGroupsClaimIsConfigured() {
    runner
        .withPropertyValues("camunda.security.authentication.oidc.groups-claim=groups")
        .run(
            context -> {
              final var properties = context.getBean(CamundaSecurityLibraryProperties.class);
              final var pattern = properties.getCompiledGroupIdValidationPattern();

              assertThat(pattern.pattern())
                  .isEqualTo(
                      CamundaSecurityLibraryProperties.DEFAULT_EXTERNAL_ID_PATTERN.pattern());
              assertThat(pattern.matcher("any!value@with#special$chars").matches()).isTrue();
            });
  }

  @Test
  void shouldReturnIdValidationPatternForGroupsWhenGroupsClaimIsNotConfigured() {
    runner.run(
        context -> {
          final var properties = context.getBean(CamundaSecurityLibraryProperties.class);
          final var groupPattern = properties.getCompiledGroupIdValidationPattern();

          assertThat(groupPattern.pattern())
              .isEqualTo(properties.getCompiledIdValidationPattern().pattern());
          assertThat(groupPattern.matcher("valid-id_123").matches()).isTrue();
          assertThat(groupPattern.matcher("invalid!id").matches()).isFalse();
        });
  }

  @Test
  void shouldBindInitializationConfigurationProperties() {
    runner
        .withPropertyValues(
            "camunda.security.initialization.users[0].username=testuser",
            "camunda.security.initialization.users[0].password=pwd123",
            "camunda.security.initialization.users[0].name=Test User",
            "camunda.security.initialization.users[0].email=test@example.com")
        .run(
            context -> {
              final var properties = context.getBean(CamundaSecurityLibraryProperties.class);
              final var initialization = properties.getInitialization();

              assertThat(initialization.getUsers()).hasSize(1);
              final var user = initialization.getUsers().get(0);
              assertThat(user.getUsername()).isEqualTo("testuser");
              assertThat(user.getPassword()).isEqualTo("pwd123");
              assertThat(user.getName()).isEqualTo("Test User");
              assertThat(user.getEmail()).isEqualTo("test@example.com");
            });
  }

  @Test
  void shouldBindMultipleInitializationEntitiesWithNesting() {
    runner
        .withPropertyValues(
            "camunda.security.initialization.users[0].username=user1",
            "camunda.security.initialization.roles[0].role-id=admin",
            "camunda.security.initialization.roles[0].name=Administrator",
            "camunda.security.initialization.tenants[0].tenant-id=tenant1",
            "camunda.security.initialization.tenants[0].name=Tenant One")
        .run(
            context -> {
              final var properties = context.getBean(CamundaSecurityLibraryProperties.class);
              final var init = properties.getInitialization();

              assertThat(init.getUsers()).hasSize(1).extracting("username").contains("user1");
              assertThat(init.getRoles())
                  .hasSize(1)
                  .extracting("roleId", "name")
                  .contains(tuple("admin", "Administrator"));
              assertThat(init.getTenants())
                  .hasSize(1)
                  .extracting("tenantId", "name")
                  .contains(tuple("tenant1", "Tenant One"));
            });
  }

  @Test
  void shouldDefaultWebappEnabledToTrue() {
    runner.run(
        context -> {
          final var properties = context.getBean(CamundaSecurityLibraryProperties.class);
          assertThat(properties.getAuthentication().isWebappEnabled()).isTrue();
        });
  }

  @Test
  void shouldBindWebappEnabledFalse() {
    runner
        .withPropertyValues("camunda.security.authentication.webapp-enabled=false")
        .run(
            context -> {
              final var properties = context.getBean(CamundaSecurityLibraryProperties.class);
              assertThat(properties.getAuthentication().isWebappEnabled()).isFalse();
            });
  }

  @Test
  void shouldUseTheSessionIdleTimeoutAsOidcAuthorizeMaxAgeInSaas() {
    runner
        .withPropertyValues(
            "camunda.security.saas.organization-id=org",
            "camunda.security.saas.cluster-id=cluster",
            "camunda.security.session.max-inactive-interval=45m")
        .run(
            context -> {
              final var properties = context.getBean(CamundaSecurityLibraryProperties.class);
              assertThat(properties.oidcAuthorizeMaxAge()).isEqualTo(Duration.ofMinutes(45));
            });
  }

  @Test
  void shouldNotSetOidcAuthorizeMaxAgeOutsideSaas() {
    runner.run(
        context -> {
          final var properties = context.getBean(CamundaSecurityLibraryProperties.class);
          assertThat(properties.oidcAuthorizeMaxAge()).isNull();
        });
  }

  @Test
  void shouldBindTheClientTypeInBothShapes() {
    runner
        .withPropertyValues(
            "camunda.security.authentication.oidc.client-id=flat-id",
            "camunda.security.authentication.oidc.type=hybrid",
            "camunda.security.authentication.providers.oidc.cli.client-id=cli-id",
            "camunda.security.authentication.providers.oidc.cli.type=public")
        .run(
            context -> {
              final var authentication =
                  context.getBean(CamundaSecurityLibraryProperties.class).getAuthentication();
              assertThat(authentication.getOidc().getType()).isEqualTo("hybrid");
              assertThat(authentication.getProviders().getOidc().get("cli").getType())
                  .isEqualTo("public");
            });
  }

  @Test
  void shouldDefaultAdvertiseToFalseInBothShapes() {
    runner
        .withPropertyValues(
            "camunda.security.authentication.oidc.client-id=flat-id",
            "camunda.security.authentication.providers.oidc.cli.client-id=cli-id")
        .run(
            context -> {
              final var authentication =
                  context.getBean(CamundaSecurityLibraryProperties.class).getAuthentication();
              assertThat(authentication.getOidc().isAdvertise()).isFalse();
              assertThat(authentication.getProviders().getOidc().get("cli").isAdvertise())
                  .isFalse();
            });
  }

  @Test
  void shouldBindAdvertiseInBothShapes() {
    runner
        .withPropertyValues(
            "camunda.security.authentication.oidc.client-id=flat-id",
            "camunda.security.authentication.oidc.advertise=true",
            "camunda.security.authentication.providers.oidc.cli.client-id=cli-id",
            "camunda.security.authentication.providers.oidc.cli.advertise=true")
        .run(
            context -> {
              final var authentication =
                  context.getBean(CamundaSecurityLibraryProperties.class).getAuthentication();
              assertThat(authentication.getOidc().isAdvertise()).isTrue();
              assertThat(authentication.getProviders().getOidc().get("cli").isAdvertise()).isTrue();
            });
  }

  @Test
  void shouldBindOutboundClientsMap() {
    new ApplicationContextRunner()
        .withConfiguration(AutoConfigurations.of(CamundaSecurityConfiguration.class))
        .withPropertyValues(
            "camunda.security.client.hub.oidc.token-uri=https://idp.example.com/token",
            "camunda.security.client.hub.oidc.client-id=c",
            "camunda.security.client.hub.oidc.client-secret=s",
            "camunda.security.client.hub.oidc.scopes[0]=read",
            "camunda.security.client.hub.oidc.scopes[1]=write",
            "camunda.security.client.hub.oidc.connect-timeout=3s",
            "camunda.security.client.hub.oidc.read-timeout=5s",
            "camunda.security.client.hub.oidc.request-timeout=20s",
            "camunda.security.client.ops.basic.username=ops",
            "camunda.security.client.ops.basic.password=pw")
        .run(
            context -> {
              final var clients =
                  context.getBean(CamundaSecurityLibraryProperties.class).getClient();
              assertThat(clients).containsOnlyKeys("hub", "ops");
              final var oidc = clients.get("hub").getOidc();
              assertThat(oidc.getTokenUri()).isEqualTo("https://idp.example.com/token");
              assertThat(oidc.getScopes()).containsExactly("read", "write");
              assertThat(oidc.getConnectTimeout()).isEqualTo(Duration.ofSeconds(3));
              assertThat(oidc.getReadTimeout()).isEqualTo(Duration.ofSeconds(5));
              assertThat(oidc.getRequestTimeout()).isEqualTo(Duration.ofSeconds(20));
              assertThat(clients.get("hub").getBasic()).isNull();
              assertThat(clients.get("ops").getBasic().getUsername()).isEqualTo("ops");
              assertThat(clients.get("ops").getBasic().getPassword()).isEqualTo("pw");
            });
  }

  @Test
  void shouldDefaultTheClientTypeToConfidential() {
    runner
        .withPropertyValues(
            "camunda.security.authentication.oidc.client-id=flat-id",
            "camunda.security.authentication.providers.oidc.cli.client-id=cli-id")
        .run(
            context -> {
              final var authentication =
                  context.getBean(CamundaSecurityLibraryProperties.class).getAuthentication();
              assertThat(authentication.getOidc().getType()).isEqualTo("confidential");
              assertThat(authentication.getProviders().getOidc().get("cli").getType())
                  .isEqualTo("confidential");
            });
  }

  /**
   * ADR-0042, decision 2: {@code type} binds as a string, so an unknown value reaches CSL instead
   * of failing Spring's binder, and CSL warns about it rather than stopping the start (ADR-0029).
   */
  @Test
  void shouldNotFailTheContextForAnUnknownClientType() {
    runner
        .withPropertyValues(
            "camunda.security.authentication.oidc.client-id=flat-id",
            "camunda.security.authentication.oidc.type=semi-public")
        .run(
            context -> {
              assertThat(context).hasNotFailed();
              assertThat(
                      context
                          .getBean(CamundaSecurityLibraryProperties.class)
                          .getAuthentication()
                          .getOidc()
                          .getType())
                  .isEqualTo("semi-public");
            });
  }

  @Test
  void shouldRestoreEmptyClientMapWhenSetterCalledWithNull() {
    final var properties = new CamundaSecurityLibraryProperties();
    assertThat(properties.getClient()).isEmpty();
    properties.setClient(null);
    assertThat(properties.getClient()).isNotNull().isEmpty();
  }

  @Test
  void shouldBindAdditionalCspSourcesByKebabCaseDirective() {
    runner
        .withPropertyValues(CSP_PREFIX + "connect-src[0]=https://a.example")
        .run(
            context -> {
              assertThat(context).hasNotFailed();
              assertThat(
                      cspAdditionalSources(context.getBean(CamundaSecurityLibraryProperties.class)))
                  .containsOnlyKeys(CspDirective.CONNECT_SRC)
                  .containsEntry(CspDirective.CONNECT_SRC, java.util.List.of("https://a.example"));
            });
  }

  @Test
  void shouldBindAdditionalCspSourcesFromTheEnvironmentVariableForm() {
    runner
        .withInitializer(
            context ->
                context
                    .getEnvironment()
                    .getPropertySources()
                    .addFirst(
                        new SystemEnvironmentPropertySource(
                            StandardEnvironment.SYSTEM_ENVIRONMENT_PROPERTY_SOURCE_NAME,
                            Map.of(
                                "CAMUNDA_SECURITY_HTTPHEADERS_CONTENTSECURITYPOLICY_ADDITIONALSOURCES_CONNECTSRC_0",
                                "https://a.example"))))
        .run(
            context -> {
              assertThat(context).hasNotFailed();
              assertThat(
                      cspAdditionalSources(context.getBean(CamundaSecurityLibraryProperties.class)))
                  .containsEntry(CspDirective.CONNECT_SRC, java.util.List.of("https://a.example"));
            });
  }

  @Test
  void shouldFailStartupForAnUnknownCspDirective() {
    runner
        .withPropertyValues(CSP_PREFIX + "conect-src[0]=https://a.example")
        .run(context -> assertThat(context).hasFailed());
  }

  @ParameterizedTest
  @CsvSource(
      delimiter = '|',
      textBlock =
          """
          connect-src[0]=a,b      | a,b
          connect-src[0]=a;b      | a;b
          connect-src[0]=a b      | a b
          connect-src[0]=a.example; script-src * | a.example; script-src *
          """)
  void shouldFailStartupForAnInvalidCspSource(final String property, final String value) {
    runner
        .withPropertyValues(CSP_PREFIX + property)
        .run(
            context -> {
              assertThat(context).hasFailed();
              assertThat(context.getStartupFailure())
                  .hasRootCauseInstanceOf(IllegalArgumentException.class)
                  .rootCause()
                  .hasMessageContaining("additional-sources.connect-src")
                  .hasMessageContaining("'" + value + "'");
              assertThat(context.getStartupFailure().getCause())
                  .hasMessageContaining(CSP_PROPERTY + "additional-sources.connect-src");
            });
  }

  @Test
  void shouldFailStartupForABlankCspSource() {
    runner
        .withPropertyValues(CSP_PREFIX + "connect-src[0]=")
        .run(
            context -> {
              assertThat(context).hasFailed();
              assertThat(context.getStartupFailure())
                  .hasRootCauseInstanceOf(IllegalArgumentException.class)
                  .rootCause()
                  .hasMessageContaining("additional-sources.connect-src");
            });
  }

  @Test
  void shouldFailStartupForAnInvalidCspSourceWhenTheCspIsDisabled() {
    runner
        .withPropertyValues(
            CSP_PROPERTY + "enabled=false", CSP_PREFIX + "connect-src[0]=a.example; script-src *")
        .run(context -> assertThat(context).hasFailed());
  }

  @Test
  void shouldWarnForAPermissiveAdditionalCspSource() {
    final var appender = attachAppender();
    try {
      runner
          .withPropertyValues(CSP_PREFIX + "connect-src[0]=https:")
          .run(context -> assertThat(context).hasNotFailed());
    } finally {
      detachAppender(appender);
    }

    assertThat(appender.list)
        .anySatisfy(
            event -> {
              assertThat(event.getLevel()).isEqualTo(Level.WARN);
              assertThat(event.getFormattedMessage())
                  .contains("connect-src https:")
                  .contains(CSP_PROPERTY + "additional-sources");
            });
  }

  @Test
  void shouldWarnForAPermissiveSourceInThePolicyDirectives() {
    final var appender = attachAppender();
    try {
      runner
          .withPropertyValues(
              CSP_PROPERTY + "mode=CUSTOM",
              CSP_PROPERTY + "policy-directives=script-src 'unsafe-inline'")
          .run(context -> assertThat(context).hasNotFailed());
    } finally {
      detachAppender(appender);
    }

    assertThat(appender.list)
        .anySatisfy(
            event -> {
              assertThat(event.getLevel()).isEqualTo(Level.WARN);
              assertThat(event.getFormattedMessage())
                  .contains("script-src 'unsafe-inline'")
                  .contains(CSP_PROPERTY + "policy-directives");
            });
  }

  @Test
  void shouldNotWarnForAPermissiveCspSourceWhenTheCspIsDisabled() {
    final var appender = attachAppender();
    try {
      runner
          .withPropertyValues(CSP_PROPERTY + "enabled=false", CSP_PREFIX + "connect-src[0]=https:")
          .run(context -> assertThat(context).hasNotFailed());
    } finally {
      detachAppender(appender);
    }

    assertThat(appender.list)
        .noneSatisfy(
            event -> assertThat(event.getFormattedMessage()).contains("Content-Security-Policy"));
  }

  @Test
  void shouldWarnWhenACustomModeWithoutDirectivesIgnoresTheAdditionalSources() {
    final var appender = attachAppender();
    try {
      runner
          .withPropertyValues(
              CSP_PROPERTY + "mode=CUSTOM", CSP_PREFIX + "connect-src[0]=https://a.example")
          .run(context -> assertThat(context).hasNotFailed());
    } finally {
      detachAppender(appender);
    }

    assertThat(appender.list)
        .anySatisfy(
            event -> {
              assertThat(event.getLevel()).isEqualTo(Level.WARN);
              assertThat(event.getFormattedMessage())
                  .contains("ignores")
                  .contains(CSP_PROPERTY + "additional-sources")
                  .contains(CSP_PROPERTY + "policy-directives");
            });
  }

  @Test
  void shouldWarnWhenACustomPolicyWithOnlyCommasIgnoresTheAdditionalSources() {
    final var appender = attachAppender();
    try {
      runner
          .withPropertyValues(
              CSP_PROPERTY + "mode=CUSTOM",
              CSP_PROPERTY + "policy-directives=, ,",
              CSP_PREFIX + "connect-src[0]=https://a.example")
          .run(context -> assertThat(context).hasNotFailed());
    } finally {
      detachAppender(appender);
    }

    assertThat(appender.list)
        .anySatisfy(
            event -> {
              assertThat(event.getLevel()).isEqualTo(Level.WARN);
              assertThat(event.getFormattedMessage())
                  .contains("ignores")
                  .contains(CSP_PROPERTY + "additional-sources");
            });
  }

  @Test
  void shouldNotWarnAboutIgnoredSourcesWhenTheCustomModeHasNoAdditions() {
    final var appender = attachAppender();
    try {
      runner
          .withPropertyValues(CSP_PROPERTY + "mode=CUSTOM")
          .run(context -> assertThat(context).hasNotFailed());
    } finally {
      detachAppender(appender);
    }

    assertThat(appender.list)
        .noneSatisfy(
            event -> assertThat(event.getFormattedMessage()).contains("Content-Security-Policy"));
  }

  @Test
  void shouldNotWarnForTheBuiltInCspDefaults() {
    final var appender = attachAppender();
    try {
      runner.run(context -> assertThat(context).hasNotFailed());
    } finally {
      detachAppender(appender);
    }

    assertThat(appender.list)
        .noneSatisfy(
            event -> assertThat(event.getFormattedMessage()).contains("Content-Security-Policy"));
  }

  private static Map<CspDirective, java.util.List<String>> cspAdditionalSources(
      final CamundaSecurityLibraryProperties properties) {
    return properties.getHttpHeaders().getContentSecurityPolicy().getAdditionalSources();
  }
}
