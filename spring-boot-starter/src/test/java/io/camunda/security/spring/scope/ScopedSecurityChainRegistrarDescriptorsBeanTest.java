/*
 * Copyright Camunda Services GmbH and/or licensed to Camunda Services GmbH under
 * one or more contributor license agreements. See the NOTICE file distributed
 * with this work for additional information regarding copyright ownership.
 * Licensed under the Camunda License 1.0. You may not use this file
 * except in compliance with the Camunda License 1.0.
 */
package io.camunda.security.spring.scope;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import io.camunda.security.api.context.CamundaSecurityScopeProvider;
import io.camunda.security.api.model.config.AuthenticationConfiguration;
import io.camunda.security.api.model.config.AuthenticationMethod;
import io.camunda.security.api.model.config.ScopedSecurityDescriptor;
import java.util.List;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.beans.factory.support.DefaultListableBeanFactory;

/**
 * Verifies that {@link ScopedSecurityChainRegistrar} registers the descriptors it reads as one
 * {@link ScopedSecurityDescriptors} bean. The registrar runs against a bare bean factory. Chain
 * beans are registered but not created.
 */
@ExtendWith(MockitoExtension.class)
final class ScopedSecurityChainRegistrarDescriptorsBeanTest {

  private final DefaultListableBeanFactory beanFactory = new DefaultListableBeanFactory();
  private final ScopedSecurityChainRegistrar registrar = new ScopedSecurityChainRegistrar();

  @Mock private CamundaSecurityScopeProvider firstProvider;
  @Mock private CamundaSecurityScopeProvider secondProvider;

  @BeforeEach
  void registerProviders() {
    beanFactory.registerSingleton("firstProvider", firstProvider);
    beanFactory.registerSingleton("secondProvider", secondProvider);
  }

  @Test
  void registersOneBeanWithAllDescriptorsOfTwoProviders() {
    final var a = descriptor("/scope/a");
    final var b = descriptor("/scope/b");
    final var c = descriptor("/scope/c");
    when(firstProvider.get()).thenReturn(List.of(a, b));
    when(secondProvider.get()).thenReturn(List.of(c));

    registrar.postProcessBeanDefinitionRegistry(beanFactory);

    assertThat(beanFactory.getBeanNamesForType(ScopedSecurityDescriptors.class))
        .containsExactly(ScopedSecurityChainRegistrar.DESCRIPTORS_BEAN_NAME);
    final var bean = descriptorsBean();
    assertThat(bean.all()).containsExactly(a, b, c);
    assertThat(bean.find("/scope/a")).containsSame(a);
    assertThat(bean.find("/scope/b")).containsSame(b);
    assertThat(bean.find("/scope/c")).containsSame(c);
    assertThat(bean.find("/scope/c/")).containsSame(c);
  }

  @Test
  void callsEachProviderExactlyOnce() {
    when(firstProvider.get()).thenReturn(List.of(descriptor("/scope/a")));
    when(secondProvider.get()).thenReturn(List.of(descriptor("/scope/b")));

    registrar.postProcessBeanDefinitionRegistry(beanFactory);
    descriptorsBean();

    verify(firstProvider, times(1)).get();
    verify(secondProvider, times(1)).get();
  }

  @Test
  void registersAnEmptyBeanWhenTheProvidersReturnNoDescriptor() {
    when(firstProvider.get()).thenReturn(List.of());
    when(secondProvider.get()).thenReturn(List.of());

    registrar.postProcessBeanDefinitionRegistry(beanFactory);

    assertThat(descriptorsBean().all()).isEmpty();
  }

  @Test
  void registersAnEmptyBeanWhenThereIsNoProvider() {
    final var noProviders = new DefaultListableBeanFactory();

    registrar.postProcessBeanDefinitionRegistry(noProviders);

    assertThat(
            noProviders
                .getBean(
                    ScopedSecurityChainRegistrar.DESCRIPTORS_BEAN_NAME,
                    ScopedSecurityDescriptors.class)
                .all())
        .isEmpty();
  }

  @Test
  void theBeanCannotBeChanged() {
    when(firstProvider.get()).thenReturn(List.of(descriptor("/scope/a")));
    when(secondProvider.get()).thenReturn(List.of());

    registrar.postProcessBeanDefinitionRegistry(beanFactory);

    final var all = descriptorsBean().all();
    assertThatThrownBy(() -> all.add(descriptor("/scope/x")))
        .isInstanceOf(UnsupportedOperationException.class);
  }

  @Test
  void stillRejectsDuplicateBasePathsAndRegistersNoBean() {
    when(firstProvider.get()).thenReturn(List.of(descriptor("/scope/a")));
    when(secondProvider.get()).thenReturn(List.of(descriptor("/scope/a/")));

    assertThatThrownBy(() -> registrar.postProcessBeanDefinitionRegistry(beanFactory))
        .isInstanceOf(IllegalStateException.class)
        .hasMessageContaining("Duplicate scope basePath");
    assertThat(
            beanFactory.containsBeanDefinition(ScopedSecurityChainRegistrar.DESCRIPTORS_BEAN_NAME))
        .isFalse();
  }

  private ScopedSecurityDescriptors descriptorsBean() {
    return beanFactory.getBean(
        ScopedSecurityChainRegistrar.DESCRIPTORS_BEAN_NAME, ScopedSecurityDescriptors.class);
  }

  private static ScopedSecurityDescriptor descriptor(final String basePath) {
    final var authentication = new AuthenticationConfiguration();
    authentication.setMethod(AuthenticationMethod.BASIC);
    return new ScopedSecurityDescriptor(basePath, authentication);
  }
}
