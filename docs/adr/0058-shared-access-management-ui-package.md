# ADR-0058: One shared access-management UI package, in its own repo, for Hub, the Orchestration Cluster and Optimize

**DRI**: Volodymyr Melnyk

**Deciders**: Volodymyr Melnyk (volodymyr-melnykc), Wolfgang Amann (wollefitz), Francesco Esposito (phoinixi)

**Status**: Accepted (3.1.0). Supersedes [ADR-0002](0002-frontend-integration-for-hub-and-oc.md).

**Purpose**: Defines how Hub, the Orchestration Cluster (OC) Admin UI and the Optimize Admin UI
share one UI for access management. It defines what the package contains, where it lives, how
it is published, and how a product connects to it.

**Audience**: Frontend engineers in the Hub Governance, Operate & Admin and Optimize pods, and CSL
maintainers.

## Context

Hub, the OC Admin UI and Optimize must all manage access over the same CSL model. The model
contains users, groups, roles, mapping rules, clients, tenants and authorizations. Hub builds this
UI now ([product-hub#3991](https://github.com/camunda/product-hub/issues/3991)). Optimize needs an
Admin UI ([product-hub#3994](https://github.com/camunda/product-hub/issues/3994)). The OC Admin UI
has a new version in the unified webapp. Without a shared package, three teams build the same UI
three times.

[ADR-0002](0002-frontend-integration-for-hub-and-oc.md) chose an npm package over a web component
for Hub and the OC, and kept the code in the camunda monorepo. ADR-0002 does not cover Optimize,
the contract between the package and a product, or ownership. The monorepo location also does not
work for all three products. Optimize is a separate yarn project in that repo, and Hub is in a
different repo.

## Decision

**D1. Hub, the OC Admin UI and Optimize use one React package, `@camunda/access-management-ui`.**
The npm package model of ADR-0002 stays, and Optimize is the third product. A product does not
build its own access-management screens or dialogs.

**D2. The package lives in its own internal repo, `camunda/access-management-ui`.**
No product owns the repo. Thus all three products use the package through the same contract, and
the package cannot use product code. All Camunda engineers can read the repo and open PRs. The
repo uses the same setup as the design-system repo.

**D3. The package is public on npm under the Camunda License 1.0. Only `main` publishes a release,
through changesets.**
The OC and Optimize are built from the public camunda repo. Thus a person who builds them must be
able to install the package without Camunda credentials. The OC and Optimize code that the package
replaces uses the same licence.

**D4. Each product connects to the package through one host adapter.**
The adapter gives the data access, the resource types and permissions, and the capabilities, for
example OIDC, mapping rules and read-only mode. It also gives links and navigation, translations
through `t()`, and notifications. The package does not import a router or product code. Only the
adapter knows the product that it runs in.

**D5. The package shares user flows, and each flow ends in a change plan.**
The package has four layers: core (no React), components, flows and screens. Each layer uses only
the layers below it. A change plan is an ordered list of changes. A flow makes a change plan and
does not call the API step by step. The adapter applies the change plan in the way that its
product saves changes, at once or as a draft to publish. Shared flows keep the experience the same
in all three products. Shared components alone do not.

**D6. The package supports React 18.3 and 19, and has peer dependencies on the design system and
TanStack Query.**
The React peer range is `^18.3 || ^19`, and CI tests both versions. The package uses no Tailwind
classes other than the prebuilt CSS of `@camunda/design-system`. It ships compiled ESM with type
definitions. Thus Hub can stay on React 18, and Optimize can use the package without a Tailwind
build. On React 18, the package works only as far as the design system works on React 18.

**D7. The Hub Governance pod owns the package, and the Operate & Admin pod is co-owner.**
CODEOWNERS sets the owners for each layer. A medic rotation handles bugs and reviews, as in the
design-system guild.

## Alternatives considered

- **Keep the package in the camunda monorepo, as ADR-0002 decided.** Only the OC webapp can use a
  change to the package in the same PR. The package is then a workspace of the npm project of the
  webapp. Optimize is a separate yarn project, so it gets a change only from a published version.
  The tools of the monorepo cost the Hub pod much effort, and the contract with each product stays
  weak.
- **Put the package in the Hub repo.** The repo is private, and one product team owns it. The OC
  and Optimize teams then depend on a repo that is not theirs, and the contract is weak.
- **Put the package in the design-system repo.** That repo contains one package without domain
  logic, and its owners review all UI changes. Generic parts, for example the grouped picker and
  the checkbox matrix, go to the design-system repo instead.
- **Share only components, not flows.** Each product puts the components together in a different
  way, and the three experiences become different over time.
- **Publish to a private registry, for example GitHub Packages.** Public builds of the OC and
  Optimize then fail without Camunda credentials.

## Consequences

- A product cannot change the package and itself in one PR. A snapshot version for each PR and
  local linking decrease this cost while the API changes.
- The adapter contract is the boundary between the package and each product. A change to the
  contract needs the approval of all three pods.
- The peer range of `@camunda/design-system` allows only React 19. Hub uses the design system on
  React 18 through an npm override, and the design system team fixes the React 18 problems that
  Hub reports. The React 18 support of the package depends on this arrangement. The package does
  not use React 19 features, and its React 18 support stops when Hub moves to React 19.
- The OC Admin UI moves to the package only after the unified webapp serves Admin
  ([product-hub#4046](https://github.com/camunda/product-hub/issues/4046)).
- The package source is not in the public camunda repo. The published code is public on npm.

## Source

- [Proposal: one access-management UI for Hub, Orchestration Cluster and Optimize](https://claude.ai/artifact/1vndUPfRN9szmzHg5LX6R9) (internal)
- [ADR-0002: Frontend integration approach for Hub and Orchestration Cluster Admin UI](0002-frontend-integration-for-hub-and-oc.md)
- [product-hub#3991: Hub access management on CSL](https://github.com/camunda/product-hub/issues/3991) (internal)
- [product-hub#3994: Admin UI for standalone Optimize](https://github.com/camunda/product-hub/issues/3994) (internal)
- [product-hub#4046: Frontend application unification for Admin](https://github.com/camunda/product-hub/issues/4046) (internal)
- [camunda-hub#30366: access-management prototype](https://github.com/camunda/camunda-hub/pull/30366) (internal)
