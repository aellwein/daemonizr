# Governance

daemonizr is a small project with one maintainer. This page says who has access to what, what the roles are, and how a new person gets access.

## Members with access to sensitive resources

| Member                                 | Role       | Access                                                        |
| -------------------------------------- | ---------- | ------------------------------------------------------------- |
| Alex Ellwein ([@aellwein][maintainer]) | Maintainer | Admin of the GitHub repository, owner of the crate on         |
|                                        |            | crates.io, holder of the release signing key, reviewer of the |
|                                        |            | `crates-io` environment.                                      |

[maintainer]: https://github.com/aellwein

The sensitive resources are:

- the settings, the rulesets and the secrets of the GitHub repository,
- the `crates-io` environment and the trusted publisher settings of the crate, which allow publishing it,
- the release signing key (`GPG_PRIVATE_KEY` and `GPG_PASSPHRASE`),
- the ownership of the crate on crates.io.

Everyone with access uses two-factor authentication on GitHub, which is also the login of crates.io. The secrets are kept as described in [SECURITY.md](SECURITY.md#handling-of-secrets).

## Roles and responsibilities

| Role        | Who                                   | What they do                                                   |
| ----------- | ------------------------------------- | -------------------------------------------------------------- |
| Maintainer  | Alex Ellwein                          | Decides what is merged and released, answers issues and        |
|             |                                       | security reports, keeps the pipeline and the secrets in order, |
|             |                                       | and publishes the releases.                                    |
| Contributor | Anyone who opens a pull request       | Follows [CONTRIBUTING.md](CONTRIBUTING.md). Has no access to   |
|             |                                       | sensitive resources.                                           |
| Reporter    | Anyone who opens an issue or a report | Describes a problem as [CONTRIBUTING.md](CONTRIBUTING.md) and  |
|             |                                       | [SECURITY.md](SECURITY.md) ask.                                |

Decisions are made by the maintainer, in public, in issues and pull requests. Every change goes through a pull request that has to pass the required checks, see [CONTRIBUTING.md](CONTRIBUTING.md#pull-requests). Because there is one maintainer, a change has no second human reviewer. The automated checks and the code scanning take the place of one. If a second maintainer joins, the ruleset of the default branch will require an approval of someone other than the author.

## Giving access to a new collaborator

A contributor gets no access to sensitive resources by default. Before the maintainer gives more than read access to anyone, the maintainer:

1. reviews the person's earlier contributions, which must have been accepted pull requests of good quality over a period of time, and checks that they follow the rules of this project,
2. checks that the person uses two-factor authentication,
3. gives the lowest permission that the task needs, and only for as long as it is needed, and
4. writes the member and the access into the table above in a pull request.

Access to the secrets, the `crates-io` environment, the signing key and the ownership of the crate stays with the maintainers. Access that is no longer needed is removed, and a secret that the person could read is rotated, see [SECURITY.md](SECURITY.md#handling-of-secrets).
