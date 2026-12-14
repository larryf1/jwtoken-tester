## v2.7.0 (2026-12-14)

### Features
- feat: Claim and idp profiles (#30)

### Other Changes
- chore(deps): bump github.com/lestrrat-go/jwx/v4 from 4.7.1 to 4.7.2 (#31)
- chore(deps): bump github.com/golang-jwt/jwt/v5 from 5.3.1 to 5.4.0 (#28)
- chore(deps): bump github.com/lestrrat-go/jwx/v4 from 4.6.0 to 4.7.1 (#29)
- chore(deps): bump actions/setup-go from 7.0.0 to 7.1.0 in the github-actions group across 1 directory (#27)
- chore: update Go version to 1.27.4 and specify govulncheck version in Makefile

## v2.6.0 (2026-11-09)

### Features
- feat: add OpenAPI route synchronization check and update Makefile for… (#25)

### Other Changes
- docs: Swagger generation (#26)
- chore(semrel): update changelog generation settings to bundle changes before tagging
- chore(deps): bump docker/login-action from 4.7.0 to 4.8.0 in the github-actions group (#24)

## Unreleased

### Features

* add opt-in asymmetric algorithms, HS256 one-shot minting, and negative-token controls

## v2.5.0 (2026-11-04)

### Features

* implement RFC 6749 client-credentials and RFC 7662 introspectio… (#23)
* add token verification endpoint and CLI commands (#22)

### Other Changes

* **goreleaser:** update archive formats and rename version_template

## v2.4.0 (2026-11-01)

### Features

* migrate to v2 module path and implement leak-free public API (#21)

### Other Changes

* update CONTRIBUTING.md and README.md for CLI commands and configuration details
* **deps:** bump docker/login-action from 4.6.0 to 4.7.0 in the github-actions group (#20)
* **lint:** update golangci-lint to version v2.15.0 and remove configuration file
* **lint:** add golangci-lint configuration file with selected linters
* **ci:** update golangci-lint action to use latest version and enable check-latest
* **lint:** update golangci-lint version to v2.6.2 in CI and Makefile
* **ci:** specify Go version file in golangci-lint action
* **lint:** update golangci-lint version to v2.5.0 in CI and Makefile
* **release:** enable changelog auto-commit and clean up configuration

## 2.3.0 (2026-10-27)

#### Features

* **docker:** enhance Docker setup with version resolution and healthcheck command ([dd24309](https://github.com/larryf1/jwtoken-tester/commit/dd24309c5b3935c0e4a7d8e4c6a5e9f8a7b6c5d4))

## 2.2.0 (2026-10-26)

#### Features

* **token:** implement v2 OAuth token endpoint with capability scoping (#15) ([4489ba2](https://github.com/larryf1/jwtoken-tester/commit/4489ba271f64fb8ed1c19349545e96614c23b77f))
* **release:** migrate to Semrel for release management and update configuration (#18) ([8b6f0fa](https://github.com/larryf1/jwtoken-tester/commit/8b6f0fa0d5d5e5f5e5f5e5f5e5f5e5f5e5f5e5f5))
* **release:** update release workflow to integrate Semrel and disable GoReleaser's release handling ([66731a3](https://github.com/larryf1/jwtoken-tester/commit/66731a3c5d5e5f5e5f5e5f5e5f5e5f5e5f5e5f5))
* **release:** update release workflow to remove deprecated version handling (#16) ([13cc37f](https://github.com/larryf1/jwtoken-tester/commit/13cc37f5d5e5f5e5f5e5f5e5f5e5f5e5f5e5f5))
* **release:** add version input for publishing existing tags in release workflow ([19a2b74](https://github.com/larryf1/jwtoken-tester/commit/19a2b745d5e5f5e5f5e5f5e5f5e5f5e5f5e5f5))

#### Bug Fixes

* **release:** add token input for checkout action in release workflow ([1bf7413](https://github.com/larryf1/jwtoken-tester/commit/1bf74135d5e5f5e5f5e5f5e5f5e5f5e5f5e5f5))

#### Chores

* **gitignore:** add Semrel runtime and lock files to .gitignore ([73bed9e](https://github.com/larryf1/jwtoken-tester/commit/73bed9e5d5e5f5e5f5e5f5e5f5e5f5e5f5e5f5))
* **deps:** bump the github-actions group with 3 updates (#17) ([e874840](https://github.com/larryf1/jwtoken-tester/commit/e8748405d5e5f5e5f5e5f5e5f5e5f5e5f5e5f5))
* **deps:** bump goreleaser/goreleaser-action (#14) ([bae804d](https://github.com/larryf1/jwtoken-tester/commit/bae804d5d5e5f5e5f5e5f5e5f5e5f5e5f5e5f5))

## 2.0.0 (2026-10-09)

#### Breaking Changes

* **ci:** replace Node.js tooling with Go tools (#13) ([94665ab6](https://github.com/larryf1/jwtoken-tester/commit/94665ab694358cd3aad56ebf312763b2f7d5587c))
``` 

* feat(ci)!: replace Node.js tooling with Go tools

Remove the entire Node.js footprint (package.json, package-lock.json,
.npmrc, .nvmrc, commitlint.config.js, node_modules, tools/npm-stub) from
the build, CI, release, and contribution path.

Own commit linting and release cutting with two off-the-shelf Go tools
run via go run: conventionalcommit/commitlint (.commitlint.yaml) and
go-semantic-release (.semrelrc + changelog template). Add a govulncheck
CI job over the shipped Go module in place of the npm-deps audit, and a
dry_run dispatch input on the release workflow so it can be validated
without writing.

BREAKING CHANGE: contributors no longer need Node.js/npm; commit linting
runs via `make lint-commits`.

Signed-off-by: larry1 <larryf1@gmail.com>

* feat(parser): implement lexer for conventional commit parsing

Signed-off-by: Larry Finkelstein <77911806+larryf1@users.noreply.github.com>

---------

Signed-off-by: larry1 <larryf1@gmail.com>
Signed-off-by: Larry Finkelstein <77911806+larryf1@users.noreply.github.com>
```

#### Chores

* **specs:** add baseline specifications for jwtoken-tester functionality ([1c94d659](https://github.com/larryf1/jwtoken-tester/commit/1c94d6593e34ed45c346bbf945953bf5f2354920))
* **deps:** add npm stub override in package.json and update package-lock.json ([51279bb2](https://github.com/larryf1/jwtoken-tester/commit/51279bb259f6694dc80e11adb6c7a82ed0012e38))
* **deps:** bump @commitlint/config-conventional from 21.2.2 to 21.2.3 (#10) ([77f53e37](https://github.com/larryf1/jwtoken-tester/commit/77f53e37d2d737f3127c0a1957bb10d2a4a8daca))
* **deps:** bump @commitlint/cli from 21.2.2 to 21.2.3 (#11) ([9aab854e](https://github.com/larryf1/jwtoken-tester/commit/9aab854e68ce93f5200a3c7e4fa03f93f7d30e6c))

#### CI

* enhance CI workflows with SHA-pinning for actions and add security audits (#12) ([788e2a14](https://github.com/larryf1/jwtoken-tester/commit/788e2a141948714c86cc925314e08442643fe34b))
* add npm-10 lockfile sync gate and pin npm version ([910462f0](https://github.com/larryf1/jwtoken-tester/commit/910462f00c1da42224ec51e463a73e96f745f1da))


# [1.3.0](https://github.com/larryf1/jwtoken-tester/compare/v1.2.0...v1.3.0) (2026-09-14)


### Bug Fixes

* **commitlint:** set maximum body line length to 200 characters ([dcfdda9](https://github.com/larryf1/jwtoken-tester/commit/dcfdda91cf01d74cbf7d4ad5478a22773faee8c5))


### Features

* **dco:** add DCO configuration to skip sign-off for known bots and allow remediation commits ([3bf51ad](https://github.com/larryf1/jwtoken-tester/commit/3bf51ad0e090a6fb8584c3e7a9e3d75c5ad378e9))

# [1.2.0](https://github.com/larryf1/jwtoken-tester/compare/v1.1.0...v1.2.0) (2026-09-12)


### Features

* **rate-limiting:** add configurable rate limiting parameters and request ID handling ([6342fe0](https://github.com/larryf1/jwtoken-tester/commit/6342fe097fd71d7a4adf1419411c1f89ee7ed4f7))
* **security:** implement rate limiting and security headers in server ([81a0fb8](https://github.com/larryf1/jwtoken-tester/commit/81a0fb8bd98716062bf488599a31f0ff31ac4a24))

# [1.1.0](https://github.com/larryf1/jwtoken-tester/compare/v1.0.1...v1.1.0) (2026-09-11)


### Features

* **docker:** enhance Dockerfile to include versioning and OCI labels for better metadata ([1e6f74b](https://github.com/larryf1/jwtoken-tester/commit/1e6f74b8355602827f256046411535deb90369e4))

## [1.0.1](https://github.com/larryf1/jwtoken-tester/compare/v1.0.0...v1.0.1) (2026-09-11)


### Bug Fixes

* **versioning:** enhance versioning logic to use git describe for builds and update README with versioning details ([d3bb03a](https://github.com/larryf1/jwtoken-tester/commit/d3bb03aaf351b05938bfafe4f6663951ab81df8d))

# 1.0.0 (2026-09-10)


### Bug Fixes

* improve resource cleanup in tests and simplify keyring initialization ([bffcd52](https://github.com/larryf1/jwtoken-tester/commit/bffcd52ace52d501a6c55d4b2d26b83f258f844c))
* update GitHub Actions to use latest versions of checkout and setup actions ([8be8fbf](https://github.com/larryf1/jwtoken-tester/commit/8be8fbf66c88c03b12aa22e67b25715e6ba9b53e))


### Features

* add Docker support with Dockerfile and docker-compose for jwtoken-tester and demo service ([10bb1a8](https://github.com/larryf1/jwtoken-tester/commit/10bb1a8e65debfb337cf2400a49adc38b3c3ceaf))
* add JWKByKID endpoint to retrieve keys by kid and update README ([6c6bce4](https://github.com/larryf1/jwtoken-tester/commit/6c6bce4c6fa0a801cab479d68d8d0da18a023fb5))
* add testing framework with server setup and token validation tests ([0eb07ec](https://github.com/larryf1/jwtoken-tester/commit/0eb07ecf8572c78a2675472573e974de7aef7474))
* add versioning support and update server to expose version endpoint ([0849607](https://github.com/larryf1/jwtoken-tester/commit/084960727e4ac483b7e26a2677f5368f4b794fb9))
* implement command-line interface for serving and printing JWTs with enhanced configuration options ([7eab9a4](https://github.com/larryf1/jwtoken-tester/commit/7eab9a461c9ba80e07a80519722fa2d66ee06a8a))
* implement support for multiple signing algorithms (RS256, ES256, EdDSA) in keyring ([24e65bc](https://github.com/larryf1/jwtoken-tester/commit/24e65bc24aef2fff10117f7e975fb05b5571784b))
* update Makefile to include 'serve' command in run target ([e0f047c](https://github.com/larryf1/jwtoken-tester/commit/e0f047c79d743dfcacb638412c13b397c8f9d011))
* update proposal and README to reflect completion of M3 and M4 tasks ([18e6258](https://github.com/larryf1/jwtoken-tester/commit/18e6258f9779870909e76d5f66f7565113f9af7d))
* update README and server to document and support JWK retrieval by kid ([7835441](https://github.com/larryf1/jwtoken-tester/commit/783544106706b370ddda4c6128ad6f9fe5519be1))

# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Initial project setup
