# Spec Delta

## ADDED Requirements

### Requirement: Select a claim profile when minting a token
`POST /token` SHALL accept an optional `profile` naming one of `entra-id`, `auth0`, `keycloak`, `okta`, `cognito`, or `generic-oauth2`. When omitted, existing claim behavior SHALL remain unchanged. An unknown profile SHALL be rejected with a client error and no token.

#### Scenario: Supported profile selected
- **WHEN** a request selects a supported profile
- **THEN** the token includes the claims defined by that profile

#### Scenario: Profile omitted
- **WHEN** a request omits `profile`
- **THEN** the token is minted using existing claim behavior

#### Scenario: Unknown profile rejected
- **WHEN** a request selects an unknown profile
- **THEN** the endpoint returns a client error and no token

### Requirement: Apply provider claim profile shapes
Each profile SHALL seed its documented provider-specific claims. `sub` and `aud` SHALL NOT be seeded by any profile. Existing issuer and time-claim behavior SHALL remain in effect.

#### Scenario: Entra ID profile claims
- **WHEN** a request selects `entra-id`
- **THEN** the token includes `scp`, `roles`, `oid`, `tid`, `azp`, `ver`, and `idtyp`

#### Scenario: Auth0 profile claims
- **WHEN** a request selects `auth0`
- **THEN** the token includes `permissions`, `scope`, and `azp`

#### Scenario: Keycloak profile claims
- **WHEN** a request selects `keycloak`
- **THEN** the token includes `realm_access.roles` and `resource_access`

#### Scenario: Okta profile claims
- **WHEN** a request selects `okta`
- **THEN** the token includes `scp` and `groups`

#### Scenario: Cognito profile claims
- **WHEN** a request selects `cognito`
- **THEN** the token includes `cognito:groups`, `token_use`, and `username`

#### Scenario: Generic OAuth 2.0 profile claims
- **WHEN** a request selects `generic-oauth2`
- **THEN** the token includes `client_id` and `scope`

### Requirement: Caller claims override profile claims
When a request supplies both a profile and `claims`, the endpoint SHALL use the profile claims as a base and apply caller claims over them. A caller claim with the same top-level name SHALL replace the entire profile claim value, including nested objects and arrays.

#### Scenario: Caller overrides a profile claim
- **WHEN** caller claims set a top-level claim also supplied by the selected profile
- **THEN** the token contains the caller-supplied value for that claim

#### Scenario: Caller adds a claim
- **WHEN** caller claims set a top-level claim not supplied by the selected profile
- **THEN** the token contains both the profile claims and the caller claim

#### Scenario: Nested profile claim is replaced as a whole
- **WHEN** caller claims override a nested profile claim such as `realm_access`
- **THEN** the caller's entire top-level claim value replaces the profile value
