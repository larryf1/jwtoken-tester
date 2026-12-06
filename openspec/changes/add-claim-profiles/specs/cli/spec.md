# Spec Delta

## ADDED Requirements

### Requirement: print-token accepts claim profiles
`print-token` SHALL accept an optional `--profile` flag with values `entra-id`, `auth0`, `keycloak`, `okta`, `cognito`, and `generic-oauth2`. When supplied, the selected profile SHALL seed the token claims, and `--claims` SHALL override matching top-level profile claims in full. When omitted, existing claim behavior SHALL remain unchanged.

#### Scenario: Supported profile printed
- **WHEN** `print-token --profile entra-id` is run
- **THEN** the token contains the Entra ID profile claims

#### Scenario: Caller claims override profile
- **WHEN** `print-token` is run with a profile and `--claims` sets a matching top-level claim
- **THEN** the token contains the caller-supplied value for that entire claim

#### Scenario: Profile omitted
- **WHEN** `print-token` is run without `--profile`
- **THEN** the token is minted using existing claim behavior

#### Scenario: Unknown profile rejected
- **WHEN** `print-token` is run with an unknown `--profile` value
- **THEN** the command reports an error and exits non-zero
