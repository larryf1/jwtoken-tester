# Proposal

## Why

JWT-aware services often expect provider-specific claim shapes, while tests currently have to construct those maps manually. Built-in profiles for common identity providers will make realistic tokens easier to request without taking away the ability to customize claims.

## What Changes

- Add six claim presets—Entra ID, Auth0, Keycloak, Okta, Cognito, and generic OAuth 2.0—to `POST /token` and `print-token`.
- Use a selected preset as the base claim map; caller-provided claims replace matching top-level preset claims in full.
- Keep `sub` and `aud` caller-controlled and retain the existing standard-claim injection behavior.
- Do not add profile support to `/oauth/token`; do not include global default-claims configuration, automatic `jti`, `id_token`, or `/userinfo`.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `token-minting`: Define profile selection and claim composition for `POST /token`.
- `cli`: Define profile selection for `print-token`.

## Impact

The `/token` request contract and `print-token` flags gain profile selection. Existing token-factory claim handling will be reused or extended. No new dependencies are expected. Profile values will be representative synthetic data; the generic OAuth 2.0 profile seeds `client_id` and `scope`.
