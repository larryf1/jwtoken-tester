# token-minting Specification

## Purpose

Defines the observable behavior of the `POST /token` endpoint — request shape, claim handling, time-value parsing, TTL defaults and caps, algorithms, custom JOSE headers, response format, and error mapping.

## Requirements

### Requirement: Mint a signed JWT
The `POST /token` endpoint SHALL accept a JSON body and return a token with its metadata. By default the token SHALL be a signed JWS compact serialization. An empty body SHALL mint an anonymous token with default settings. When negative-token controls are enabled, a request MAY instead return an unsigned `alg: none` token or a deliberately corrupted token.

#### Scenario: Empty body mints an anonymous token
- **WHEN** an empty body is POSTed
- **THEN** the response is a valid token with `access_token`, `token_type: "Bearer"`, and a positive `expires_in`

#### Scenario: Custom claims are embedded
- **WHEN** a JSON body includes arbitrary `claims`
- **THEN** the minted token carries those claims
- **AND** the response `expires_in` equals the token lifetime in seconds

#### Scenario: Versioned OAuth token carries granted capabilities
- **WHEN** a versioned OAuth token request authenticates a client and requests capabilities through the `Scope` parameter
- **THEN** the minted token is versioned and carries the granted capabilities and allowed resources

#### Scenario: Negative mode returns the requested defect
- **WHEN** negative tokens are enabled and the request asks for `alg: "none"` or a `corrupt` mode
- **THEN** the response contains the requested unsigned or corrupted token

### Requirement: Standard claims are injected unless provided
The system SHALL inject `iss`, `iat`, and `nbf` when absent. Explicit values in `claims` SHALL win over injected defaults, including an override of `iss`.

#### Scenario: Standard claims injected by default
- **WHEN** a token is minted without `iss`, `iat`, or `nbf` in `claims`
- **THEN** the token has the configured issuer as `iss` and current time as `iat` and `nbf`

#### Scenario: Explicit issuer overrides injection
- **WHEN** `claims.iss` is set to a different value
- **THEN** the minted token uses that value as `iss`

### Requirement: exp, iat, and nbf accept multiple time formats
`exp`, `iat`, and `nbf` claims SHALL accept epoch seconds (number or numeric string), Go duration strings (`90m`, `in 1h`, negative for the past), and RFC 3339 timestamps. An unparsable time value SHALL fail the request.

#### Scenario: Epoch seconds accepted
- **WHEN** `exp` is given as the epoch second `1800000000`
- **THEN** the token expires at that instant

#### Scenario: Duration string accepted
- **WHEN** `exp` is given as `"in 1h"`
- **THEN** the token expires one hour from the current time

#### Scenario: RFC 3339 timestamp accepted
- **WHEN** `iat` is given as an RFC 3339 timestamp
- **THEN** the token carries exactly that issued-at time

#### Scenario: Invalid time value rejected
- **WHEN** `exp` is given as a value that is neither epoch, duration, nor RFC 3339
- **THEN** the request fails with a client error

### Requirement: Default and maximum token lifetimes
An omitted `exp` SHALL expire the token at current time plus `DEFAULT_TTL`. A requested lifetime beyond `MAX_TTL` (when the cap is nonzero) SHALL be refused. Tokens that are already expired SHALL be minted successfully.

#### Scenario: Default expiration applied
- **WHEN** `exp` is omitted
- **THEN** the token expires `DEFAULT_TTL` after issuing

#### Scenario: Lifetime cap enforced
- **WHEN** the computed lifetime exceeds `MAX_TTL`
- **THEN** the request is refused with a client error

#### Scenario: Already-expired token minted
- **WHEN** `exp` is set in the past
- **THEN** the token is minted with `expires_in` reflecting the negative lifetime

### Requirement: Algorithm selection is validated
An omitted `alg` SHALL default to RS256. A recognized-but-disabled or unknown algorithm SHALL fail the request. The endpoint SHALL accept every enabled asymmetric algorithm and, when negative tokens are enabled, `none`. HS256 SHALL be accepted only on surfaces that support it and only when an explicit shared secret is configured.

#### Scenario: Explicit algorithm honored
- **WHEN** `alg` is `ES256` and ES256 is enabled
- **THEN** the token header uses the ES256 signing algorithm

#### Scenario: New asymmetric algorithm honored
- **WHEN** `alg` is `PS256`, `RS384`, or `ES512` and that algorithm is enabled
- **THEN** the token header uses the requested algorithm

#### Scenario: Unsupported algorithm rejected
- **WHEN** `alg` is not a supported or enabled algorithm
- **THEN** the request fails with a client error

#### Scenario: none rejected when negative tokens are disabled
- **WHEN** `alg` is `none` and negative tokens are disabled
- **THEN** the request fails with a client error

### Requirement: Custom protected JOSE headers are embedded
The `headers` object SHALL be embedded as protected JOSE header parameters in the token header. The `typ`, `cty`, and `kid` request fields SHALL control those protected headers directly. The reserved parameters `alg`, `kid`, `typ`, and `cty` SHALL be rejected when supplied through `headers`. `typ` SHALL default to `JWT`.

#### Scenario: Custom header present in token
- **WHEN** a JSON body includes `headers` with a custom parameter
- **THEN** the minted token's header contains that parameter alongside `alg` and `kid`

#### Scenario: typ and cty fields are embedded
- **WHEN** a JSON body includes `typ` and `cty`
- **THEN** the protected header carries those values

#### Scenario: Reserved header parameters are rejected
- **WHEN** `headers` supplies `alg`, `kid`, `typ`, or `cty`
- **THEN** the request fails with a client error

### Requirement: Token errors map to HTTP status codes
The endpoint SHALL return `{"error": "<message>"}` with `400` for invalid JSON, invalid time values, unsupported algorithms, invalid negative controls, and lifetime-cap violations, and `403` when a negative-token control is requested while negative tokens are disabled. It SHALL return `503` when no active signing key is available. A non-POST method SHALL be rejected with `405` and a plain-text body.

#### Scenario: Invalid JSON rejected
- **WHEN** the body is not valid JSON
- **THEN** the response is `400` with an error message

#### Scenario: Wrong method rejected
- **WHEN** a non-POST request is sent to `/token`
- **THEN** the response is `405`

#### Scenario: Disabled negative control is forbidden
- **WHEN** a request asks for `alg: "none"`, a `corrupt` mode, or an unknown `kid` while negative tokens are disabled
- **THEN** the response is `403` with an error message and no token

#### Scenario: Invalid negative control rejected
- **WHEN** a request supplies an unrecognized `corrupt` mode
- **THEN** the response is `400` with an error message

### Requirement: Token request body is size-bounded
The system SHALL reject `POST /token` request bodies larger than 1 MiB with a client error.

#### Scenario: Oversized body rejected
- **WHEN** a client submits a request body larger than 1 MiB
- **THEN** the request fails with a `400` error and no token is returned

### Requirement: Token minting is audited
The system SHALL log a `token_minted` event for successful mints and a `token_mint_failed` event for failures, including the request ID, client IP, path, algorithm, and relevant request attributes. Negative mints SHALL be distinguishable by recording the negative control and that it was explicitly allowed.

#### Scenario: Successful mint logged
- **WHEN** a token is minted successfully
- **THEN** an audit log entry records the event, algorithm, key id, and `expires_in`

#### Scenario: Failed mint logged
- **WHEN** a token request fails
- **THEN** an audit log entry records the event and the error

#### Scenario: Negative mint logged distinctly
- **WHEN** a negative token is minted successfully
- **THEN** an audit log entry records the event, the negative control, and that it was allowed

### Requirement: Legacy OAuth token endpoint selection
`POST /v2/oauth/token` SHALL accept `alg` and `ttl` query parameters. `alg` SHALL be an enabled asymmetric algorithm; `none`, HS256, and corrupt controls SHALL NOT be accepted. When omitted, the endpoint SHALL use RS256 when enabled, otherwise the first enabled algorithm. `ttl` SHALL be a non-negative Go duration defaulting to `DEFAULT_TTL` and SHALL NOT exceed a nonzero `MAX_TTL`. Invalid values SHALL return `400`. The bespoke `capabilities`, `idtyp`, `allowedResources`, and `version` claims SHALL remain unchanged.

#### Scenario: Algorithm honored
- **WHEN** a client requests `/v2/oauth/token?Scope=read&alg=ES256` and ES256 is enabled
- **THEN** the token header uses ES256

#### Scenario: New asymmetric algorithm honored
- **WHEN** a client requests `/v2/oauth/token?Scope=read&alg=PS384` and PS384 is enabled
- **THEN** the token header uses PS384

#### Scenario: Algorithm falls back to an enabled algorithm
- **WHEN** `alg` is omitted and RS256 is disabled
- **THEN** the token is signed with the first enabled algorithm

#### Scenario: TTL honored
- **WHEN** a client requests `/v2/oauth/token?Scope=read&ttl=5m`
- **THEN** the token expires five minutes after issuing and `expires_in` is `300`

#### Scenario: TTL cap enforced
- **WHEN** a requested `ttl` exceeds `MAX_TTL`
- **THEN** the response is `400`

#### Scenario: Invalid selection rejected
- **WHEN** a client requests an unknown algorithm, `none`, HS256, or an invalid or negative `ttl`
- **THEN** the response is `400`

#### Scenario: Bespoke claim profile preserved
- **WHEN** a token is minted by `/v2/oauth/token`
- **THEN** it still carries `capabilities`, `idtyp`, `allowedResources`, and `version`

### Requirement: Token request accepts key and header fields
The `POST /token` request body SHALL accept optional `kid`, `typ`, `cty`, `corrupt`, and `duplicate_claim` string fields in addition to `claims`, `alg`, and `headers`. The `kid`, `typ`, and `cty` fields SHALL control the protected header. The `corrupt` and `duplicate_claim` fields SHALL request a negative control subject to the negative-token gate.

#### Scenario: Key and header fields are accepted
- **WHEN** a JSON body supplies `kid`, `typ`, and `cty`
- **THEN** the minted token's protected header carries those values

#### Scenario: Corrupt field requests a defect
- **WHEN** a JSON body supplies `corrupt` of `signature`
- **THEN** the response contains a token whose signature does not verify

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
