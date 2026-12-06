# Tasks

## 1. Profile Data and Claim Merging

- [x] 1.1 Add the six embedded profile definitions with the specified claim shapes and representative synthetic values; verify the catalog loads and its shapes with `go test ./internal/tokenfactory`.
- [x] 1.2 Resolve profiles in the token factory and merge them into a fresh claim map before minting; add unit tests for omitted and supported profiles, unknown-profile errors, caller-added claims, whole-claim replacement (including nested values), and unchanged shared presets; verify with `go test ./internal/tokenfactory`.

## 2. HTTP and CLI Integration

- [x] 2.1 Add `profile` to the `/token` request contract and forward it to the shared minting path; add endpoint tests for the six profiles and invalid profile errors, then verify with `go test ./internal/server`.
- [x] 2.2 Add `print-token --profile` and forward it through the shared minting path; test profile output, caller overrides, omitted profile, and invalid profile exit behavior, then verify with `go test ./cmd/jwtoken-tester`.
- [x] 2.3 Update CLI and API documentation, regenerate `docs/openapi.yaml`, and verify generated API documentation and route consistency with `make docs-openapi` and `make lint-openapi`.

## 3. Integration Verification

- [x] 3.1 Run `go test ./...` and `make lint-openapi`; confirm all packages pass and `/oauth/token` remains unchanged.
