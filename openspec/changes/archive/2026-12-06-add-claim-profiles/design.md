# Design

## Context

See `proposal.md` for motivation and scope. `POST /token` and `print-token` both mint through `internal/tokenfactory`; `/oauth/token` builds its own generic OAuth claims and does not need profile selection. The token factory currently injects issuer and time claims, while caller claims are otherwise passed through.

## Goals / Non-Goals

**Goals:**
- Keep one profile catalog and one merge implementation shared by HTTP and CLI minting.
- Keep profile data easy to audit and update without adding a dependency.
- Preserve existing behavior when no profile is selected.

**Non-Goals:**
- Add a process-wide default profile or environment-based profile selection.
- Change `/oauth/token`, embedding options, OIDC flows, or key lifecycle behavior.

## Decisions

### Store profile presets as embedded JSON

Keep the six named claim maps in a JSON data file embedded by the token-factory package. This separates auditable preset content from merge logic while keeping runtime behavior self-contained and avoiding a new dependency. Go literals were considered, but a data file makes nested provider claim shapes easier to inspect and edit.

### Resolve and merge profiles in the token factory

Add an optional profile selector to the shared mint request and resolve it in the factory before normal claim processing. This avoids separate HTTP and CLI implementations that could drift. `/token` forwards its request selector; `print-token` forwards its `--profile` flag. `/oauth/token` continues to call the factory without a profile.

Start with a fresh claim map copied from the selected preset, then overlay caller-supplied claims by top-level key. Treat each value as atomic: an object or array supplied by the caller replaces the entire preset value for that claim. Never mutate the shared preset map.

### Keep defaults and identity-specific claims separate

Profiles do not seed `sub` or `aud`; callers remain responsible for those values. Existing factory behavior continues to inject `iss`, `iat`, `nbf`, and `exp` as applicable. The generic OAuth 2.0 preset seeds `client_id` and `scope`, as agreed.

Use synthetic, representative profile values with JSON types appropriate to the claim shape. Exact placeholder literals are not part of the contract; tests should assert claim names, JSON shapes, and override behavior rather than pinning those literals.

### Reject unrecognized profile names

Resolve only the six documented lower-kebab-case names. An unknown name returns the existing invalid-request error from HTTP minting and a non-zero CLI result. Silently falling back to no profile was considered but rejected because it can produce a valid yet misleading token.

## Risks / Trade-offs

- [Preset claims may not match every deployment's provider version] → Keep presets minimal and allow caller claims to replace any top-level claim.
- [Profile names or shapes could change after consumers rely on them] → Treat the six names and documented claim shapes as a stable public contract; make future additions additive.
- [Shared map mutation could leak overrides between requests] → Copy preset entries into a new map for every mint before merging.
