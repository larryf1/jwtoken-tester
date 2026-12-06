package tokenfactory

import (
	_ "embed"
	"encoding/json"
	"fmt"
)

//go:embed profiles.json
var embeddedProfileData []byte

var profileCatalog = mustLoadProfileCatalog(embeddedProfileData)

func mustLoadProfileCatalog(data []byte) map[string]map[string]any {
	profiles, err := loadProfileCatalog(data)
	if err != nil {
		panic(fmt.Sprintf("load embedded token profiles: %v", err))
	}
	return profiles
}

func loadProfileCatalog(data []byte) (map[string]map[string]any, error) {
	var profiles map[string]map[string]any
	if err := json.Unmarshal(data, &profiles); err != nil {
		return nil, fmt.Errorf("decode profile catalog: %w", err)
	}
	if len(profiles) == 0 {
		return nil, fmt.Errorf("profile catalog is empty")
	}
	return profiles, nil
}

func mergeProfileClaims(profile string, callerClaims map[string]any) (map[string]any, error) {
	if profile == "" {
		return callerClaims, nil
	}

	profileClaims, ok := profileCatalog[profile]
	if !ok {
		return nil, fmt.Errorf("%w: unknown profile %q", ErrInvalidRequest, profile)
	}

	claims := make(map[string]any, len(profileClaims)+len(callerClaims))
	for name, value := range profileClaims {
		claims[name] = value
	}
	for name, value := range callerClaims {
		claims[name] = value
	}
	return claims, nil
}
