package tokenfactory

import (
	"reflect"
	"testing"
)

func TestEmbeddedProfileCatalog(t *testing.T) {
	profiles, err := loadProfileCatalog(embeddedProfileData)
	if err != nil {
		t.Fatalf("loadProfileCatalog() error = %v", err)
	}

	wantNames := []string{"entra-id", "auth0", "keycloak", "okta", "cognito", "generic-oauth2"}
	if len(profiles) != len(wantNames) {
		t.Fatalf("profile count = %d, want %d", len(profiles), len(wantNames))
	}

	wantClaims := map[string][]string{
		"entra-id":       {"scp", "roles", "oid", "tid", "azp", "ver", "idtyp"},
		"auth0":          {"permissions", "scope", "azp"},
		"keycloak":       {"realm_access", "resource_access"},
		"okta":           {"scp", "groups"},
		"cognito":        {"cognito:groups", "token_use", "username"},
		"generic-oauth2": {"client_id", "scope"},
	}
	for _, name := range wantNames {
		claims, ok := profiles[name]
		if !ok {
			t.Errorf("profile %q is missing", name)
			continue
		}
		for _, claim := range wantClaims[name] {
			if _, ok := claims[claim]; !ok {
				t.Errorf("profile %q is missing claim %q", name, claim)
			}
		}
		if _, ok := claims["sub"]; ok {
			t.Errorf("profile %q unexpectedly seeds sub", name)
		}
		if _, ok := claims["aud"]; ok {
			t.Errorf("profile %q unexpectedly seeds aud", name)
		}
	}

	keycloak := profiles["keycloak"]
	realmAccess, ok := keycloak["realm_access"].(map[string]any)
	if !ok || !reflect.DeepEqual(realmAccess["roles"], []any{"user", "reader"}) {
		t.Errorf("keycloak realm_access.roles = %#v, want role array", keycloak["realm_access"])
	}
	resourceAccess, ok := keycloak["resource_access"].(map[string]any)
	if !ok || resourceAccess["test-client"] == nil {
		t.Errorf("keycloak resource_access = %#v, want client roles object", keycloak["resource_access"])
	}

	if _, ok := profiles["entra-id"]["roles"].([]any); !ok {
		t.Errorf("entra-id roles type = %T, want array", profiles["entra-id"]["roles"])
	}
	if _, ok := profiles["auth0"]["permissions"].([]any); !ok {
		t.Errorf("auth0 permissions type = %T, want array", profiles["auth0"]["permissions"])
	}
	if _, ok := profiles["okta"]["scp"].([]any); !ok {
		t.Errorf("okta scp type = %T, want array", profiles["okta"]["scp"])
	}
	if _, ok := profiles["cognito"]["cognito:groups"].([]any); !ok {
		t.Errorf("cognito groups type = %T, want array", profiles["cognito"]["cognito:groups"])
	}
}
