package composition

import "testing"

func TestAppendAuthProviderConfigurationsAddsProductProviderWithoutReplacingBuiltIn(t *testing.T) {
	builtIn := []map[string]any{{"key": "local", "label": "Password"}}
	product := []map[string]any{
		{"key": " LOCAL ", "label": "Replacement"},
		{"key": " Verdent ", "label": "Verdent", "type": "oauth2", "enabled": true},
	}

	got := appendAuthProviderConfigurations(builtIn, product)
	if len(got) != 2 {
		t.Fatalf("providers=%#v", got)
	}
	if got[0]["label"] != "Password" || got[1]["key"] != "verdent" || got[1]["enabled"] != true {
		t.Fatalf("providers=%#v", got)
	}
	got[0]["label"] = "mutated"
	if builtIn[0]["label"] != "Password" {
		t.Fatal("built-in provider map was mutated")
	}
}
