package composition

import "strings"

// appendAuthProviderConfigurations keeps the built-in catalog stable while
// allowing an embedding product to add provider metadata that contains no
// deployment secret. A product provider may not replace a built-in key.
func appendAuthProviderConfigurations(
	builtIn []map[string]any,
	product []map[string]any,
) []map[string]any {
	out := make([]map[string]any, 0, len(builtIn)+len(product))
	seen := make(map[string]struct{}, len(builtIn)+len(product))
	appendUnique := func(values []map[string]any) {
		for _, raw := range values {
			cloned := make(map[string]any, len(raw))
			for key, value := range raw {
				cloned[key] = value
			}
			key, _ := cloned["key"].(string)
			key = strings.ToLower(strings.TrimSpace(key))
			if key == "" {
				continue
			}
			if _, exists := seen[key]; exists {
				continue
			}
			seen[key] = struct{}{}
			cloned["key"] = key
			out = append(out, cloned)
		}
	}
	appendUnique(builtIn)
	appendUnique(product)
	return out
}
