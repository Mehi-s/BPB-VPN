package main

import (
	"encoding/json"
	"fmt"
	"strings"
)

// applyPerApp excludes the given processes from the proxy by routing their
// traffic to the direct outbound. Xray compares process names without ".exe",
// and the comparison is case-sensitive, so callers pass the name as the
// process list reported it.
func applyPerApp(raw, mode string, apps []string) (string, error) {
	if mode != "exclude" {
		return raw, nil
	}
	names := normalizeApps(apps)
	if len(names) == 0 {
		return raw, nil
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		return "", fmt.Errorf("config error: %w", err)
	}
	routing, _ := m["routing"].(map[string]any)
	if routing == nil {
		routing = map[string]any{}
	}
	rules, _ := routing["rules"].([]any)
	rule := map[string]any{
		"type":        "field",
		"processName": names,
		"outboundTag": "direct",
	}
	routing["rules"] = append([]any{rule}, rules...)
	m["routing"] = routing
	b, err := json.Marshal(m)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func normalizeApps(apps []string) []string {
	seen := make(map[string]struct{}, len(apps))
	out := make([]string, 0, len(apps))
	for _, a := range apps {
		name := strings.TrimSpace(a)
		if len(name) > 4 && strings.EqualFold(name[len(name)-4:], ".exe") {
			name = name[:len(name)-4]
		}
		if name == "" {
			continue
		}
		key := strings.ToLower(name)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, name)
	}
	return out
}
