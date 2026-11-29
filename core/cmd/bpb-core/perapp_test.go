package main

import (
	"encoding/json"
	"testing"
)

func TestApplyPerAppExclude(t *testing.T) {
	raw := `{"outbounds":[{"tag":"direct"}],"routing":{"domainStrategy":"AsIs","rules":[{"type":"field","domain":["example.com"],"outboundTag":"proxy"}]}}`
	out, err := applyPerApp(raw, "exclude", []string{"chrome.exe", " Chrome ", "chrome", ""})
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(out), &m); err != nil {
		t.Fatal(err)
	}
	routing := m["routing"].(map[string]any)
	if routing["domainStrategy"] != "AsIs" {
		t.Fatalf("routing settings lost: %v", routing)
	}
	rules := routing["rules"].([]any)
	if len(rules) != 2 {
		t.Fatalf("rules = %d, want 2", len(rules))
	}
	first := rules[0].(map[string]any)
	if first["outboundTag"] != "direct" {
		t.Fatalf("outboundTag = %v, want direct", first["outboundTag"])
	}
	names := first["processName"].([]any)
	if len(names) != 1 || names[0] != "chrome" {
		t.Fatalf("processName = %v, want [chrome]", names)
	}
	if second := rules[1].(map[string]any); second["outboundTag"] != "proxy" {
		t.Fatalf("existing rule changed: %v", second)
	}
}

func TestApplyPerAppPassthrough(t *testing.T) {
	raw := `{"routing":{"rules":[]}}`
	for _, mode := range []string{"off", "include"} {
		out, err := applyPerApp(raw, mode, []string{"chrome.exe"})
		if err != nil || out != raw {
			t.Fatalf("mode %s: out=%q err=%v", mode, out, err)
		}
	}
	out, err := applyPerApp(raw, "exclude", nil)
	if err != nil || out != raw {
		t.Fatalf("empty apps: out=%q err=%v", out, err)
	}
}
