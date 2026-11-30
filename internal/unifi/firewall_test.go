package unifi

import (
	"encoding/json"
	"slices"
	"testing"
)

func TestHitsForUsesTheZonePairsChain(t *testing.T) {
	// The catch-all policies of every zone pair share one index.
	hits := Hits{2147483647: {"WAN_LOCAL": 47179, "LAN_WAN": 3206237}}
	for _, tc := range []struct {
		from, to string
		want     int64
		ok       bool
	}{
		{"External", "Gateway", 47179, true},
		{"Internal", "External", 3206237, true},
		{"External", "Internal", 0, false},
		{"Hotspot", "External", 0, false},
	} {
		if got, ok := hits.For(2147483647, tc.from, tc.to); got != tc.want || ok != tc.ok {
			t.Errorf("%s -> %s = %d, %t; want %d, %t", tc.from, tc.to, got, ok, tc.want, tc.ok)
		}
	}
}

func TestPutFirst(t *testing.T) {
	o, changed := PutFirst(PolicyOrder{Before: []string{"a", "g"}, After: []string{"h", "b"}}, []string{"g", "h"})
	if !changed || !slices.Equal(o.Before, []string{"g", "h", "a"}) || !slices.Equal(o.After, []string{"b"}) {
		t.Errorf("got %+v, %t", o, changed)
	}
	if _, changed = PutFirst(PolicyOrder{Before: []string{"g", "h", "a"}}, []string{"g", "h"}); changed {
		t.Error("already first should be unchanged")
	}
}

// decode makes a Policy or Route the way the client does, from the API's JSON.
func decode[T any](t *testing.T, v map[string]any) T {
	t.Helper()
	b, _ := json.Marshal(v)
	var out T
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestPolicyDifferences(t *testing.T) {
	want := map[string]any{"name": "x", "enabled": true, "connectionStateFilter": []string{"NEW", "INVALID"},
		"source": map[string]any{"zoneId": "ext"}}
	have := map[string]any{"id": "1", "index": 10000, "name": "x", "enabled": true, "connectionStateFilter": []string{"INVALID", "NEW"},
		"source": map[string]any{"zoneId": "ext", "trafficFilter": nil}, "ipsecFilter": nil, "loggingEnabled": false}
	if d := decode[Policy](t, have).Differences(want); len(d) != 0 {
		t.Errorf("same policy reported as %v", d)
	}
	have["schedule"] = map[string]any{"mode": "EVERY_DAY"}
	have["source"] = map[string]any{"zoneId": "ext", "trafficFilter": map[string]any{"type": "MAC_ADDRESS"}}
	if d := decode[Policy](t, have).Differences(want); !slices.Equal(d, []string{"schedule", "source"}) {
		t.Errorf("differences = %v, want [schedule source]", d)
	}
}

func TestPolicyOwnership(t *testing.T) {
	p := decode[Policy](t, map[string]any{"description": "why " + SyncMarker, "metadata": map[string]any{"origin": "USER_DEFINED"}})
	if !p.Mine() || !p.Managed() {
		t.Errorf("Mine %t, Managed %t; want both", p.Mine(), p.Managed())
	}
	if p = decode[Policy](t, map[string]any{"metadata": map[string]any{"origin": "SYSTEM_DEFINED"}}); p.Mine() || p.Managed() {
		t.Errorf("built-in: Mine %t, Managed %t", p.Mine(), p.Managed())
	}
}

func TestRouteDifferencesIgnoresFieldsOnlyTheConsoleHas(t *testing.T) {
	want := map[string]any{"description": "r", "kill_switch_enabled": false}
	r := decode[Route](t, map[string]any{"_id": "1", "description": "r", "kill_switch_enabled": true, "next_hop": "x"})
	if d := r.Differences(want); !slices.Equal(d, []string{"kill_switch_enabled"}) {
		t.Errorf("got %v", d)
	}
	if r.ID != "1" || r.Description != "r" {
		t.Errorf("typed fields = %q, %q", r.ID, r.Description)
	}
}

func TestPolicyBodyChecksTheFile(t *testing.T) {
	zones := map[string]string{"External": "ext", "Internal": "int"}
	for _, p := range []FilePolicy{
		{Name: "a", From: "External", To: "Nowhere", Action: "BLOCK"},
		{Name: "b", From: "External", To: "Internal", Action: "DROP"},
		{Name: "c", From: "External", To: "Internal", Action: "BLOCK", Src: []string{"10.8.0.0/33"}},
		{Name: "d", From: "External", To: "Internal", Action: "ALLOW", Ports: []string{"445"}},
		{Name: "e", From: "External", To: "Internal", Action: "ALLOW", Protocol: "tcp", Ports: []string{"70000"}},
	} {
		if _, err := p.Body(zones); err == nil {
			t.Errorf("policy %s should be refused", p.Name)
		}
	}
	ok := FilePolicy{Name: "nas", From: "External", To: "Internal", Action: "ALLOW",
		Src: []string{"10.8.0.1"}, Dst: []string{"192.168.1.10"}, Protocol: "tcp", Ports: []string{"445", "8000-8100"}}
	body, err := ok.Body(zones)
	if err != nil {
		t.Fatal(err)
	}
	tf := body["destination"].(map[string]any)["trafficFilter"].(map[string]any)
	if tf["type"] != "IP_ADDRESS" || tf["portFilter"] == nil {
		t.Errorf("destination filter = %v, want addresses and ports", tf)
	}
}

func TestRouteSpecBody(t *testing.T) {
	body, err := RouteSpec{Name: "r", Addresses: []string{"10.8.0.1/24", "fd00::1"}, VPNClientID: "vpn", FromID: "lan"}.Body()
	if err != nil {
		t.Fatal(err)
	}
	addrs := body["ip_addresses"].([]any)
	if a := addrs[0].(map[string]any); a["ip_or_subnet"] != "10.8.0.0/24" || a["ip_version"] != "v4" {
		t.Errorf("first address = %v, want the subnet 10.8.0.0/24", a)
	}
	if a := addrs[1].(map[string]any); a["ip_version"] != "v6" {
		t.Errorf("second address = %v, want v6", a)
	}
	if _, err := (RouteSpec{Addresses: []string{"not-an-ip"}}).Body(); err == nil {
		t.Error("a bad address passed")
	}
}
