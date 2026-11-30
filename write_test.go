package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
)

// fakeConsole keeps DNS records, policies and their order in memory, and
// counts the requests that change something.
type fakeConsole struct {
	mu       sync.Mutex
	records  []dnsRecord
	policies []map[string]any
	order    map[string]policyOrder // by "from>to"
	writes   []string
}

func (f *fakeConsole) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Method != http.MethodGet {
		f.writes = append(f.writes, r.Method+" "+r.URL.Path)
	}
	path := strings.TrimPrefix(r.URL.Path, "/proxy/network/integration/v1/sites/site-1")
	reply := func(v any) { json.NewEncoder(w).Encode(v) }
	switch {
	case path == "/dns/policies" && r.Method == http.MethodGet:
		reply(map[string]any{"data": f.records})
	case path == "/dns/policies" && r.Method == http.MethodPost:
		var rec dnsRecord
		json.NewDecoder(r.Body).Decode(&rec)
		rec.ID = fmt.Sprint("dns-", len(f.records)+1)
		f.records = append(f.records, rec)
		w.WriteHeader(http.StatusCreated)
		reply(rec)
	case path == "/firewall/zones":
		reply(map[string]any{"data": []map[string]any{{"id": "ext", "name": "External"}, {"id": "int", "name": "Internal"}, {"id": "gw", "name": "Gateway"}}})
	case path == "/firewall/policies" && r.Method == http.MethodGet:
		reply(map[string]any{"data": f.policies})
	case path == "/firewall/policies" && r.Method == http.MethodPost:
		var p map[string]any
		json.NewDecoder(r.Body).Decode(&p)
		p["id"] = fmt.Sprint("pol-", len(f.policies)+1)
		p["metadata"] = map[string]any{"origin": "USER_DEFINED"}
		f.policies = append(f.policies, p)
		// Like the console, a new policy is added to the end of the list.
		key := p["source"].(map[string]any)["zoneId"].(string) + ">" + p["destination"].(map[string]any)["zoneId"].(string)
		o := f.order[key]
		o.After = append(o.After, p["id"].(string))
		f.order[key] = o
		w.WriteHeader(http.StatusCreated)
		reply(p)
	case strings.HasPrefix(path, "/firewall/policies/") && path != "/firewall/policies/ordering":
		id := strings.TrimPrefix(path, "/firewall/policies/")
		i := slices.IndexFunc(f.policies, func(p map[string]any) bool { return p["id"] == id })
		if i < 0 {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		switch r.Method {
		case http.MethodPut:
			var p map[string]any
			json.NewDecoder(r.Body).Decode(&p)
			p["id"], p["metadata"] = id, f.policies[i]["metadata"]
			f.policies[i] = p
			reply(p)
		case http.MethodDelete:
			f.policies = slices.Delete(f.policies, i, i+1)
			for k, o := range f.order {
				drop := func(s string) bool { return s == id }
				f.order[k] = policyOrder{Before: slices.DeleteFunc(o.Before, drop), After: slices.DeleteFunc(o.After, drop)}
			}
		}
	case path == "/firewall/policies/ordering":
		key := r.URL.Query().Get("sourceFirewallZoneId") + ">" + r.URL.Query().Get("destinationFirewallZoneId")
		if r.Method == http.MethodPut {
			var body struct {
				Order policyOrder `json:"orderedFirewallPolicyIds"`
			}
			json.NewDecoder(r.Body).Decode(&body)
			f.order[key] = body.Order
		}
		reply(map[string]any{"orderedFirewallPolicyIds": f.order[key]})
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func (f *fakeConsole) takeWrites() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	w := f.writes
	f.writes = nil
	return w
}

func TestDNSAddOnlyWritesWithApplyAndOnce(t *testing.T) {
	f := &fakeConsole{order: map[string]policyOrder{}}
	c := testClient(t, f.serve)

	if err := dnsAddCmd(c, []string{"NAS.home.arpa", "192.168.1.10"}); err != nil {
		t.Fatal(err)
	}
	if w := f.takeWrites(); len(w) != 0 {
		t.Fatalf("dry run wrote %v", w)
	}
	if err := dnsAddCmd(c, []string{"nas.home.arpa", "192.168.1.10", "-apply"}); err != nil {
		t.Fatal(err)
	}
	if w := f.takeWrites(); len(w) != 1 || !strings.HasPrefix(w[0], "POST") {
		t.Fatalf("apply wrote %v, want one POST", w)
	}
	if got := f.records[0]; got.Domain != "nas.home.arpa" || got.IPv4 != "192.168.1.10" || got.Type != "A_RECORD" {
		t.Errorf("record = %+v", got)
	}
	if err := dnsAddCmd(c, []string{"-apply", "nas.home.arpa", "192.168.1.10"}); err != nil {
		t.Fatal(err)
	}
	if w := f.takeWrites(); len(w) != 0 {
		t.Errorf("second apply wrote %v, want nothing", w)
	}
	if err := dnsAddCmd(c, []string{"nas.home.arpa", "192.168.1.300"}); err == nil {
		t.Error("an invalid address should be refused")
	}
}

func writePolicyFile(t *testing.T, policies []filePolicy) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "policies.json")
	b, _ := json.Marshal(policies)
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

var vpnPeers = []filePolicy{
	{Name: "Block VPN peers to the LAN", From: "External", To: "Internal", Action: "BLOCK", Src: []string{"10.8.0.0/24"}, States: []string{"NEW"}},
	{Name: "Block VPN peers to the gateway", From: "External", To: "Gateway", Action: "BLOCK", Src: []string{"10.8.0.0/24"}, States: []string{"NEW"}},
}

func TestPolicySyncCreatesThenSettles(t *testing.T) {
	f := &fakeConsole{
		// One policy made in the UniFi app, and one built in.
		policies: []map[string]any{
			{"id": "mine", "name": "My allow", "metadata": map[string]any{"origin": "USER_DEFINED"}},
			{"id": "sys", "name": "Block All Traffic", "metadata": map[string]any{"origin": "SYSTEM_DEFINED"}},
		},
		order: map[string]policyOrder{"ext>int": {Before: []string{"mine"}}},
	}
	c := testClient(t, f.serve)
	file := writePolicyFile(t, vpnPeers)

	if err := policySyncCmd(c, []string{"-f", file}); err != nil {
		t.Fatal(err)
	}
	if w := f.takeWrites(); len(w) != 0 {
		t.Fatalf("dry run wrote %v", w)
	}
	if err := policySyncCmd(c, []string{"-f", file, "-apply"}); err != nil {
		t.Fatal(err)
	}
	if len(f.policies) != 4 {
		t.Fatalf("got %d policies, want 4", len(f.policies))
	}
	if got := f.order["ext>int"].Before; !slices.Equal(got, []string{"pol-3", "mine"}) {
		t.Errorf("External -> Internal order = %v, want the synced policy ahead of yours", got)
	}
	if got := f.order["ext>gw"]; !slices.Equal(got.Before, []string{"pol-4"}) || len(got.After) != 0 {
		t.Errorf("External -> Gateway order = %+v, want pol-4 first", got)
	}
	src := f.policies[2]["source"].(map[string]any)["trafficFilter"].(map[string]any)["ipAddressFilter"].(map[string]any)
	if v := src["items"].([]any)[0].(map[string]any)["value"]; v != "10.8.0.0/24" {
		t.Errorf("source = %v, want 10.8.0.0/24", v)
	}
	if d := f.policies[2]["description"].(string); !strings.Contains(d, syncMarker) {
		t.Errorf("description %q is missing the marker", d)
	}

	f.takeWrites()
	if err := policySyncCmd(c, []string{"-f", file, "-apply"}); err != nil {
		t.Fatal(err)
	}
	if w := f.takeWrites(); len(w) != 0 {
		t.Errorf("second apply wrote %v, want nothing", w)
	}
}

func TestPolicySyncUpdatesAndRemovesOnlyItsOwn(t *testing.T) {
	f := &fakeConsole{
		policies: []map[string]any{{"id": "mine", "name": "My allow", "metadata": map[string]any{"origin": "USER_DEFINED"}}},
		order:    map[string]policyOrder{},
	}
	c := testClient(t, f.serve)
	if err := policySyncCmd(c, []string{"-f", writePolicyFile(t, vpnPeers), "-apply"}); err != nil {
		t.Fatal(err)
	}
	f.takeWrites()

	// Change the first policy and drop the second from the file.
	changed := []filePolicy{vpnPeers[0]}
	changed[0].States = []string{"NEW", "INVALID"}
	if err := policySyncCmd(c, []string{"-f", writePolicyFile(t, changed), "-apply"}); err != nil {
		t.Fatal(err)
	}
	w := f.takeWrites()
	if !slices.Equal(w, []string{"PUT /proxy/network/integration/v1/sites/site-1/firewall/policies/pol-2", "DELETE /proxy/network/integration/v1/sites/site-1/firewall/policies/pol-3"}) {
		t.Errorf("writes = %v, want one update and one removal", w)
	}
	if !slices.ContainsFunc(f.policies, func(p map[string]any) bool { return p["id"] == "mine" }) {
		t.Error("the policy made in the app was removed")
	}
}

func TestPolicyBodyChecksTheFile(t *testing.T) {
	zones := map[string]string{"External": "ext", "Internal": "int"}
	for _, p := range []filePolicy{
		{Name: "a", From: "External", To: "Nowhere", Action: "BLOCK"},
		{Name: "b", From: "External", To: "Internal", Action: "DROP"},
		{Name: "c", From: "External", To: "Internal", Action: "BLOCK", Src: []string{"10.8.0.0/33"}},
		{Name: "d", From: "External", To: "Internal", Action: "ALLOW", Ports: []string{"445"}},
		{Name: "e", From: "External", To: "Internal", Action: "ALLOW", Protocol: "tcp", Ports: []string{"70000"}},
	} {
		if _, err := p.body(zones); err == nil {
			t.Errorf("policy %s should be refused", p.Name)
		}
	}
	ok := filePolicy{Name: "nas", From: "External", To: "Internal", Action: "ALLOW",
		Src: []string{"192.168.1.10"}, Dst: []string{"192.168.0.50"}, Protocol: "tcp", Ports: []string{"445", "8000-8100"}}
	body, err := ok.body(zones)
	if err != nil {
		t.Fatal(err)
	}
	tf := body["destination"].(map[string]any)["trafficFilter"].(map[string]any)
	if tf["type"] != "IP_ADDRESS" || tf["portFilter"] == nil {
		t.Errorf("destination filter = %v, want addresses and ports", tf)
	}
}

func TestDifferences(t *testing.T) {
	want := normalize(map[string]any{"name": "x", "enabled": true, "connectionStateFilter": []string{"NEW", "INVALID"},
		"source": map[string]any{"zoneId": "ext"}})
	have := normalize(map[string]any{"id": "1", "index": 10000, "name": "x", "enabled": true, "connectionStateFilter": []string{"INVALID", "NEW"},
		"source": map[string]any{"zoneId": "ext", "trafficFilter": nil}, "ipsecFilter": nil, "loggingEnabled": false})
	if d := differences(want, have); len(d) != 0 {
		t.Errorf("same policy reported as %v", d)
	}
	have["schedule"] = map[string]any{"mode": "EVERY_DAY"}
	have["source"].(map[string]any)["trafficFilter"] = map[string]any{"type": "MAC_ADDRESS"}
	if d := differences(want, have); !slices.Equal(d, []string{"schedule", "source"}) {
		t.Errorf("differences = %v, want [schedule source]", d)
	}
}

func TestPutFirst(t *testing.T) {
	o, changed := putFirst(policyOrder{Before: []string{"a", "g"}, After: []string{"h", "b"}}, []string{"g", "h"})
	if !changed || !slices.Equal(o.Before, []string{"g", "h", "a"}) || !slices.Equal(o.After, []string{"b"}) {
		t.Errorf("got %+v, %t", o, changed)
	}
	if _, changed = putFirst(policyOrder{Before: []string{"g", "h", "a"}}, []string{"g", "h"}); changed {
		t.Error("already first should be unchanged")
	}
}
