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

// fakeNetworks keeps the console's network list and policy-based routes in
// memory, and counts the requests that change something. Like the console,
// removing a VPN client also removes the routes through it.
type fakeNetworks struct {
	mu     sync.Mutex
	nets   []map[string]any
	routes []map[string]any
	writes []string
}

func newFakeNetworks(t *testing.T) (*fakeNetworks, *client) {
	f := &fakeNetworks{nets: []map[string]any{
		{"_id": "lan", "name": "Default", "purpose": "corporate", "enabled": true},
		{"_id": "wan", "name": "Internet 1", "purpose": "wan", "enabled": true},
	}}
	return f, testClient(t, f.serve)
}

func (f *fakeNetworks) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Method != http.MethodGet {
		f.writes = append(f.writes, r.Method+" "+r.URL.Path)
	}
	var body map[string]any
	json.NewDecoder(r.Body).Decode(&body)
	classic := func(data any) {
		json.NewEncoder(w).Encode(map[string]any{"meta": map[string]any{"rc": "ok"}, "data": data})
	}
	byID := func(list []map[string]any, id string) int {
		return slices.IndexFunc(list, func(m map[string]any) bool { return m["_id"] == id })
	}
	const nets, routes = "/proxy/network/api/s/default/rest/networkconf", "/proxy/network/v2/api/site/default/trafficroutes"
	switch p := r.URL.Path; {
	case p == nets && r.Method == http.MethodGet:
		classic(f.nets)
	case p == nets && r.Method == http.MethodPost:
		body["_id"] = fmt.Sprint("net-", len(f.nets)+1)
		f.nets = append(f.nets, body)
		classic([]any{body})
	case strings.HasPrefix(p, nets+"/") && r.Method == http.MethodPut:
		i := byID(f.nets, strings.TrimPrefix(p, nets+"/"))
		for k, v := range body {
			f.nets[i][k] = v
		}
		classic([]any{f.nets[i]})
	case strings.HasPrefix(p, nets+"/") && r.Method == http.MethodDelete:
		id := strings.TrimPrefix(p, nets+"/")
		f.nets = slices.DeleteFunc(f.nets, func(m map[string]any) bool { return m["_id"] == id })
		f.routes = slices.DeleteFunc(f.routes, func(m map[string]any) bool { return m["network_id"] == id })
		classic([]any{})
	case p == routes && r.Method == http.MethodGet:
		json.NewEncoder(w).Encode(f.routes)
	case p == routes && r.Method == http.MethodPost:
		body["_id"] = fmt.Sprint("route-", len(f.routes)+1)
		f.routes = append(f.routes, body)
		w.WriteHeader(http.StatusCreated)
		json.NewEncoder(w).Encode(body)
	case strings.HasPrefix(p, routes+"/") && r.Method == http.MethodPut:
		f.routes[byID(f.routes, strings.TrimPrefix(p, routes+"/"))] = body
		json.NewEncoder(w).Encode(body)
	case strings.HasPrefix(p, routes+"/") && r.Method == http.MethodDelete:
		id := strings.TrimPrefix(p, routes+"/")
		f.routes = slices.DeleteFunc(f.routes, func(m map[string]any) bool { return m["_id"] == id })
	default:
		http.NotFound(w, r)
	}
}

func (f *fakeNetworks) takeWrites() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	w := f.writes
	f.writes = nil
	return w
}

func wgConfig(key, address string) string {
	return "[Interface]\nPrivateKey = " + key + "\nAddress = " + address + "\nDNS = 192.168.0.1\n\n" +
		"[Peer]\nPublicKey = serverkey\nEndpoint = 203.0.113.7:51820\nAllowedIPs = 10.8.0.0/24\n"
}

func writeConfig(t *testing.T, text string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "wg.conf")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestVPNAddCreatesThenReplacesTheFile(t *testing.T) {
	f, c := newFakeNetworks(t)
	file := writeConfig(t, wgConfig("key-1", "10.8.0.2/32"))

	if err := vpnAddCmd(c, []string{"Office VPN", "-f", file}); err != nil {
		t.Fatal(err)
	}
	if w := f.takeWrites(); len(w) != 0 {
		t.Fatalf("without -apply it wrote %v", w)
	}
	if err := vpnAddCmd(c, []string{"Office VPN", "-f", file, "-apply"}); err != nil {
		t.Fatal(err)
	}
	if w := f.takeWrites(); !slices.Equal(w, []string{"POST /proxy/network/api/s/default/rest/networkconf"}) {
		t.Fatalf("writes = %v", w)
	}
	added := f.nets[len(f.nets)-1]
	if added["purpose"] != "vpn-client" || added["vpn_type"] != "wireguard-client" || added["wireguard_client_mode"] != "file" {
		t.Errorf("added %v", added)
	}

	if err := vpnAddCmd(c, []string{"office vpn", "-f", file, "-apply"}); err != nil {
		t.Fatal(err)
	}
	if w := f.takeWrites(); len(w) != 0 {
		t.Fatalf("second run wrote %v", w)
	}

	// A new key, as when the other end makes one, read from stdin.
	stdin = strings.NewReader(wgConfig("key-2", "10.8.0.2/32"))
	t.Cleanup(func() { stdin = os.Stdin })
	if err := vpnAddCmd(c, []string{"Office VPN", "-f", "-", "-apply"}); err != nil {
		t.Fatal(err)
	}
	if w := f.takeWrites(); len(w) != 1 || !strings.HasPrefix(w[0], "PUT ") {
		t.Fatalf("writes = %v", w)
	}
	if !strings.Contains(f.nets[len(f.nets)-1]["wireguard_client_configuration_file"].(string), "key-2") {
		t.Error("the file wasn't replaced")
	}
	if got := f.nets[len(f.nets)-1]["wireguard_client_configuration_filename"]; got != "wg.conf" {
		t.Errorf("from stdin, the file's name changed to %v", got)
	}
}

func TestVPNAddFilename(t *testing.T) {
	f, c := newFakeNetworks(t)
	file := writeConfig(t, wgConfig("key-1", "10.8.0.2/32"))
	filename := func() any { return f.nets[len(f.nets)-1]["wireguard_client_configuration_filename"] }

	// From stdin, a new client's file is named after it.
	stdin = strings.NewReader(wgConfig("key-1", "10.8.0.2/32"))
	t.Cleanup(func() { stdin = os.Stdin })
	if err := vpnAddCmd(c, []string{"Office VPN", "-f", "-", "-apply"}); err != nil {
		t.Fatal(err)
	}
	if got := filename(); got != "office-vpn.conf" {
		t.Errorf("from stdin: %v", got)
	}

	// From a file, the file's own name, as when uploading it in the UniFi app.
	if err := vpnAddCmd(c, []string{"Office VPN", "-f", file, "-apply"}); err != nil {
		t.Fatal(err)
	}
	if got := filename(); got != "wg.conf" {
		t.Errorf("from a file: %v", got)
	}

	f.takeWrites()
	if err := vpnAddCmd(c, []string{"Office VPN", "-f", file, "-filename", "home.conf", "-apply"}); err != nil {
		t.Fatal(err)
	}
	if w := f.takeWrites(); len(w) != 1 || filename() != "home.conf" {
		t.Errorf("writes = %v, file name %v", w, filename())
	}
	if err := vpnAddCmd(c, []string{"Office VPN", "-f", file, "-filename", "home.conf", "-apply"}); err != nil {
		t.Fatal(err)
	}
	if w := f.takeWrites(); len(w) != 0 {
		t.Errorf("second run wrote %v", w)
	}

	if err := vpnAddCmd(c, []string{"Office VPN", "-f", file, "-filename", "../x.conf"}); err == nil {
		t.Error("a path was taken as a file name")
	}
}

func TestVPNAddRefusesANetworkOfAnotherKind(t *testing.T) {
	_, c := newFakeNetworks(t)
	file := writeConfig(t, wgConfig("key-1", "10.8.0.2/32"))
	err := vpnAddCmd(c, []string{"Default", "-f", file})
	if err == nil || !strings.Contains(err.Error(), "corporate") {
		t.Fatalf("err = %v", err)
	}
}

func TestParseWGFile(t *testing.T) {
	if _, err := parseWGFile(wgConfig("key", "10.8.0.2/32")); err != nil {
		t.Fatal(err)
	}
	noDNS := strings.Replace(wgConfig("key", "10.8.0.2/32"), "DNS = 192.168.0.1\n", "", 1)
	if _, err := parseWGFile(noDNS); err == nil || !strings.Contains(err.Error(), "DNS") {
		t.Errorf("without DNS: err = %v", err)
	}
	if _, err := parseWGFile("[Interface]\nAddress = 10.0.0.2/32\n"); err == nil {
		t.Error("a file without keys passed")
	}
}

func TestFileChangesKeepsTheKeyOut(t *testing.T) {
	n := network{Enabled: true, File: wgConfig("old-secret", "10.8.0.2/32"), Filename: "a.conf"}
	conf, _ := parseWGFile(wgConfig("new-secret", "10.8.0.3/32"))
	got := fileChanges(n, conf, "b.conf")
	if strings.Contains(got, "secret") {
		t.Fatalf("the plan shows a key: %s", got)
	}
	if got != `file name "a.conf" -> "b.conf", new private key, address 10.8.0.2/32 -> 10.8.0.3/32` {
		t.Errorf("got %q", got)
	}
}

func TestRouteAddCreatesThenSettles(t *testing.T) {
	f, c := newFakeNetworks(t)
	f.nets = append(f.nets, map[string]any{"_id": "vpn", "name": "Office VPN", "purpose": "vpn-client", "enabled": true})
	args := []string{"to the office", "10.8.0.0/24", "-via", "office vpn"}

	if err := routeAddCmd(c, args); err != nil {
		t.Fatal(err)
	}
	if w := f.takeWrites(); len(w) != 0 {
		t.Fatalf("without -apply it wrote %v", w)
	}
	if err := routeAddCmd(c, append(args, "-apply")); err != nil {
		t.Fatal(err)
	}
	if w := f.takeWrites(); !slices.Equal(w, []string{"POST /proxy/network/v2/api/site/default/trafficroutes"}) {
		t.Fatalf("writes = %v", w)
	}
	r := f.routes[0]
	if r["network_id"] != "vpn" || r["target_devices"].([]any)[0].(map[string]any)["network_id"] != "lan" {
		t.Errorf("route = %v", r)
	}

	if err := routeAddCmd(c, append(args, "-apply")); err != nil {
		t.Fatal(err)
	}
	if w := f.takeWrites(); len(w) != 0 {
		t.Fatalf("second run wrote %v", w)
	}

	if err := routeAddCmd(c, append(args, "-kill-switch", "-apply")); err != nil {
		t.Fatal(err)
	}
	if w := f.takeWrites(); !slices.Equal(w, []string{"PUT /proxy/network/v2/api/site/default/trafficroutes/route-1"}) {
		t.Fatalf("writes = %v", w)
	}
	if f.routes[0]["kill_switch_enabled"] != true {
		t.Error("kill switch still off")
	}
}

func TestRouteAddChecksItsArguments(t *testing.T) {
	f, c := newFakeNetworks(t)
	f.nets = append(f.nets, map[string]any{"_id": "vpn", "name": "Office VPN", "purpose": "vpn-client"})
	for _, args := range [][]string{
		{"r", "10.8.0.0/24", "-via", "Nowhere"},
		{"r", "10.8.0.0/24", "-via", "Office VPN", "-from", "Internet 1"},
		{"r", "not-an-ip", "-via", "Office VPN"},
		{"r", "10.8.0.0/24"},
	} {
		if err := routeAddCmd(c, args); err == nil {
			t.Errorf("%v: no error", args)
		}
	}
}

func TestVPNRmRemovesItsRoutesFirst(t *testing.T) {
	f, c := newFakeNetworks(t)
	f.nets = append(f.nets, map[string]any{"_id": "vpn", "name": "Office VPN", "purpose": "vpn-client"})
	f.routes = []map[string]any{
		{"_id": "r1", "description": "to the office", "network_id": "vpn"},
		{"_id": "r2", "description": "elsewhere", "network_id": "other"},
	}
	if err := vpnRmCmd(c, []string{"Office VPN", "-apply"}); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"DELETE /proxy/network/v2/api/site/default/trafficroutes/r1",
		"DELETE /proxy/network/api/s/default/rest/networkconf/vpn",
	}
	if w := f.takeWrites(); !slices.Equal(w, want) {
		t.Fatalf("writes = %v", w)
	}
	if len(f.routes) != 1 || f.routes[0]["_id"] != "r2" {
		t.Errorf("routes left = %v", f.routes)
	}
}
