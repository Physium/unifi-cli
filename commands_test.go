package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// testClient points a client at srv, which answers both the official API
// (site "site-1", short name "default") and whatever console paths the test
// adds.
func testClient(t *testing.T, console http.HandlerFunc) *client {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-API-KEY") != "secret" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.URL.Path == "/proxy/network/integration/v1/sites" {
			w.Write([]byte(`{"data":[{"id":"site-1","internalReference":"default","name":"Default"}]}`))
			return
		}
		console(w, r)
	}))
	t.Cleanup(srv.Close)

	t.Setenv("UNIFI_API_KEY", "secret")
	t.Setenv("UNIFI_HOST", strings.TrimPrefix(srv.URL, "https://"))
	t.Setenv("UNIFI_INSECURE", "true")
	t.Setenv("UNIFI_CONSOLE_ID", "")
	t.Setenv("UNIFI_SITE_ID", "")
	c, err := newClient()
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestAdminActivityReadsEveryPage(t *testing.T) {
	var pages []int
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/proxy/network/v2/api/site/default/system-log/admin-activity" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		var body struct {
			PageNumber int `json:"pageNumber"`
		}
		json.NewDecoder(r.Body).Decode(&body)
		pages = append(pages, body.PageNumber)
		w.Write([]byte(`{"total_page_count":2,"data":[{"timestamp":` + map[int]string{0: "2", 1: "1"}[body.PageNumber] + `,"key":"GENERATED"}]}`))
	})

	got, err := c.adminActivity(time.Now().Add(-time.Hour), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || len(pages) != 2 || pages[1] != 1 {
		t.Errorf("got %d entries from pages %v, want 2 entries from pages [0 1]", len(got), pages)
	}
}

func TestClassicReportsErrorReply(t *testing.T) {
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"meta":{"rc":"error","msg":"api.err.NoSiteContext"},"data":[]}`))
	})
	var out []any
	err := c.classic("/api/s/default/rest/networkconf", &out)
	if err == nil || !strings.Contains(err.Error(), "api.err.NoSiteContext") {
		t.Errorf("err = %v, want the console's error message", err)
	}
}

func TestRedactHidesSecrets(t *testing.T) {
	var v any
	json.Unmarshal([]byte(`[{"name":"Office VPN","x_wireguard_private_key":"k","wireguard_client_configuration_file":"f",
		"wireguard_client_preshared_key":"p","wireguard_public_key":"pub","nested":{"x_passphrase":"s"},"x_empty":""}]`), &v)
	out, _ := json.Marshal(redact(v))
	got := string(out)
	for _, leaked := range []string{`"k"`, `"f"`, `"p"`, `"s"`} {
		if strings.Contains(got, leaked) {
			t.Errorf("secret %s left in %s", leaked, got)
		}
	}
	for _, kept := range []string{`"Office VPN"`, `"pub"`} {
		if !strings.Contains(got, kept) {
			t.Errorf("%s missing from %s", kept, got)
		}
	}
}

func TestParseSince(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.Local)
	for in, want := range map[string]time.Time{
		"24h":        now.Add(-24 * time.Hour),
		"3d":         now.AddDate(0, 0, -3),
		"2026-11-29": time.Date(2026, 11, 29, 0, 0, 0, 0, time.Local),
	} {
		got, err := parseSince(in, now)
		if err != nil || !got.Equal(want) {
			t.Errorf("parseSince(%q) = %v, %v; want %v", in, got, err, want)
		}
	}
	if _, err := parseSince("yesterday", now); err == nil {
		t.Error("parseSince(yesterday) should fail")
	}
}

func TestHitsForUsesTheZonePairsChain(t *testing.T) {
	// The catch-all policies of every zone pair share one index.
	hits := map[int64]map[string]int64{2147483647: {"WAN_LOCAL": 47179, "LAN_WAN": 3206237}}
	for _, tc := range []struct {
		from, to, want string
	}{
		{"External", "Gateway", "47179"},
		{"Internal", "External", "3206237"},
		{"External", "Internal", "-"},
		{"Hotspot", "External", "-"},
	} {
		if got := hitsFor(hits, 2147483647, tc.from, tc.to); got != tc.want {
			t.Errorf("%s -> %s = %s, want %s", tc.from, tc.to, got, tc.want)
		}
	}
}

func TestIPv4KindAndPublicIPv6(t *testing.T) {
	if got := ipv4Kind("100.70.1.2"); !strings.HasPrefix(got, "CGNAT") {
		t.Errorf("ipv4Kind(100.70.1.2) = %q, want CGNAT", got)
	}
	if got := ipv4Kind("103.6.151.45"); got != "public" {
		t.Errorf("ipv4Kind(103.6.151.45) = %q, want public", got)
	}
	if got := publicIPv6([]string{"fe80::1/64", "fd00::1"}); got != "none" {
		t.Errorf("link-local and ULA only = %q, want none", got)
	}
	if got := publicIPv6([]string{"fe80::1", "2400:cb00::1/64"}); got != "2400:cb00::1" {
		t.Errorf("publicIPv6 = %q, want 2400:cb00::1", got)
	}
}
