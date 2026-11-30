package unifi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// testClient points a client at a server that answers the official API's site
// list (site "site-1", short name "default") and passes everything else to
// handler.
func testClient(t *testing.T, handler http.HandlerFunc) *Client {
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
		handler(w, r)
	}))
	t.Cleanup(srv.Close)
	c, err := New(Config{APIKey: "secret", Host: strings.TrimPrefix(srv.URL, "https://"), Insecure: true})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestNewNeedsAKeyAndAConsole(t *testing.T) {
	if _, err := New(Config{Host: "192.168.1.1"}); err == nil {
		t.Error("no key: no error")
	}
	if _, err := New(Config{APIKey: "k"}); err == nil {
		t.Error("no host or console ID: no error")
	}
}

func TestSendsKeyAndPicksFirstSite(t *testing.T) {
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNotFound) })
	site, err := c.siteID()
	if err != nil {
		t.Fatal(err)
	}
	ref, _ := c.siteName()
	if site != "site-1" || ref != "default" {
		t.Errorf("site = %q, %q; want site-1, default", site, ref)
	}
}

func TestClassicReportsErrorReply(t *testing.T) {
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"meta":{"rc":"error","msg":"api.err.NoSiteContext"},"data":[]}`))
	})
	if _, err := c.Networks(); err == nil || !strings.Contains(err.Error(), "api.err.NoSiteContext") {
		t.Errorf("err = %v, want the console's error message", err)
	}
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

	got, err := c.AdminActivity(time.Now().Add(-time.Hour), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || len(pages) != 2 || pages[1] != 1 {
		t.Errorf("got %d entries from pages %v, want 2 entries from pages [0 1]", len(got), pages)
	}
}

func TestRawUnwrapsAndRedacts(t *testing.T) {
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"meta":{"rc":"ok"},"data":[{"name":"Office VPN","x_wireguard_private_key":"k"}]}`))
	})
	v, err := c.Raw("api/s/default/rest/networkconf")
	if err != nil {
		t.Fatal(err)
	}
	out, _ := json.Marshal(v)
	if string(out) != `[{"name":"Office VPN","x_wireguard_private_key":"[redacted]"}]` {
		t.Errorf("got %s", out)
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
