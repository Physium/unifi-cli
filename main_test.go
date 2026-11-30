package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadDotEnv(t *testing.T) {
	path := filepath.Join(t.TempDir(), ".env")
	os.WriteFile(path, []byte("# comment\nUNIFI_TEST_A=\"quoted\"\nexport UNIFI_TEST_B=b\nUNIFI_TEST_C=from-file\n"), 0o600)
	t.Setenv("UNIFI_TEST_C", "from-env")
	t.Cleanup(func() { os.Unsetenv("UNIFI_TEST_A"); os.Unsetenv("UNIFI_TEST_B") })

	if err := loadDotEnv(path); err != nil {
		t.Fatal(err)
	}
	for k, want := range map[string]string{"UNIFI_TEST_A": "quoted", "UNIFI_TEST_B": "b", "UNIFI_TEST_C": "from-env"} {
		if got := os.Getenv(k); got != want {
			t.Errorf("%s = %q, want %q", k, got, want)
		}
	}
}

func TestGetSendsKeyAndPicksFirstSite(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-API-KEY") != "secret" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if !strings.HasPrefix(r.URL.Path, "/proxy/network/integration/v1/sites") {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Write([]byte(`{"data":[{"id":"site-1","name":"Default"}]}`))
	}))
	defer srv.Close()

	t.Setenv("UNIFI_API_KEY", "secret")
	t.Setenv("UNIFI_HOST", strings.TrimPrefix(srv.URL, "https://"))
	t.Setenv("UNIFI_INSECURE", "true")
	t.Setenv("UNIFI_CONSOLE_ID", "")
	t.Setenv("UNIFI_SITE_ID", "")

	c, err := newClient()
	if err != nil {
		t.Fatal(err)
	}
	site, err := c.siteID()
	if err != nil {
		t.Fatal(err)
	}
	if site != "site-1" {
		t.Errorf("site = %q, want site-1", site)
	}
}
