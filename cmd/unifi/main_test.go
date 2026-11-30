package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/physium/unifi-cli/internal/unifi"
)

// testClient points a client at a server that answers the official API's site
// list (site "site-1", short name "default") and passes everything else to
// console, a fake of whatever the test needs.
func testClient(t *testing.T, console http.HandlerFunc) *unifi.Client {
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
	c, err := clientFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// writeLog is the lock of a fake console, and the requests to it that changed
// something.
type writeLog struct {
	mu     sync.Mutex
	writes []string
}

// begin locks the fake for one request and logs the request if it's a change.
// It returns the unlock.
func (l *writeLog) begin(r *http.Request) func() {
	l.mu.Lock()
	if r.Method != http.MethodGet {
		l.writes = append(l.writes, r.Method+" "+r.URL.Path)
	}
	return l.mu.Unlock
}

// takeWrites returns the changes logged since the last call.
func (l *writeLog) takeWrites() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	w := l.writes
	l.writes = nil
	return w
}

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

func TestClientFromEnvSaysWhatsMissing(t *testing.T) {
	t.Setenv("UNIFI_API_KEY", "")
	t.Setenv("UNIFI_HOST", "")
	t.Setenv("UNIFI_CONSOLE_ID", "")
	if _, err := clientFromEnv(); err == nil || !strings.Contains(err.Error(), "UNIFI_API_KEY") {
		t.Errorf("no key: err = %v", err)
	}
	t.Setenv("UNIFI_API_KEY", "k")
	if _, err := clientFromEnv(); err == nil || !strings.Contains(err.Error(), "UNIFI_HOST") {
		t.Errorf("no host: err = %v", err)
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

func TestIPv4KindAndPublicIPv6(t *testing.T) {
	if got := ipv4Kind("100.70.1.2"); !strings.HasPrefix(got, "CGNAT") {
		t.Errorf("ipv4Kind(100.70.1.2) = %q, want CGNAT", got)
	}
	if got := ipv4Kind("203.0.113.45"); got != "public" {
		t.Errorf("ipv4Kind(203.0.113.45) = %q, want public", got)
	}
	if got := publicIPv6([]string{"fe80::1/64", "fd00::1"}); got != "none" {
		t.Errorf("link-local and ULA only = %q, want none", got)
	}
	if got := publicIPv6([]string{"fe80::1", "2400:cb00::1/64"}); got != "2400:cb00::1" {
		t.Errorf("publicIPv6 = %q, want 2400:cb00::1", got)
	}
}
