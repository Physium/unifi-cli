package unifi

import (
	"strings"
	"testing"
)

const wireGuardFile = "[Interface]\nPrivateKey = key\nAddress = 10.8.0.2/32\nDNS = 192.168.1.1\n\n" +
	"[Peer]\nPublicKey = serverkey\nEndpoint = 203.0.113.7:51820\nAllowedIPs = 10.8.0.0/24\n"

func TestParseWireGuardFile(t *testing.T) {
	f, err := ParseWireGuardFile(wireGuardFile)
	if err != nil {
		t.Fatal(err)
	}
	if f != (WireGuardFile{PrivateKey: "key", Address: "10.8.0.2/32", Endpoint: "203.0.113.7:51820"}) {
		t.Errorf("got %+v", f)
	}
	noDNS := strings.Replace(wireGuardFile, "DNS = 192.168.1.1\n", "", 1)
	if _, err := ParseWireGuardFile(noDNS); err == nil || !strings.Contains(err.Error(), "DNS") {
		t.Errorf("without DNS: err = %v", err)
	}
	if _, err := ParseWireGuardFile("[Interface]\nAddress = 10.0.0.2/32\n"); err == nil {
		t.Error("a file without keys passed")
	}
}
