package unifi

import (
	"bufio"
	"errors"
	"strings"
)

// WireGuardFile is what a plan may show of a WireGuard config file. The
// private key is there to compare, never to print.
type WireGuardFile struct {
	PrivateKey, Address, Endpoint string
}

// ParseWireGuardFile checks a WireGuard config file has what UniFi needs.
func ParseWireGuardFile(text string) (WireGuardFile, error) {
	var f WireGuardFile
	var section, dns, publicKey string
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "[") {
			section = strings.ToLower(line)
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok || strings.HasPrefix(line, "#") {
			continue
		}
		k, v = strings.ToLower(strings.TrimSpace(k)), strings.TrimSpace(v)
		switch section + k {
		case "[interface]privatekey":
			f.PrivateKey = v
		case "[interface]address":
			f.Address = v
		case "[interface]dns":
			dns = v
		case "[peer]publickey":
			publicKey = v
		case "[peer]endpoint":
			f.Endpoint = v
		}
	}
	switch {
	case f.PrivateKey == "" || f.Address == "":
		return f, errors.New("the config file needs an [Interface] with a PrivateKey and an Address")
	case dns == "":
		// UniFi refuses a file without one.
		return f, errors.New("the config file needs a DNS line in its [Interface]")
	case publicKey == "" || f.Endpoint == "":
		return f, errors.New("the config file needs a [Peer] with a PublicKey and an Endpoint")
	}
	return f, nil
}
