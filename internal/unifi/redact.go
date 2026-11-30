package unifi

import "strings"

// secretKey matches the fields that hold secrets, such as a VPN client's
// x_wireguard_private_key or its whole uploaded WireGuard config file.
func secretKey(k string) bool {
	k = strings.ToLower(k)
	if strings.HasPrefix(k, "x_") {
		return true
	}
	for _, s := range []string{"private_key", "preshared_key", "password", "passphrase", "secret", "configuration_file", "psk"} {
		if strings.Contains(k, s) {
			return true
		}
	}
	return false
}

// redact replaces secrets in decoded JSON with "[redacted]", in place.
func redact(v any) any {
	switch v := v.(type) {
	case map[string]any:
		for k, val := range v {
			if secretKey(k) && val != nil && val != "" {
				v[k] = "[redacted]"
			} else {
				v[k] = redact(val)
			}
		}
	case []any:
		for i := range v {
			v[i] = redact(v[i])
		}
	}
	return v
}
