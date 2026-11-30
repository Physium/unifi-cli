package unifi

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
)

// SyncMarker goes in the description of every policy made from a policy file,
// so a sync knows which policies it may update or remove.
const SyncMarker = "[managed by unifi sync]"

// FilePolicy is one entry in a policy file, a JSON list of them.
type FilePolicy struct {
	Name     string   `json:"name"`
	Why      string   `json:"why"`
	From     string   `json:"from"`   // zone name, e.g. External
	To       string   `json:"to"`     // zone name, e.g. Internal
	Action   string   `json:"action"` // ALLOW, BLOCK or REJECT
	Src      []string `json:"src"`    // IPs, subnets or ranges like 10.0.0.1-10.0.0.9; empty = any
	Dst      []string `json:"dst"`
	Protocol string   `json:"protocol"` // tcp, udp or tcp_udp; empty = any
	Ports    []string `json:"ports"`    // destination ports like 443 or 8000-8100; needs a protocol
	States   []string `json:"states"`   // NEW, ESTABLISHED, RELATED, INVALID; empty = any
	IPv      string   `json:"ipVersion"`
	Enabled  *bool    `json:"enabled"`
	Logging  bool     `json:"logging"`
}

// ReadPolicyFile reads a policy file, refusing unknown fields and names that
// are missing or listed twice.
func ReadPolicyFile(path string) ([]FilePolicy, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var file []FilePolicy
	if err := dec.Decode(&file); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	seen := map[string]bool{}
	for _, p := range file {
		if p.Name == "" {
			return nil, fmt.Errorf("%s: a policy has no name", path)
		}
		if seen[p.Name] {
			return nil, fmt.Errorf("%s: %q is listed twice", path, p.Name)
		}
		seen[p.Name] = true
	}
	return file, nil
}

// Body turns a file entry into the API's request body, with SyncMarker in its
// description. zoneID maps zone names to IDs.
func (p FilePolicy) Body(zoneID map[string]string) (map[string]any, error) {
	fail := func(format string, a ...any) (map[string]any, error) {
		return nil, fmt.Errorf("%q: %s", p.Name, fmt.Sprintf(format, a...))
	}
	from, to := zoneID[p.From], zoneID[p.To]
	if from == "" || to == "" {
		return fail("unknown zone in from %q / to %q", p.From, p.To)
	}
	if !slices.Contains([]string{"ALLOW", "BLOCK", "REJECT"}, p.Action) {
		return fail("action must be ALLOW, BLOCK or REJECT, not %q", p.Action)
	}
	ipv := cmp.Or(p.IPv, "IPV4")
	if !slices.Contains([]string{"IPV4", "IPV6", "IPV4_AND_IPV6"}, ipv) {
		return fail("ipVersion must be IPV4, IPV6 or IPV4_AND_IPV6, not %q", ipv)
	}
	for _, s := range p.States {
		if !slices.Contains([]string{"NEW", "ESTABLISHED", "RELATED", "INVALID"}, s) {
			return fail("unknown state %q", s)
		}
	}

	src, err := ipItems(p.Src)
	if err != nil {
		return fail("src: %v", err)
	}
	dst, err := ipItems(p.Dst)
	if err != nil {
		return fail("dst: %v", err)
	}
	ports, err := portItems(p.Ports)
	if err != nil {
		return fail("ports: %v", err)
	}
	if len(ports) > 0 && p.Protocol == "" {
		return fail("ports need a protocol: tcp, udp or tcp_udp")
	}

	scope := map[string]any{"ipVersion": ipv}
	switch p.Protocol {
	case "":
	case "tcp_udp":
		scope["protocolFilter"] = map[string]any{"type": "PRESET", "preset": map[string]any{"name": "TCP_UDP"}}
	case "tcp", "udp":
		scope["protocolFilter"] = map[string]any{"type": "NAMED_PROTOCOL", "matchOpposite": false, "protocol": map[string]any{"name": strings.ToUpper(p.Protocol)}}
	default:
		return fail("protocol must be tcp, udp or tcp_udp, not %q", p.Protocol)
	}

	source := map[string]any{"zoneId": from}
	if src != nil {
		source["trafficFilter"] = map[string]any{"type": "IP_ADDRESS", "ipAddressFilter": src}
	}
	destination := map[string]any{"zoneId": to}
	switch {
	case dst != nil && ports != nil:
		destination["trafficFilter"] = map[string]any{"type": "IP_ADDRESS", "ipAddressFilter": dst, "portFilter": ports}
	case dst != nil:
		destination["trafficFilter"] = map[string]any{"type": "IP_ADDRESS", "ipAddressFilter": dst}
	case ports != nil:
		destination["trafficFilter"] = map[string]any{"type": "PORT", "portFilter": ports}
	}

	body := map[string]any{
		"name":            p.Name,
		"description":     strings.TrimSpace(p.Why + " " + SyncMarker),
		"enabled":         p.Enabled == nil || *p.Enabled,
		"action":          map[string]any{"type": p.Action},
		"source":          source,
		"destination":     destination,
		"ipProtocolScope": scope,
		"loggingEnabled":  p.Logging,
	}
	if len(p.States) > 0 {
		body["connectionStateFilter"] = p.States
	}
	return body, nil
}

func ipItems(addrs []string) (map[string]any, error) {
	if len(addrs) == 0 {
		return nil, nil
	}
	var items []map[string]any
	for _, a := range addrs {
		if start, stop, ok := strings.Cut(a, "-"); ok {
			if _, err := netip.ParseAddr(start); err != nil {
				return nil, err
			}
			if _, err := netip.ParseAddr(stop); err != nil {
				return nil, err
			}
			items = append(items, map[string]any{"type": "IP_ADDRESS_RANGE", "start": start, "stop": stop})
		} else if strings.Contains(a, "/") {
			if _, err := netip.ParsePrefix(a); err != nil {
				return nil, err
			}
			items = append(items, map[string]any{"type": "SUBNET", "value": a})
		} else {
			if _, err := netip.ParseAddr(a); err != nil {
				return nil, err
			}
			items = append(items, map[string]any{"type": "IP_ADDRESS", "value": a})
		}
	}
	return map[string]any{"type": "IP_ADDRESSES", "matchOpposite": false, "items": items}, nil
}

func portItems(ports []string) (map[string]any, error) {
	if len(ports) == 0 {
		return nil, nil
	}
	port := func(s string) (int, error) {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > 65535 {
			return 0, fmt.Errorf("%q is not a port", s)
		}
		return n, nil
	}
	var items []map[string]any
	for _, p := range ports {
		if start, stop, ok := strings.Cut(p, "-"); ok {
			a, err := port(start)
			if err != nil {
				return nil, err
			}
			b, err := port(stop)
			if err != nil {
				return nil, err
			}
			items = append(items, map[string]any{"type": "PORT_NUMBER_RANGE", "start": a, "stop": b})
			continue
		}
		n, err := port(p)
		if err != nil {
			return nil, err
		}
		items = append(items, map[string]any{"type": "PORT_NUMBER", "value": n})
	}
	return map[string]any{"type": "PORTS", "matchOpposite": false, "items": items}, nil
}
