package main

// policies sync: the firewall policies listed in policies.json are made to
// match on the console, and come first in their zone pair, in file order.
// Policies it creates carry syncMarker in their description, which is how it
// knows which ones it may update or remove. Anything else is left alone.

import (
	"bytes"
	"cmp"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
)

const syncMarker = "[managed by unifi sync]"

// filePolicy is one entry in policies.json.
type filePolicy struct {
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

func readPolicyFile(path string) ([]filePolicy, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var file []filePolicy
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

// body turns a file entry into the API's request body. zoneID maps zone names
// to IDs.
func (p filePolicy) body(zoneID map[string]string) (map[string]any, error) {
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
		"description":     strings.TrimSpace(p.Why + " " + syncMarker),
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

// ignoredFields are set by the console, not by policies.json.
var ignoredFields = []string{"id", "index", "metadata", "reportFlowEnabled"}

// differences lists the top-level fields where the console's policy doesn't
// match the wanted body. A field the console has but the body leaves out
// must be empty, so a filter added in the UniFi app shows up as a difference.
func differences(want, have map[string]any) []string {
	var diff []string
	for k, v := range want {
		if !same(v, have[k]) {
			diff = append(diff, k)
		}
	}
	for k, v := range have {
		if _, ok := want[k]; !ok && !slices.Contains(ignoredFields, k) && !empty(v) {
			diff = append(diff, k)
		}
	}
	slices.Sort(diff)
	return diff
}

func same(want, have any) bool {
	switch w := want.(type) {
	case map[string]any:
		h, ok := have.(map[string]any)
		if !ok {
			return false
		}
		for k, v := range w {
			if !same(v, h[k]) {
				return false
			}
		}
		for k, v := range h {
			if _, ok := w[k]; !ok && !empty(v) {
				return false
			}
		}
		return true
	case []any:
		// Lists are sets here (states, addresses, ports), so order doesn't matter.
		h, ok := have.([]any)
		if !ok || len(h) != len(w) {
			return false
		}
		for _, wv := range w {
			if !slices.ContainsFunc(h, func(hv any) bool { return same(wv, hv) }) {
				return false
			}
		}
		return true
	case nil:
		return empty(have)
	default:
		return want == have
	}
}

func empty(v any) bool {
	switch v := v.(type) {
	case nil:
		return true
	case bool:
		return !v
	case string:
		return v == ""
	case float64:
		return v == 0
	case []any:
		return len(v) == 0
	case map[string]any:
		return len(v) == 0
	}
	return false
}

// normalize round-trips v through JSON, so it compares like a decoded reply.
func normalize(v any) map[string]any {
	b, _ := json.Marshal(v)
	var m map[string]any
	json.Unmarshal(b, &m)
	return m
}

func policySyncCmd(c *client, args []string) error {
	fs := flag.NewFlagSet("policies sync", flag.ContinueOnError)
	file := fs.String("f", "policies.json", "the policy file")
	apply := fs.Bool("apply", false, "make the changes")
	if _, err := parseArgs(fs, args); err != nil {
		return err
	}
	wanted, err := readPolicyFile(*file)
	if err != nil {
		return err
	}
	site, err := c.siteID()
	if err != nil {
		return err
	}
	zones, err := c.zones()
	if err != nil {
		return err
	}
	zoneID := map[string]string{}
	for _, z := range zones {
		zoneID[z.Name] = z.ID
	}
	var page struct {
		Data []map[string]any `json:"data"`
	}
	if err := c.get("/v1/sites/"+site+"/firewall/policies?limit=200", &page); err != nil {
		return err
	}
	have := map[string]map[string]any{}
	for _, p := range page.Data {
		have[p["name"].(string)] = p
	}
	isManaged := func(p map[string]any) bool {
		d, _ := p["description"].(string)
		return strings.Contains(d, syncMarker)
	}
	isMine := func(p map[string]any) bool {
		m, _ := p["metadata"].(map[string]any)
		return m["origin"] == "USER_DEFINED"
	}

	// ids is filled in as policies are created, for the ordering steps.
	ids := map[string]string{}
	var steps []step
	type pair struct{ from, to string }
	var pairs []pair
	names := map[pair][]string{}
	for _, w := range wanted {
		body, err := w.body(zoneID)
		if err != nil {
			return err
		}
		pr := pair{w.From, w.To}
		if names[pr] == nil {
			pairs = append(pairs, pr)
		}
		names[pr] = append(names[pr], w.Name)

		cur, ok := have[w.Name]
		switch {
		case !ok:
			steps = append(steps, step{
				say: fmt.Sprintf("+ add %q: %s", w.Name, w.summary()),
				run: func() error {
					var created struct {
						ID string `json:"id"`
					}
					if err := c.do(http.MethodPost, c.base, "/v1/sites/"+site+"/firewall/policies", body, &created); err != nil {
						return err
					}
					ids[w.Name] = created.ID
					return nil
				},
			})
		case !isMine(cur):
			return fmt.Errorf("%q is the name of a built-in policy; pick another name", w.Name)
		default:
			id := cur["id"].(string)
			ids[w.Name] = id
			diff := differences(normalize(body), cur)
			if len(diff) == 0 {
				continue
			}
			say := fmt.Sprintf("~ update %q: %s", w.Name, strings.Join(diff, ", "))
			if !isManaged(cur) {
				say = fmt.Sprintf("~ take over %q (made in the UniFi app) and set it to: %s", w.Name, w.summary())
			}
			steps = append(steps, step{
				say: say,
				run: func() error {
					return c.do(http.MethodPut, c.base, "/v1/sites/"+site+"/firewall/policies/"+id, body, nil)
				},
			})
		}
	}

	var leftAlone []string
	for _, p := range page.Data {
		name := p["name"].(string)
		if !isMine(p) || slices.ContainsFunc(wanted, func(w filePolicy) bool { return w.Name == name }) {
			continue
		}
		if !isManaged(p) {
			leftAlone = append(leftAlone, name)
			continue
		}
		id := p["id"].(string)
		steps = append(steps, step{
			say: fmt.Sprintf("- remove %q: no longer in %s", name, *file),
			run: func() error {
				return c.do(http.MethodDelete, c.base, "/v1/sites/"+site+"/firewall/policies/"+id, nil, nil)
			},
		})
	}

	for _, pr := range pairs {
		from, to := zoneID[pr.from], zoneID[pr.to]
		// Before -apply, a policy that doesn't exist yet has no ID, so its
		// place can only be settled once it's created.
		known := !slices.ContainsFunc(names[pr], func(n string) bool { return ids[n] == "" })
		if known {
			order, err := c.policyOrder(from, to)
			if err != nil {
				return err
			}
			if _, changed := putFirst(order, idsOf(names[pr], ids)); !changed {
				continue
			}
		}
		steps = append(steps, step{
			say: fmt.Sprintf("~ put %s first in %s -> %s", quoteAll(names[pr]), pr.from, pr.to),
			run: func() error {
				order, err := c.policyOrder(from, to)
				if err != nil {
					return err
				}
				order, changed := putFirst(order, idsOf(names[pr], ids))
				if !changed {
					return nil
				}
				return c.do(http.MethodPut, c.base, policyOrderPath(site, from, to), map[string]any{"orderedFirewallPolicyIds": order}, nil)
			},
		})
	}

	if err := applySteps(steps, *apply); err != nil {
		return err
	}
	if len(leftAlone) > 0 {
		fmt.Printf("\nleft alone, not in %s: %s\n", *file, quoteAll(leftAlone))
	}
	return nil
}

func (p filePolicy) summary() string {
	s := fmt.Sprintf("%s %s -> %s", p.Action, p.From, p.To)
	if len(p.Src) > 0 {
		s += " from " + strings.Join(p.Src, ", ")
	}
	if len(p.Dst) > 0 {
		s += " to " + strings.Join(p.Dst, ", ")
	}
	if p.Protocol != "" {
		s += " " + p.Protocol
	}
	if len(p.Ports) > 0 {
		s += " port " + strings.Join(p.Ports, ", ")
	}
	if len(p.States) > 0 {
		s += ", " + strings.ToLower(strings.Join(p.States, "/")) + " connections only"
	}
	return s
}

func idsOf(names []string, ids map[string]string) []string {
	out := make([]string, len(names))
	for i, n := range names {
		out[i] = ids[n]
	}
	return out
}

func quoteAll(s []string) string {
	q := make([]string, len(s))
	for i, v := range s {
		q[i] = strconv.Quote(v)
	}
	return strings.Join(q, ", ")
}
