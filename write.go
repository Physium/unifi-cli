package main

// Commands that change the console. They only use the official API, print
// what they would do, and make the change only with -apply. Running one again
// changes nothing that's already in place. policies sync is in sync.go.

import (
	"cmp"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strings"
)

// step is one change: what it does, in plain words, and how to make it.
type step struct {
	say string
	run func() error
}

func applySteps(steps []step, apply bool) error {
	if len(steps) == 0 {
		fmt.Println("nothing to change")
		return nil
	}
	for _, s := range steps {
		if !apply {
			fmt.Println(s.say)
			continue
		}
		if err := s.run(); err != nil {
			return fmt.Errorf("%s: %w", s.say, err)
		}
		fmt.Println(s.say, "... done")
	}
	if !apply {
		fmt.Println("\nnothing changed yet; run again with -apply to make these changes")
	}
	return nil
}

// parseArgs parses flags that come before, between or after the other
// arguments, so both `dns add -apply x y` and `dns add x y -apply` work.
func parseArgs(fs *flag.FlagSet, args []string) ([]string, error) {
	var rest []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		if fs.NArg() == 0 {
			return rest, nil
		}
		rest = append(rest, fs.Arg(0))
		args = fs.Args()[1:]
	}
}

type dnsRecord struct {
	ID      string `json:"id"`
	Type    string `json:"type"`
	Domain  string `json:"domain"`
	Enabled bool   `json:"enabled"`
	TTL     int    `json:"ttlSeconds"`
	// Only one of these is set, depending on Type.
	IPv4      string `json:"ipv4Address"`
	IPv6      string `json:"ipv6Address"`
	Target    string `json:"targetDomain"`
	Forward   string `json:"ipAddress"`
	MXServer  string `json:"mailServerDomain"`
	SRVServer string `json:"serverDomain"`
	Text      string `json:"text"`
}

func (c *client) dnsRecords() ([]dnsRecord, error) {
	site, err := c.siteID()
	if err != nil {
		return nil, err
	}
	var page struct {
		Data []dnsRecord `json:"data"`
	}
	err = c.get("/v1/sites/"+site+"/dns/policies?limit=200", &page)
	return page.Data, err
}

// dnsAddCmd adds an A record, or points an existing one at the new address.
func dnsAddCmd(c *client, args []string) error {
	fs := flag.NewFlagSet("dns add", flag.ContinueOnError)
	ttl := fs.Int("ttl", 0, "time to live in seconds; 0 lets the gateway decide")
	apply := fs.Bool("apply", false, "make the change")
	rest, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if len(rest) != 2 {
		return errors.New("usage: unifi dns add <name> <ipv4> [-ttl 0] [-apply]")
	}
	name := strings.ToLower(rest[0])
	ip, err := netip.ParseAddr(rest[1])
	if err != nil || !ip.Is4() {
		return fmt.Errorf("%q is not an IPv4 address", rest[1])
	}

	site, err := c.siteID()
	if err != nil {
		return err
	}
	records, err := c.dnsRecords()
	if err != nil {
		return err
	}
	body := map[string]any{"type": "A_RECORD", "enabled": true, "domain": name, "ipv4Address": ip.String(), "ttlSeconds": *ttl}

	var steps []step
	switch i := slices.IndexFunc(records, func(r dnsRecord) bool { return strings.EqualFold(r.Domain, name) }); {
	case i < 0:
		steps = append(steps, step{
			say: fmt.Sprintf("+ add A record %s -> %s", name, ip),
			run: func() error { return c.do(http.MethodPost, c.base, "/v1/sites/"+site+"/dns/policies", body, nil) },
		})
	case records[i].Type != "A_RECORD":
		return fmt.Errorf("%s already has a %s record; remove it first with: unifi dns rm %s", name, records[i].Type, name)
	case records[i].IPv4 != ip.String() || records[i].TTL != *ttl || !records[i].Enabled:
		r := records[i]
		steps = append(steps, step{
			say: fmt.Sprintf("~ change A record %s: %s (ttl %d) -> %s (ttl %d), enabled", name, r.IPv4, r.TTL, ip, *ttl),
			run: func() error { return c.do(http.MethodPut, c.base, "/v1/sites/"+site+"/dns/policies/"+r.ID, body, nil) },
		})
	}
	return applySteps(steps, *apply)
}

func dnsRmCmd(c *client, args []string) error {
	fs := flag.NewFlagSet("dns rm", flag.ContinueOnError)
	apply := fs.Bool("apply", false, "make the change")
	rest, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if len(rest) != 1 {
		return errors.New("usage: unifi dns rm <name> [-apply]")
	}
	site, err := c.siteID()
	if err != nil {
		return err
	}
	records, err := c.dnsRecords()
	if err != nil {
		return err
	}
	var steps []step
	for _, r := range records {
		if !strings.EqualFold(r.Domain, rest[0]) {
			continue
		}
		steps = append(steps, step{
			say: fmt.Sprintf("- remove %s record %s -> %s", strings.TrimSuffix(r.Type, "_RECORD"), r.Domain, r.value()),
			run: func() error {
				return c.do(http.MethodDelete, c.base, "/v1/sites/"+site+"/dns/policies/"+r.ID, nil, nil)
			},
		})
	}
	return applySteps(steps, *apply)
}

func (r dnsRecord) value() string {
	return cmp.Or(r.IPv4, r.IPv6, r.Target, r.Forward, r.MXServer, r.SRVServer, r.Text)
}

// policyOrder is the order of the policies you made for one zone pair. Some
// are checked before the built-in policies and some after.
type policyOrder struct {
	Before []string `json:"beforeSystemDefined"`
	After  []string `json:"afterSystemDefined"`
}

func policyOrderPath(site, from, to string) string {
	return "/v1/sites/" + site + "/firewall/policies/ordering?sourceFirewallZoneId=" + from + "&destinationFirewallZoneId=" + to
}

func (c *client) policyOrder(from, to string) (policyOrder, error) {
	site, err := c.siteID()
	if err != nil {
		return policyOrder{}, err
	}
	var resp struct {
		Order policyOrder `json:"orderedFirewallPolicyIds"`
	}
	err = c.get(policyOrderPath(site, from, to), &resp)
	return resp.Order, err
}

// putFirst moves ids to the very start of the order, in that order, so
// they're checked before everything else.
func putFirst(o policyOrder, ids []string) (policyOrder, bool) {
	notListed := func(s string) bool { return slices.Contains(ids, s) }
	next := policyOrder{
		Before: append(slices.Clone(ids), slices.DeleteFunc(slices.Clone(o.Before), notListed)...),
		After:  slices.DeleteFunc(slices.Clone(o.After), notListed),
	}
	return next, !slices.Equal(next.Before, o.Before) || !slices.Equal(next.After, o.After)
}

// policyRmCmd removes a policy you made, by name or ID.
func policyRmCmd(c *client, args []string) error {
	fs := flag.NewFlagSet("policies rm", flag.ContinueOnError)
	apply := fs.Bool("apply", false, "make the change")
	rest, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if len(rest) != 1 {
		return errors.New("usage: unifi policies rm <name or id> [-apply]")
	}
	site, err := c.siteID()
	if err != nil {
		return err
	}
	policies, err := c.policies()
	if err != nil {
		return err
	}
	var steps []step
	for _, p := range policies {
		if p.ID != rest[0] && p.Name != rest[0] {
			continue
		}
		if p.Metadata.Origin != "USER_DEFINED" {
			return fmt.Errorf("%q is built in and can't be removed", p.Name)
		}
		steps = append(steps, step{
			say: fmt.Sprintf("- remove policy %q (%s)", p.Name, p.ID),
			run: func() error {
				return c.do(http.MethodDelete, c.base, "/v1/sites/"+site+"/firewall/policies/"+p.ID, nil, nil)
			},
		})
	}
	if len(steps) == 0 {
		return fmt.Errorf("no policy named %q", rest[0])
	}
	return applySteps(steps, *apply)
}
