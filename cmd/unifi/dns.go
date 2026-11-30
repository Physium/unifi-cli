package main

import (
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/physium/unifi-cli/internal/unifi"
)

// dnsAddCmd adds an A record, or points an existing one at the new address.
func dnsAddCmd(c *unifi.Client, args []string) error {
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

	records, err := c.DNSRecords()
	if err != nil {
		return err
	}
	var steps []step
	switch i := slices.IndexFunc(records, func(r unifi.DNSRecord) bool { return strings.EqualFold(r.Domain, name) }); {
	case i < 0:
		steps = append(steps, step{
			say: fmt.Sprintf("+ add A record %s -> %s", name, ip),
			run: func() error { return c.CreateARecord(name, ip.String(), *ttl) },
		})
	case records[i].Kind() != "A":
		return fmt.Errorf("%s already has a %s record; remove it first with: unifi dns rm %s", name, records[i].Type, name)
	case records[i].IPv4 != ip.String() || records[i].TTL != *ttl || !records[i].Enabled:
		r := records[i]
		steps = append(steps, step{
			say: fmt.Sprintf("~ change A record %s: %s (ttl %d) -> %s (ttl %d), enabled", name, r.IPv4, r.TTL, ip, *ttl),
			run: func() error { return c.UpdateARecord(r.ID, name, ip.String(), *ttl) },
		})
	}
	return applySteps(steps, *apply)
}

func dnsRmCmd(c *unifi.Client, args []string) error {
	fs := flag.NewFlagSet("dns rm", flag.ContinueOnError)
	apply := fs.Bool("apply", false, "make the change")
	rest, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if len(rest) != 1 {
		return errors.New("usage: unifi dns rm <name> [-apply]")
	}
	records, err := c.DNSRecords()
	if err != nil {
		return err
	}
	var steps []step
	for _, r := range records {
		if !strings.EqualFold(r.Domain, rest[0]) {
			continue
		}
		steps = append(steps, step{
			say: fmt.Sprintf("- remove %s record %s -> %s", r.Kind(), r.Domain, r.Value()),
			run: func() error { return c.DeleteDNSRecord(r.ID) },
		})
	}
	return applySteps(steps, *apply)
}
