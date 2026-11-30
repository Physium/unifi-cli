package main

// Commands that only read: each asks the client, then prints a table.

import (
	"cmp"
	"encoding/json"
	"flag"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/physium/unifi-cli/internal/unifi"
)

func infoCmd(c *unifi.Client) error {
	v, err := c.Version()
	if err != nil {
		return err
	}
	fmt.Println("Network application", v)
	return nil
}

func sitesCmd(c *unifi.Client) error {
	sites, err := c.Sites()
	if err != nil {
		return err
	}
	w := table("ID", "NAME")
	for _, s := range sites {
		fmt.Fprintf(w, "%s\t%s\n", s.ID, s.Name)
	}
	return w.Flush()
}

func devicesCmd(c *unifi.Client) error {
	devices, err := c.Devices()
	if err != nil {
		return err
	}
	w := table("NAME", "MODEL", "IP", "STATE", "FIRMWARE")
	for _, d := range devices {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", d.Name, d.Model, d.IPAddress, d.State, d.Firmware)
	}
	return w.Flush()
}

func clientsCmd(c *unifi.Client) error {
	clients, err := c.ConnectedClients()
	if err != nil {
		return err
	}
	w := table("NAME", "TYPE", "IP", "MAC")
	for _, cl := range clients {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", cl.Name, cl.Type, cl.IPAddress, cl.MACAddress)
	}
	return w.Flush()
}

func getCmd(c *unifi.Client, path string) error {
	raw, err := c.Get(path)
	if err != nil {
		return err
	}
	return printJSON(raw)
}

func rawCmd(c *unifi.Client, path string) error {
	v, err := c.Raw(path)
	if err != nil {
		return err
	}
	return printJSON(v)
}

func printJSON(v any) error {
	out, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	fmt.Println(string(out))
	return nil
}

// dnsCmd lists local DNS records, e.g. nas.home.arpa -> 192.168.1.10.
func dnsCmd(c *unifi.Client) error {
	records, err := c.DNSRecords()
	if err != nil {
		return err
	}
	w := table("TYPE", "NAME", "VALUE", "TTL", "ENABLED")
	for _, r := range records {
		fmt.Fprintf(w, "%s\t%s\t%s\t%d\t%t\n", r.Kind(), r.Domain, r.Value(), r.TTL, r.Enabled)
	}
	return w.Flush()
}

// zonesCmd reads the console's own zone list: the official one gives network
// IDs that match nothing else, and leaves out WANs and VPN clients.
func zonesCmd(c *unifi.Client) error {
	zones, err := c.ConsoleZones()
	if err != nil {
		return err
	}
	names, err := c.NetworkNames()
	if err != nil {
		return err
	}
	w := table("ZONE", "ORIGIN", "NETWORKS")
	for _, z := range zones {
		var nets []string
		for _, id := range z.NetworkIDs {
			nets = append(nets, cmp.Or(names[id], id))
		}
		o := "yours"
		if z.Default {
			o = "built-in"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\n", z.Name, o, strings.Join(nets, ", "))
	}
	return w.Flush()
}

func policiesCmd(c *unifi.Client, args []string) error {
	fs := flag.NewFlagSet("policies", flag.ContinueOnError)
	from := fs.String("from", "", "only policies from this zone")
	to := fs.String("to", "", "only policies to this zone")
	mine := fs.Bool("mine", false, "only policies you made")
	if err := fs.Parse(args); err != nil {
		return err
	}

	zones, err := c.Zones()
	if err != nil {
		return err
	}
	zoneName := map[string]string{}
	for _, z := range zones {
		zoneName[z.ID] = z.Name
	}
	policies, err := c.Policies()
	if err != nil {
		return err
	}
	hits, err := c.FirewallHits()
	if err != nil {
		return err
	}

	policies = slices.DeleteFunc(policies, func(p unifi.Policy) bool {
		return (*from != "" && !strings.EqualFold(zoneName[p.Source.ZoneID], *from)) ||
			(*to != "" && !strings.EqualFold(zoneName[p.Destination.ZoneID], *to)) ||
			(*mine && !p.Mine())
	})
	slices.SortStableFunc(policies, func(a, b unifi.Policy) int {
		return cmp.Or(
			strings.Compare(zoneName[a.Source.ZoneID], zoneName[b.Source.ZoneID]),
			strings.Compare(zoneName[a.Destination.ZoneID], zoneName[b.Destination.ZoneID]),
			cmp.Compare(a.Index, b.Index),
		)
	})

	w := table("FROM", "TO", "INDEX", "NAME", "ACTION", "MATCH", "ORIGIN", "ENABLED", "HITS")
	for _, p := range policies {
		src, dst := zoneName[p.Source.ZoneID], zoneName[p.Destination.ZoneID]
		count := "-"
		if n, ok := hits.For(p.Index, src, dst); ok {
			count = strconv.FormatInt(n, 10)
		}
		fmt.Fprintf(w, "%s\t%s\t%d\t%s\t%s\t%s\t%s\t%t\t%s\n",
			src, dst, p.Index, p.Name, p.Action.Type, cmp.Or(p.Source.FilterType(), "-"), origin(p.Metadata.Origin), p.Enabled, count)
	}
	return w.Flush()
}

func origin(o string) string {
	switch o {
	case "USER_DEFINED":
		return "yours"
	case "SYSTEM_DEFINED":
		return "built-in"
	}
	return cmp.Or(o, "-")
}

func vpnCmd(c *unifi.Client) error {
	nets, err := c.Networks()
	if err != nil {
		return err
	}
	zones, err := c.ConsoleZoneNames()
	if err != nil {
		return err
	}
	w := table("NAME", "TYPE", "ADDRESS", "PEER", "ZONE", "ENABLED")
	for _, n := range nets {
		if !n.VPNClient() {
			continue
		}
		peer := "-"
		switch {
		case n.PeerIP != "":
			peer = n.PeerIP + ":" + strconv.Itoa(n.PeerPort)
		case n.FromFile():
			peer = "in the imported config file"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%t\n", n.Name, n.VPNType, n.Subnet, peer, cmp.Or(zones[n.ZoneID], "-"), n.Enabled)
	}
	return w.Flush()
}

func routesCmd(c *unifi.Client) error {
	routes, err := c.Routes()
	if err != nil {
		return err
	}
	names, err := c.NetworkNames()
	if err != nil {
		return err
	}
	w := table("NAME", "MATCH", "VIA", "FROM", "ENABLED", "KILL SWITCH")
	for _, r := range routes {
		var match []string
		for _, a := range r.IPAddresses {
			match = append(match, a.IP)
		}
		for _, a := range r.IPRanges {
			match = append(match, a.Start+"-"+a.Stop)
		}
		for _, d := range r.Domains {
			match = append(match, d.Domain)
		}
		match = append(match, r.Regions...)
		if len(match) == 0 {
			match = []string{strings.ToLower(r.Target)}
		}
		var from []string
		for _, d := range r.Devices {
			from = append(from, cmp.Or(names[d.NetworkID], d.MAC, strings.ToLower(d.Type)))
		}
		via := cmp.Or(names[r.NetworkID], r.NextHop, "-")
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%t\t%t\n", r.Description, strings.Join(match, ", "), via, strings.Join(from, ", "), r.Enabled, r.KillSwitch)
	}
	return w.Flush()
}

func wanCmd(c *unifi.Client) error {
	ports, err := c.WANPorts()
	if err != nil {
		return err
	}
	isp, err := c.ISP()
	if err != nil {
		return err
	}
	w := table("DEVICE", "PORT", "UP", "IPV4", "KIND", "PUBLIC IPV6")
	for _, p := range ports {
		fmt.Fprintf(w, "%s\t%s\t%t\t%s\t%s\t%s\n", p.Device, p.Port, p.Up, cmp.Or(p.IPv4, "-"), ipv4Kind(p.IPv4), publicIPv6(p.IPv6))
	}
	if err := w.Flush(); err != nil {
		return err
	}
	if isp != "" {
		fmt.Println("\nISP:", isp)
	}
	return nil
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// ipv4Kind says whether the address can be reached from the internet.
func ipv4Kind(ip string) string {
	a, err := netip.ParseAddr(ip)
	switch {
	case err != nil:
		return "-"
	case cgnat.Contains(a):
		return "CGNAT (not reachable from the internet)"
	case a.IsPrivate():
		return "private"
	default:
		return "public"
	}
}

func publicIPv6(addrs []string) string {
	var public []string
	for _, s := range addrs {
		a, err := netip.ParseAddr(strings.Split(s, "/")[0])
		if err == nil && a.Is6() && a.IsGlobalUnicast() && !a.IsPrivate() {
			public = append(public, a.String())
		}
	}
	if len(public) == 0 {
		return "none"
	}
	return strings.Join(public, ", ")
}

func changesCmd(c *unifi.Client, args []string) error {
	fs := flag.NewFlagSet("changes", flag.ContinueOnError)
	sinceFlag := fs.String("since", "24h", "how far back: a duration like 24h or 3d, or a date like 2006-01-02")
	verbose := fs.Bool("v", false, "show each changed field")
	logins := fs.Bool("logins", false, "include admin logins")
	if err := fs.Parse(args); err != nil {
		return err
	}
	now := time.Now()
	since, err := parseSince(*sinceFlag, now)
	if err != nil {
		return err
	}

	entries, err := c.AdminActivity(since, now)
	if err != nil {
		return err
	}
	slices.SortFunc(entries, func(a, b unifi.Activity) int { return cmp.Compare(a.Timestamp, b.Timestamp) })
	if !*logins {
		entries = slices.DeleteFunc(entries, unifi.Activity.Login)
	}
	if len(entries) == 0 {
		fmt.Println("no changes since", since.Format("Jan 02 15:04"))
		return nil
	}

	when := func(e unifi.Activity) string { return e.Time().Format("Jan 02 15:04") }
	if *verbose {
		for _, e := range entries {
			fmt.Printf("%s  %s %s %q  by %s from %s\n", when(e), e.Action(), e.Meta.Section, e.Meta.Name, e.Admin.Name, e.IP)
			for _, u := range e.Updates {
				fmt.Printf("    %s: %s\n", u.Path, change(u))
			}
		}
		return nil
	}
	w := table("TIME", "ACTION", "WHAT", "NAME", "WHO", "FROM")
	for _, e := range entries {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", when(e), e.Action(), cmp.Or(e.Meta.Section, "-"), cmp.Or(e.Meta.Name, "-"), e.Admin.Name, e.IP)
	}
	return w.Flush()
}

// change says what an admin log field went from and to, e.g. "off -> on".
func change(u unifi.Update) string {
	if u.Hidden {
		return "(hidden)"
	}
	show := func(v any, name string) string {
		if name != "" {
			return name
		}
		if v == nil {
			return "-"
		}
		return fmt.Sprint(v)
	}
	if u.Old == nil && u.OldName == "" {
		return show(u.New, u.NewName)
	}
	return show(u.Old, u.OldName) + " -> " + show(u.New, u.NewName)
}

// parseSince reads "24h" and other Go durations, "3d", or a local date
// "2006-01-02".
func parseSince(s string, now time.Time) (time.Time, error) {
	if days, ok := strings.CutSuffix(s, "d"); ok {
		if n, err := strconv.Atoi(days); err == nil {
			return now.AddDate(0, 0, -n), nil
		}
	}
	if d, err := time.ParseDuration(s); err == nil {
		return now.Add(-d), nil
	}
	if t, err := time.ParseInLocation("2006-01-02", s, now.Location()); err == nil {
		return t, nil
	}
	return time.Time{}, fmt.Errorf("-since %q: use a duration like 24h or 3d, or a date like 2006-01-02", s)
}
