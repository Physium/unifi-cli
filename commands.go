package main

import (
	"cmp"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
)

// dnsCmd lists local DNS records, e.g. nas.home.arpa -> 192.168.1.10.
func dnsCmd(c *client) error {
	records, err := c.dnsRecords()
	if err != nil {
		return err
	}
	w := table("TYPE", "NAME", "VALUE", "TTL", "ENABLED")
	for _, r := range records {
		fmt.Fprintf(w, "%s\t%s\t%s\t%d\t%t\n", strings.TrimSuffix(r.Type, "_RECORD"), r.Domain, r.value(), r.TTL, r.Enabled)
	}
	return w.Flush()
}

// zonesCmd reads the console's own zone list: the official one gives network
// IDs that match nothing else, and leaves out WANs and VPN clients.
func zonesCmd(c *client) error {
	zones, err := c.consoleZones()
	if err != nil {
		return err
	}
	names, err := c.networkNames()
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

func policiesCmd(c *client, args []string) error {
	fs := flag.NewFlagSet("policies", flag.ContinueOnError)
	from := fs.String("from", "", "only policies from this zone")
	to := fs.String("to", "", "only policies to this zone")
	mine := fs.Bool("mine", false, "only policies you made")
	if err := fs.Parse(args); err != nil {
		return err
	}

	zones, err := c.zones()
	if err != nil {
		return err
	}
	zoneName := map[string]string{}
	for _, z := range zones {
		zoneName[z.ID] = z.Name
	}
	policies, err := c.policies()
	if err != nil {
		return err
	}
	hits, err := c.firewallHits()
	if err != nil {
		return err
	}

	policies = slices.DeleteFunc(policies, func(p policy) bool {
		return (*from != "" && !strings.EqualFold(zoneName[p.Source.ZoneID], *from)) ||
			(*to != "" && !strings.EqualFold(zoneName[p.Destination.ZoneID], *to)) ||
			(*mine && p.Metadata.Origin != "USER_DEFINED")
	})
	slices.SortStableFunc(policies, func(a, b policy) int {
		return cmp.Or(
			strings.Compare(zoneName[a.Source.ZoneID], zoneName[b.Source.ZoneID]),
			strings.Compare(zoneName[a.Destination.ZoneID], zoneName[b.Destination.ZoneID]),
			cmp.Compare(a.Index, b.Index),
		)
	})

	w := table("FROM", "TO", "INDEX", "NAME", "ACTION", "MATCH", "ORIGIN", "ENABLED", "HITS")
	for _, p := range policies {
		src, dst := zoneName[p.Source.ZoneID], zoneName[p.Destination.ZoneID]
		fmt.Fprintf(w, "%s\t%s\t%d\t%s\t%s\t%s\t%s\t%t\t%s\n",
			src, dst, p.Index, p.Name, p.Action.Type, p.Source.match(), origin(p.Metadata.Origin), p.Enabled,
			hitsFor(hits, p.Index, src, dst))
	}
	return w.Flush()
}

type policy struct {
	ID      string `json:"id"`
	Index   int64  `json:"index"`
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
	Action  struct {
		Type string `json:"type"`
	} `json:"action"`
	Source      policyEnd `json:"source"`
	Destination policyEnd `json:"destination"`
	Metadata    struct {
		Origin string `json:"origin"`
	} `json:"metadata"`
}

func (c *client) policies() ([]policy, error) {
	site, err := c.siteID()
	if err != nil {
		return nil, err
	}
	var page struct {
		Data []policy `json:"data"`
	}
	err = c.get("/v1/sites/"+site+"/firewall/policies?limit=200", &page)
	return page.Data, err
}

type policyEnd struct {
	ZoneID        string `json:"zoneId"`
	TrafficFilter *struct {
		Type string `json:"type"`
	} `json:"trafficFilter"`
}

// match says what a policy's source matches beyond its zone, e.g. IP_ADDRESS.
func (e policyEnd) match() string {
	if e.TrafficFilter == nil {
		return "-"
	}
	return e.TrafficFilter.Type
}

// chainZone maps the built-in zones to the names the gateway uses for its
// iptables chains. Counters are kept per policy index and chain, and the
// catch-all policies of every zone pair share one index, so the chain is what
// tells them apart: External -> Gateway is WAN_LOCAL.
var chainZone = map[string]string{"Internal": "LAN", "External": "WAN", "Gateway": "LOCAL"}

func hitsFor(hits map[int64]map[string]int64, index int64, from, to string) string {
	f, t := chainZone[from], chainZone[to]
	if f == "" || t == "" {
		return "-"
	}
	n, ok := hits[index][f+"_"+t]
	if !ok {
		return "-"
	}
	return strconv.FormatInt(n, 10)
}

func vpnCmd(c *client) error {
	site, err := c.siteName()
	if err != nil {
		return err
	}
	var nets []struct {
		Name     string `json:"name"`
		Purpose  string `json:"purpose"`
		Type     string `json:"vpn_type"`
		Subnet   string `json:"ip_subnet"`
		PeerIP   string `json:"wireguard_client_peer_ip"`
		PeerPort int    `json:"wireguard_client_peer_port"`
		ZoneID   string `json:"firewall_zone_id"`
		Mode     string `json:"wireguard_client_mode"`
		Enabled  bool   `json:"enabled"`
	}
	if err := c.classic("/api/s/"+site+"/rest/networkconf", &nets); err != nil {
		return err
	}
	zones, err := c.consoleZoneNames()
	if err != nil {
		return err
	}
	w := table("NAME", "TYPE", "ADDRESS", "PEER", "ZONE", "ENABLED")
	for _, n := range nets {
		if n.Purpose != "vpn-client" {
			continue
		}
		peer := "-"
		switch {
		case n.PeerIP != "":
			peer = n.PeerIP + ":" + strconv.Itoa(n.PeerPort)
		case n.Mode == "file":
			peer = "in the imported config file"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%t\n", n.Name, n.Type, n.Subnet, peer, cmp.Or(zones[n.ZoneID], "-"), n.Enabled)
	}
	return w.Flush()
}

// route is a policy-based route. Its name in the UniFi app is its description.
type route struct {
	ID          string `json:"_id"`
	Description string `json:"description"`
	Target      string `json:"matching_target"`
	Enabled     bool   `json:"enabled"`
	KillSwitch  bool   `json:"kill_switch_enabled"`
	NetworkID   string `json:"network_id"` // the VPN client it goes through
	NextHop     string `json:"next_hop"`
	IPAddresses []struct {
		IP string `json:"ip_or_subnet"`
	} `json:"ip_addresses"`
	IPRanges []struct {
		Start string `json:"ip_start"`
		Stop  string `json:"ip_stop"`
	} `json:"ip_ranges"`
	Domains []struct {
		Domain string `json:"domain"`
	} `json:"domains"`
	Regions []string `json:"regions"`
	Devices []struct {
		Type      string `json:"type"`
		NetworkID string `json:"network_id"`
		MAC       string `json:"client_mac"`
	} `json:"target_devices"`
}

func (c *client) routes() ([]route, error) {
	site, err := c.siteName()
	if err != nil {
		return nil, err
	}
	var routes []route
	err = c.console(http.MethodGet, "/v2/api/site/"+site+"/trafficroutes", nil, &routes)
	return routes, err
}

func routesCmd(c *client) error {
	routes, err := c.routes()
	if err != nil {
		return err
	}
	names, err := c.networkNames()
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

func wanCmd(c *client) error {
	site, err := c.siteName()
	if err != nil {
		return err
	}
	type port struct {
		Up   bool     `json:"up"`
		IP   string   `json:"ip"`
		IPv6 []string `json:"ipv6"`
	}
	var devices []struct {
		Name string `json:"name"`
		WAN1 *port  `json:"wan1"`
		WAN2 *port  `json:"wan2"`
	}
	if err := c.classic("/api/s/"+site+"/stat/device", &devices); err != nil {
		return err
	}
	var health []struct {
		Subsystem string `json:"subsystem"`
		ISP       string `json:"isp_name"`
	}
	if err := c.classic("/api/s/"+site+"/stat/health", &health); err != nil {
		return err
	}

	w := table("DEVICE", "PORT", "UP", "IPV4", "KIND", "PUBLIC IPV6")
	for _, d := range devices {
		for i, p := range []*port{d.WAN1, d.WAN2} {
			if p == nil {
				continue
			}
			fmt.Fprintf(w, "%s\twan%d\t%t\t%s\t%s\t%s\n", d.Name, i+1, p.Up, cmp.Or(p.IP, "-"), ipv4Kind(p.IP), publicIPv6(p.IPv6))
		}
	}
	if err := w.Flush(); err != nil {
		return err
	}
	for _, h := range health {
		if h.Subsystem == "wan" && h.ISP != "" {
			fmt.Println("\nISP:", h.ISP)
		}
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

func changesCmd(c *client, args []string) error {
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

	entries, err := c.adminActivity(since, now)
	if err != nil {
		return err
	}
	slices.SortFunc(entries, func(a, b activity) int { return cmp.Compare(a.Timestamp, b.Timestamp) })
	if !*logins {
		entries = slices.DeleteFunc(entries, func(e activity) bool { return e.Key == "ADMIN_ACCESS" })
	}
	if len(entries) == 0 {
		fmt.Println("no changes since", since.Format("Jan 02 15:04"))
		return nil
	}

	if *verbose {
		for _, e := range entries {
			fmt.Printf("%s  %s %s %q  by %s from %s\n", e.time(), e.action(), e.Meta.Section, e.Meta.Name, e.Admin.Name, e.IP)
			for _, u := range e.Updates {
				fmt.Printf("    %s: %s\n", u.Path, u.change())
			}
		}
		return nil
	}
	w := table("TIME", "ACTION", "WHAT", "NAME", "WHO", "FROM")
	for _, e := range entries {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", e.time(), e.action(), cmp.Or(e.Meta.Section, "-"), cmp.Or(e.Meta.Name, "-"), e.Admin.Name, e.IP)
	}
	return w.Flush()
}

type activity struct {
	Timestamp int64  `json:"timestamp"`
	Key       string `json:"key"`
	IP        string `json:"ip"`
	Operation string `json:"operation"`
	Admin     struct {
		Name string `json:"name"`
	} `json:"admin"`
	Meta struct {
		Section string `json:"section"`
		Name    string `json:"display_property_value"`
	} `json:"meta"`
	Updates []update `json:"updates"`
}

func (e activity) time() string {
	return time.UnixMilli(e.Timestamp).Format("Jan 02 15:04")
}

func (e activity) action() string {
	if e.Key == "ADMIN_ACCESS" {
		return "LOGIN"
	}
	return cmp.Or(e.Operation, e.Key)
}

type update struct {
	Path    string `json:"property_path"`
	Old     any    `json:"old_value"`
	New     any    `json:"new_value"`
	OldName string `json:"old_value_reference_name"`
	NewName string `json:"new_value_reference_name"`
	Hidden  bool   `json:"hide_value"`
}

func (u update) change() string {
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

// adminActivity reads the admin log (Settings > System Log > Admin Activity
// in the UI), one page at a time.
func (c *client) adminActivity(from, to time.Time) ([]activity, error) {
	site, err := c.siteName()
	if err != nil {
		return nil, err
	}
	var all []activity
	for pageNumber := 0; ; pageNumber++ {
		var page struct {
			Data  []activity `json:"data"`
			Pages int        `json:"total_page_count"`
		}
		body := map[string]any{
			"timestampFrom": from.UnixMilli(),
			"timestampTo":   to.UnixMilli(),
			"pageNumber":    pageNumber,
			"pageSize":      100,
		}
		if err := c.console(http.MethodPost, "/v2/api/site/"+site+"/system-log/admin-activity", body, &page); err != nil {
			return nil, err
		}
		all = append(all, page.Data...)
		if pageNumber+1 >= page.Pages || len(page.Data) == 0 {
			return all, nil
		}
	}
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

func rawCmd(c *client, path string) error {
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	var v any
	if err := c.console(http.MethodGet, path, nil, &v); err != nil {
		return err
	}
	// Unwrap the {"meta": {"rc": "ok"}, "data": [...]} envelope of /api/s/ paths.
	if m, ok := v.(map[string]any); ok {
		if meta, ok := m["meta"].(map[string]any); ok {
			if meta["rc"] != "ok" {
				return fmt.Errorf("GET %s: %v %v", path, meta["rc"], meta["msg"])
			}
			v = m["data"]
		}
	}
	out, err := json.MarshalIndent(redact(v), "", "  ")
	if err != nil {
		return err
	}
	fmt.Println(string(out))
	return nil
}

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

type zone struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	NetworkIDs []string `json:"networkIds"`
	Metadata   struct {
		Origin string `json:"origin"`
	} `json:"metadata"`
}

func (c *client) zones() ([]zone, error) {
	site, err := c.siteID()
	if err != nil {
		return nil, err
	}
	var page struct {
		Data []zone `json:"data"`
	}
	if err := c.get("/v1/sites/"+site+"/firewall/zones?limit=200", &page); err != nil {
		return nil, err
	}
	return page.Data, nil
}

type consoleZone struct {
	ID         string   `json:"_id"`
	Name       string   `json:"name"`
	NetworkIDs []string `json:"network_ids"`
	Default    bool     `json:"default_zone"`
}

func (c *client) consoleZones() ([]consoleZone, error) {
	site, err := c.siteName()
	if err != nil {
		return nil, err
	}
	var zones []consoleZone
	err = c.console(http.MethodGet, "/v2/api/site/"+site+"/firewall/zone", nil, &zones)
	return zones, err
}

// consoleZoneNames maps zone IDs to names, as the console's own API sees them.
func (c *client) consoleZoneNames() (map[string]string, error) {
	zones, err := c.consoleZones()
	if err != nil {
		return nil, err
	}
	names := map[string]string{}
	for _, z := range zones {
		names[z.ID] = z.Name
	}
	return names, nil
}

// networkNames maps network IDs to names. It reads the console's own list,
// because the official one leaves out WANs and VPN clients.
func (c *client) networkNames() (map[string]string, error) {
	nets, err := c.networks()
	if err != nil {
		return nil, err
	}
	names := map[string]string{}
	for _, n := range nets {
		names[n.ID] = n.Name
	}
	return names, nil
}

// firewallHits returns the gateway's packet counters by policy index and chain.
func (c *client) firewallHits() (map[int64]map[string]int64, error) {
	site, err := c.siteName()
	if err != nil {
		return nil, err
	}
	var devices []struct {
		Hits *struct {
			Entries []struct {
				ID      int64  `json:"id"`
				Chain   string `json:"chain"`
				Packets int64  `json:"packets"`
			} `json:"entries"`
		} `json:"firewall_hits_state"`
	}
	if err := c.classic("/api/s/"+site+"/stat/device", &devices); err != nil {
		return nil, err
	}
	hits := map[int64]map[string]int64{}
	for _, d := range devices {
		if d.Hits == nil {
			continue
		}
		for _, e := range d.Hits.Entries {
			if hits[e.ID] == nil {
				hits[e.ID] = map[string]int64{}
			}
			hits[e.ID][e.Chain] += e.Packets
		}
	}
	return hits, nil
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
