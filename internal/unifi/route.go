package unifi

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/netip"
)

// Route is a policy-based route. Its name in the UniFi app is its
// description. Routes use the console's own API.
type Route struct {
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
	} `json:"target_devices"` // where the traffic comes from

	raw map[string]any // every field, as the API sent it, for Differences
}

func (r *Route) UnmarshalJSON(b []byte) error {
	type fields Route // without this method
	if err := json.Unmarshal(b, (*fields)(r)); err != nil {
		return err
	}
	return json.Unmarshal(b, &r.raw)
}

func (c *Client) routesPath() (string, error) {
	site, err := c.siteName()
	return "/v2/api/site/" + site + "/trafficroutes", err
}

func (c *Client) Routes() ([]Route, error) {
	path, err := c.routesPath()
	if err != nil {
		return nil, err
	}
	var routes []Route
	err = c.console(http.MethodGet, path, nil, &routes)
	return routes, err
}

// RouteSpec is a route that sends traffic from one network to some addresses
// through a VPN client.
type RouteSpec struct {
	Name        string
	Addresses   []string // IPs like 10.8.0.1 or subnets like 10.8.0.0/24
	VPNClientID string   // a Network ID
	FromID      string   // a Network ID
	// KillSwitch blocks the traffic while the VPN is down, instead of sending
	// it to the internet.
	KillSwitch bool
}

// Body turns the spec into the API's request body.
func (s RouteSpec) Body() (map[string]any, error) {
	var addrs []any
	for _, a := range s.Addresses {
		addr, v6, err := ipOrSubnet(a)
		if err != nil {
			return nil, err
		}
		version := "v4"
		if v6 {
			version = "v6"
		}
		addrs = append(addrs, map[string]any{"ip_or_subnet": addr, "ip_version": version, "port_ranges": []any{}, "ports": []any{}})
	}
	return map[string]any{
		"description":         s.Name,
		"enabled":             true,
		"matching_target":     "IP",
		"ip_addresses":        addrs,
		"ip_ranges":           []any{},
		"domains":             []any{},
		"regions":             []any{},
		"kill_switch_enabled": s.KillSwitch,
		"network_id":          s.VPNClientID,
		"next_hop":            "",
		"target_devices":      []any{map[string]any{"type": "NETWORK", "network_id": s.FromID}},
	}, nil
}

// ipOrSubnet reads an address like 10.8.0.1 or a subnet like 10.8.0.0/24,
// and says whether it's IPv6.
func ipOrSubnet(s string) (string, bool, error) {
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Masked().String(), p.Addr().Is6(), nil
	}
	if ip, err := netip.ParseAddr(s); err == nil {
		return ip.String(), ip.Is6(), nil
	}
	return "", false, fmt.Errorf("%q is not an IP address or subnet", s)
}

func (c *Client) CreateRoute(body map[string]any) error {
	path, err := c.routesPath()
	if err != nil {
		return err
	}
	return c.console(http.MethodPost, path, body, nil)
}

// UpdateRoute replaces the route with that ID.
func (c *Client) UpdateRoute(id string, body map[string]any) error {
	path, err := c.routesPath()
	if err != nil {
		return err
	}
	withID := map[string]any{"_id": id}
	maps.Copy(withID, body)
	return c.console(http.MethodPut, path+"/"+id, withID, nil)
}

func (c *Client) DeleteRoute(id string) error {
	path, err := c.routesPath()
	if err != nil {
		return err
	}
	return c.console(http.MethodDelete, path+"/"+id, nil, nil)
}
