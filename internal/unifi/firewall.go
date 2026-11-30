package unifi

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
)

// Zone is a firewall zone, as the official API sees it. Policies refer to
// zones by these IDs. ConsoleZones has the networks in each zone.
type Zone struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

func (c *Client) Zones() ([]Zone, error) { return list[Zone](c, "firewall/zones") }

// ConsoleZone is a firewall zone as the console's own API sees it, with the
// IDs of all its networks, WANs and VPN clients included.
type ConsoleZone struct {
	ID         string   `json:"_id"`
	Name       string   `json:"name"`
	NetworkIDs []string `json:"network_ids"`
	Default    bool     `json:"default_zone"` // built in
}

// ConsoleZones uses the console's own API.
func (c *Client) ConsoleZones() ([]ConsoleZone, error) {
	site, err := c.siteName()
	if err != nil {
		return nil, err
	}
	var zones []ConsoleZone
	err = c.console(http.MethodGet, "/v2/api/site/"+site+"/firewall/zone", nil, &zones)
	return zones, err
}

// ConsoleZoneNames maps zone IDs to names, as the console's own API sees them.
func (c *Client) ConsoleZoneNames() (map[string]string, error) {
	zones, err := c.ConsoleZones()
	if err != nil {
		return nil, err
	}
	names := map[string]string{}
	for _, z := range zones {
		names[z.ID] = z.Name
	}
	return names, nil
}

// Policy is a firewall policy.
type Policy struct {
	ID          string `json:"id"`
	Index       int64  `json:"index"` // its place in the order; also what its hit counters are kept by
	Name        string `json:"name"`
	Description string `json:"description"`
	Enabled     bool   `json:"enabled"`
	Action      struct {
		Type string `json:"type"` // ALLOW, BLOCK or REJECT
	} `json:"action"`
	Source      PolicyEnd `json:"source"`
	Destination PolicyEnd `json:"destination"`
	Metadata    struct {
		Origin string `json:"origin"` // USER_DEFINED or SYSTEM_DEFINED
	} `json:"metadata"`

	raw map[string]any // every field, as the API sent it, for Differences
}

func (p *Policy) UnmarshalJSON(b []byte) error {
	type fields Policy // without this method
	if err := json.Unmarshal(b, (*fields)(p)); err != nil {
		return err
	}
	return json.Unmarshal(b, &p.raw)
}

// Mine says whether the policy was made by a person rather than built in.
func (p Policy) Mine() bool { return p.Metadata.Origin == "USER_DEFINED" }

// Managed says whether the policy was made from a policy file, which may
// then update or remove it.
func (p Policy) Managed() bool { return strings.Contains(p.Description, SyncMarker) }

type PolicyEnd struct {
	ZoneID        string `json:"zoneId"`
	TrafficFilter *struct {
		Type string `json:"type"`
	} `json:"trafficFilter"`
}

// FilterType says what the end matches beyond its zone, e.g. IP_ADDRESS, or
// "" for the whole zone.
func (e PolicyEnd) FilterType() string {
	if e.TrafficFilter == nil {
		return ""
	}
	return e.TrafficFilter.Type
}

func (c *Client) Policies() ([]Policy, error) { return list[Policy](c, "firewall/policies") }

// CreatePolicy adds a policy from a request body, such as FilePolicy.Body
// makes, and returns its ID. The console puts it last for its zone pair.
func (c *Client) CreatePolicy(body map[string]any) (string, error) {
	site, err := c.siteID()
	if err != nil {
		return "", err
	}
	var created struct {
		ID string `json:"id"`
	}
	err = c.official(http.MethodPost, "/v1/sites/"+site+"/firewall/policies", body, &created)
	return created.ID, err
}

// UpdatePolicy replaces the policy with that ID.
func (c *Client) UpdatePolicy(id string, body map[string]any) error {
	site, err := c.siteID()
	if err != nil {
		return err
	}
	return c.official(http.MethodPut, "/v1/sites/"+site+"/firewall/policies/"+id, body, nil)
}

func (c *Client) DeletePolicy(id string) error {
	site, err := c.siteID()
	if err != nil {
		return err
	}
	return c.official(http.MethodDelete, "/v1/sites/"+site+"/firewall/policies/"+id, nil, nil)
}

// PolicyOrder is the order of the policies people made for one zone pair.
// Before are checked before the built-in policies, After after them.
type PolicyOrder struct {
	Before []string `json:"beforeSystemDefined"`
	After  []string `json:"afterSystemDefined"`
}

func policyOrderPath(site, fromZoneID, toZoneID string) string {
	return "/v1/sites/" + site + "/firewall/policies/ordering?sourceFirewallZoneId=" + fromZoneID + "&destinationFirewallZoneId=" + toZoneID
}

func (c *Client) PolicyOrder(fromZoneID, toZoneID string) (PolicyOrder, error) {
	site, err := c.siteID()
	if err != nil {
		return PolicyOrder{}, err
	}
	var resp struct {
		Order PolicyOrder `json:"orderedFirewallPolicyIds"`
	}
	err = c.get(policyOrderPath(site, fromZoneID, toZoneID), &resp)
	return resp.Order, err
}

func (c *Client) SetPolicyOrder(fromZoneID, toZoneID string, o PolicyOrder) error {
	site, err := c.siteID()
	if err != nil {
		return err
	}
	return c.official(http.MethodPut, policyOrderPath(site, fromZoneID, toZoneID), map[string]any{"orderedFirewallPolicyIds": o}, nil)
}

// PutFirst moves ids to the very start of the order, in that order, so
// they're checked before everything else. It says whether that changed it.
func PutFirst(o PolicyOrder, ids []string) (PolicyOrder, bool) {
	listed := func(s string) bool { return slices.Contains(ids, s) }
	next := PolicyOrder{
		Before: append(slices.Clone(ids), slices.DeleteFunc(slices.Clone(o.Before), listed)...),
		After:  slices.DeleteFunc(slices.Clone(o.After), listed),
	}
	return next, !slices.Equal(next.Before, o.Before) || !slices.Equal(next.After, o.After)
}

// Hits are the gateway's packet counters, by policy index and iptables chain.
type Hits map[int64]map[string]int64

// chainZone maps the built-in zones to the names the gateway uses for its
// iptables chains. Counters are kept per policy index and chain, and the
// catch-all policies of every zone pair share one index, so the chain is what
// tells them apart: External -> Gateway is WAN_LOCAL.
var chainZone = map[string]string{"Internal": "LAN", "External": "WAN", "Gateway": "LOCAL"}

// For returns the count for a policy's index and zone pair, by zone names. It
// knows only the built-in zones' chains.
func (h Hits) For(index int64, fromZone, toZone string) (int64, bool) {
	f, t := chainZone[fromZone], chainZone[toZone]
	if f == "" || t == "" {
		return 0, false
	}
	n, ok := h[index][f+"_"+t]
	return n, ok
}

// FirewallHits uses the console's own API.
func (c *Client) FirewallHits() (Hits, error) {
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
	hits := Hits{}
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
