package unifi

import (
	"cmp"
	"net/http"
	"strings"
)

// DNSRecord is a local DNS record. Only one of the value fields is set,
// depending on Type.
type DNSRecord struct {
	ID        string `json:"id"`
	Type      string `json:"type"` // e.g. A_RECORD, CNAME_RECORD
	Domain    string `json:"domain"`
	Enabled   bool   `json:"enabled"`
	TTL       int    `json:"ttlSeconds"`
	IPv4      string `json:"ipv4Address"`
	IPv6      string `json:"ipv6Address"`
	Target    string `json:"targetDomain"`
	Forward   string `json:"ipAddress"`
	MXServer  string `json:"mailServerDomain"`
	SRVServer string `json:"serverDomain"`
	Text      string `json:"text"`
}

// Value is what the record points at, whatever its type.
func (r DNSRecord) Value() string {
	return cmp.Or(r.IPv4, r.IPv6, r.Target, r.Forward, r.MXServer, r.SRVServer, r.Text)
}

// Kind is the record's type without the API's suffix, e.g. A or CNAME.
func (r DNSRecord) Kind() string { return strings.TrimSuffix(r.Type, "_RECORD") }

func (c *Client) DNSRecords() ([]DNSRecord, error) { return list[DNSRecord](c, "dns/policies") }

// CreateARecord adds an enabled A record. ttl 0 lets the gateway decide.
func (c *Client) CreateARecord(domain, ipv4 string, ttl int) error {
	site, err := c.siteID()
	if err != nil {
		return err
	}
	return c.official(http.MethodPost, "/v1/sites/"+site+"/dns/policies", aRecord(domain, ipv4, ttl), nil)
}

// UpdateARecord points the A record with that ID at ipv4, and enables it.
func (c *Client) UpdateARecord(id, domain, ipv4 string, ttl int) error {
	site, err := c.siteID()
	if err != nil {
		return err
	}
	return c.official(http.MethodPut, "/v1/sites/"+site+"/dns/policies/"+id, aRecord(domain, ipv4, ttl), nil)
}

func aRecord(domain, ipv4 string, ttl int) map[string]any {
	return map[string]any{"type": "A_RECORD", "enabled": true, "domain": domain, "ipv4Address": ipv4, "ttlSeconds": ttl}
}

func (c *Client) DeleteDNSRecord(id string) error {
	site, err := c.siteID()
	if err != nil {
		return err
	}
	return c.official(http.MethodDelete, "/v1/sites/"+site+"/dns/policies/"+id, nil, nil)
}
