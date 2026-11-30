package unifi

import "strconv"

// WANPort is one of a device's internet ports.
type WANPort struct {
	Device string
	Port   string // wan1 or wan2
	Up     bool
	IPv4   string
	IPv6   []string // possibly with a /prefix length
}

// WANPorts uses the console's own API.
func (c *Client) WANPorts() ([]WANPort, error) {
	site, err := c.siteName()
	if err != nil {
		return nil, err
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
		return nil, err
	}
	var ports []WANPort
	for _, d := range devices {
		for i, p := range []*port{d.WAN1, d.WAN2} {
			if p != nil {
				ports = append(ports, WANPort{Device: d.Name, Port: "wan" + strconv.Itoa(i+1), Up: p.Up, IPv4: p.IP, IPv6: p.IPv6})
			}
		}
	}
	return ports, nil
}

// ISP returns the internet provider's name, or "" if the console doesn't
// know it. It uses the console's own API.
func (c *Client) ISP() (string, error) {
	site, err := c.siteName()
	if err != nil {
		return "", err
	}
	var health []struct {
		Subsystem string `json:"subsystem"`
		ISP       string `json:"isp_name"`
	}
	if err := c.classic("/api/s/"+site+"/stat/health", &health); err != nil {
		return "", err
	}
	for _, h := range health {
		if h.Subsystem == "wan" && h.ISP != "" {
			return h.ISP, nil
		}
	}
	return "", nil
}
