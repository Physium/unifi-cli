package unifi

import "net/http"

// Network is an entry in the console's network list: a LAN, a WAN or a VPN
// client. The official API's list leaves out WANs and VPN clients, so these
// come from the console's own API.
type Network struct {
	ID      string `json:"_id"`
	Name    string `json:"name"`
	Purpose string `json:"purpose"` // e.g. corporate, wan, vpn-client
	Enabled bool   `json:"enabled"`
	Subnet  string `json:"ip_subnet"`
	ZoneID  string `json:"firewall_zone_id"` // a ConsoleZone ID
	// VPN clients only.
	VPNType  string `json:"vpn_type"`              // e.g. wireguard-client
	Mode     string `json:"wireguard_client_mode"` // "file" when made from a config file
	PeerIP   string `json:"wireguard_client_peer_ip"`
	PeerPort int    `json:"wireguard_client_peer_port"`
	// A WireGuard VPN client's uploaded config file, private key included.
	File     string `json:"wireguard_client_configuration_file"`
	Filename string `json:"wireguard_client_configuration_filename"`
}

// VPNClient says whether the network is a VPN client.
func (n Network) VPNClient() bool { return n.Purpose == "vpn-client" }

// WAN says whether the network is an internet connection.
func (n Network) WAN() bool { return n.Purpose == "wan" }

// FromFile says whether a VPN client was made from an uploaded config file.
func (n Network) FromFile() bool { return n.Mode == "file" }

func (c *Client) networksPath() (string, error) {
	site, err := c.siteName()
	return "/api/s/" + site + "/rest/networkconf", err
}

// Networks uses the console's own API.
func (c *Client) Networks() ([]Network, error) {
	path, err := c.networksPath()
	if err != nil {
		return nil, err
	}
	var nets []Network
	err = c.classic(path, &nets)
	return nets, err
}

// NetworkNames maps network IDs to names.
func (c *Client) NetworkNames() (map[string]string, error) {
	nets, err := c.Networks()
	if err != nil {
		return nil, err
	}
	names := map[string]string{}
	for _, n := range nets {
		names[n.ID] = n.Name
	}
	return names, nil
}

// CreateVPNClient adds a WireGuard VPN client from its config file, as
// uploading the file in the UniFi app does. The console fills in the
// client's address, zone and routing table from the file. It uses the
// console's own API.
func (c *Client) CreateVPNClient(name, file, filename string) error {
	path, err := c.networksPath()
	if err != nil {
		return err
	}
	body := map[string]any{
		"name":                                name,
		"purpose":                             "vpn-client",
		"vpn_type":                            "wireguard-client",
		"enabled":                             true,
		"wireguard_client_mode":               "file",
		"wireguard_client_configuration_file": file,
		"wireguard_client_configuration_filename": filename,
	}
	return c.classicDo(http.MethodPost, path, body, nil)
}

// UpdateVPNClient replaces a WireGuard VPN client's config file, and enables
// it. An empty filename keeps the file's name. It uses the console's own API.
func (c *Client) UpdateVPNClient(id, file, filename string) error {
	path, err := c.networksPath()
	if err != nil {
		return err
	}
	body := map[string]any{
		"enabled":                             true,
		"wireguard_client_mode":               "file",
		"wireguard_client_configuration_file": file,
	}
	if filename != "" {
		body["wireguard_client_configuration_filename"] = filename
	}
	return c.classicDo(http.MethodPut, path+"/"+id, body, nil)
}

// DeleteNetwork removes a network. Removing a VPN client also removes the
// routes through it, without saying so. It uses the console's own API.
func (c *Client) DeleteNetwork(id string) error {
	path, err := c.networksPath()
	if err != nil {
		return err
	}
	return c.classicDo(http.MethodDelete, path+"/"+id, nil, nil)
}
