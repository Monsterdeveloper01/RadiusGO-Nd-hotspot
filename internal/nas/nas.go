package nas

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"sync"
)

// Client represents an authorized Network Access Server (MikroTik Router)
type Client struct {
	Name    string `json:"name"`     // Identifier, e.g. "Mikrotik-Core"
	IP      string `json:"ip"`       // IP address, e.g. "10.80.80.1"
	Secret  string `json:"secret"`   // Specific shared secret (or uses global default if empty)
	CoAPort int    `json:"coa_port"` // UDP port for Disconnect-Request / PoD (default 3799)
}

// ClientResponse is a safe DTO that masks the router shared secret from HTTP JSON responses
type ClientResponse struct {
	Name            string `json:"name"`
	IP              string `json:"ip"`
	HasCustomSecret bool   `json:"has_custom_secret"`
	CoAPort         int    `json:"coa_port"`
}

func (c *Client) ToResponse() ClientResponse {
	return ClientResponse{
		Name:            c.Name,
		IP:              c.IP,
		HasCustomSecret: c.Secret != "",
		CoAPort:         c.CoAPort,
	}
}

// Manager stores authorized NAS clients and implements layeh.com/radius.SecretSource
type Manager struct {
	mu         sync.RWMutex
	clients    map[string]*Client // key: normalized IP address
	defaultSec []byte
	allowAny   bool
}

// NewManager creates a NAS manager with default fallback secret and open/whitelist policy
func NewManager(defaultSecret []byte, allowAny bool) *Manager {
	return &Manager{
		clients:    make(map[string]*Client),
		defaultSec: defaultSecret,
		allowAny:   allowAny,
	}
}

// AddClient registers or updates an authorized NAS client in memory
func (m *Manager) AddClient(c *Client) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if c.CoAPort <= 0 {
		c.CoAPort = 3799
	}
	m.clients[c.IP] = c
	slog.Info("NAS Client registered", "name", c.Name, "ip", c.IP, "coa_port", c.CoAPort)
}

// RemoveClient deletes a NAS client by IP
func (m *Manager) RemoveClient(ip string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.clients, ip)
}

// GetClient retrieves a NAS client configuration by IP
func (m *Manager) GetClient(ip string) (*Client, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	c, ok := m.clients[ip]
	return c, ok
}

// ListClients returns a copy of all registered NAS clients
func (m *Manager) ListClients() []*Client {
	m.mu.RLock()
	defer m.mu.RUnlock()
	list := make([]*Client, 0, len(m.clients))
	for _, c := range m.clients {
		list = append(list, c)
	}
	return list
}

// ListSafeClients returns a list of registered NAS clients with secrets masked
func (m *Manager) ListSafeClients() []ClientResponse {
	m.mu.RLock()
	defer m.mu.RUnlock()
	list := make([]ClientResponse, 0, len(m.clients))
	for _, c := range m.clients {
		list = append(list, c.ToResponse())
	}
	return list
}

// LoadFromConfigString parses a comma-separated list of NAS: "IP[:SECRET[:COA_PORT]]"
// Example: "10.80.80.1:testing123:3799,127.0.0.1:testing123:3799"
func (m *Manager) LoadFromConfigString(raw string) {
	if strings.TrimSpace(raw) == "" {
		return
	}
	parts := strings.Split(raw, ",")
	for _, item := range parts {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		subparts := strings.Split(item, ":")
		ip := strings.TrimSpace(subparts[0])
		secret := ""
		coaPort := 3799

		if len(subparts) >= 2 {
			secret = strings.TrimSpace(subparts[1])
		}
		if len(subparts) >= 3 {
			if port, err := strconv.Atoi(strings.TrimSpace(subparts[2])); err == nil && port > 0 {
				coaPort = port
			}
		}

		m.AddClient(&Client{
			Name:    fmt.Sprintf("NAS-%s", ip),
			IP:      ip,
			Secret:  secret,
			CoAPort: coaPort,
		})
	}
}

// RADIUSSecret implements layeh.com/radius.SecretSource.
// Returning nil, error causes layeh.com/radius to drop/discard the unauthorized UDP packet immediately.
func (m *Manager) RADIUSSecret(ctx context.Context, remoteAddr net.Addr) ([]byte, error) {
	host, _, err := net.SplitHostPort(remoteAddr.String())
	if err != nil {
		host = remoteAddr.String()
	}

	m.mu.RLock()
	client, exists := m.clients[host]
	m.mu.RUnlock()

	if exists {
		if client.Secret != "" {
			return []byte(client.Secret), nil
		}
		return m.defaultSec, nil
	}

	if m.allowAny {
		return m.defaultSec, nil
	}

	slog.Warn("RADIUS request discarded: Unauthorized NAS IP", "remote", remoteAddr.String(), "ip", host)
	return nil, fmt.Errorf("unauthorized NAS client IP: %s", host)
}

// GetSecretForNAS returns the appropriate secret for a given NAS IP
func (m *Manager) GetSecretForNAS(ip string) []byte {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if c, ok := m.clients[ip]; ok && c.Secret != "" {
		return []byte(c.Secret)
	}
	return m.defaultSec
}
