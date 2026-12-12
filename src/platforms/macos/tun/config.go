package tun

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"strings"
)

const XrayVersion = "26.11.9"

var (
	uuidPattern  = regexp.MustCompile(`^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$`)
	dnsLabel     = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)
	utunName     = regexp.MustCompile(`^utun[0-9]+$`)
	physicalName = regexp.MustCompile(`^en[0-9]+$`)
)

type object = map[string]any

// Node contains only the fields which may enter a helper-generated Xray
// configuration. The helper must construct it from ParseProfile.
type Node struct {
	host     string
	port     uint16
	id       string
	security string
	stream   object
}

func (n Node) Host() string { return n.host }
func (n Node) Port() uint16 { return n.port }

type tcpSettings struct {
	Header struct {
		Type     string
		Request  json.RawMessage
		Response json.RawMessage
	}
}

type vmessProfile struct {
	Outbounds []struct {
		Protocol     string
		Tag          string
		SendThrough  string
		ForwardProxy json.RawMessage `json:"_QV2RAY_USE_GLOBAL_FORWARD_PROXY_"`
		Mux          struct {
			Enabled     bool
			Concurrency int
		}
		Settings struct {
			VNext []struct {
				Address string
				Port    uint16
				Users   []struct {
					ID       string
					AlterID  int
					Level    uint8
					Security string
				}
			}
		}
		StreamSettings struct {
			Network  string
			Security string
			Sockopt  struct {
				Mark                 int
				TCPFastOpen          bool
				TProxy               string
				TCPKeepAliveInterval int
			}
			TCPSettings tcpSettings
			RawSettings tcpSettings
			WSSettings  struct {
				Path                 string
				Host                 string
				Headers              map[string]string
				MaxEarlyData         uint32
				EarlyDataHeaderName  string
				UseBrowserForwarding bool
			}
			GRPCSettings struct {
				ServiceName string
				MultiMode   bool
			}
			TLSSettings struct {
				ServerName                       string
				Fingerprint                      string
				ALPN                             []string
				AllowInsecure                    bool
				DisableSystemRoot                bool
				EnableSessionResumption          bool
				Certificates                     []json.RawMessage
				PinnedPeerCertificateChainSha256 []string
			}
			// The Qt serializer can include settings for inactive transports.
			// These fields never pass through to the generated configuration.
			HTTPSettings        json.RawMessage
			KCPSettings         json.RawMessage
			QUICSettings        json.RawMessage
			DSSettings          json.RawMessage
			XTLSSettings        json.RawMessage
			RealitySettings     json.RawMessage
			XHTTPSettings       json.RawMessage
			SplitHTTPSettings   json.RawMessage
			HTTPUpgradeSettings json.RawMessage
		}
	}
}

func decodeStrict(data []byte, result any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(result); err != nil {
		return err
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return errors.New("expected one JSON value")
	}
	return nil
}

// ParseProfile reads a simple Qv2ray connection file. Error messages never
// include user-supplied settings or credentials.
func ParseProfile(data []byte) (Node, error) {
	var profile vmessProfile
	if err := decodeStrict(data, &profile); err != nil {
		return Node{}, errors.New("TUN requires a supported simple VMess profile")
	}
	if len(profile.Outbounds) != 1 || profile.Outbounds[0].Protocol != "vmess" {
		return Node{}, errors.New("TUN requires one VMess outbound")
	}
	outbound := profile.Outbounds[0]
	// The outbound editor writes this flag even for a direct VMess node.
	// Only an absent flag or a literal false can be safely ignored.
	switch string(outbound.ForwardProxy) {
	case "", "false":
	case "true":
		return Node{}, errors.New("TUN requires the global forward proxy to be disabled for the selected VMess connection")
	default:
		return Node{}, errors.New("Invalid global forward proxy flag in the selected VMess connection")
	}
	if outbound.Mux.Enabled {
		return Node{}, errors.New("TUN requires mux to be disabled for the selected VMess connection")
	}
	// Qv2ray writes 0.0.0.0 for its default outbound. Wildcard source
	// addresses leave interface selection to the TUN service.
	switch outbound.SendThrough {
	case "", "0.0.0.0", "::":
	default:
		return Node{}, errors.New("TUN requires the default outbound bind address (sendThrough) for this connection")
	}
	if len(outbound.Settings.VNext) != 1 || len(outbound.Settings.VNext[0].Users) != 1 {
		return Node{}, errors.New("TUN requires one VMess server and one user")
	}
	server := outbound.Settings.VNext[0]
	user := server.Users[0]
	host := server.Address
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		if ip, err := netip.ParseAddr(host[1 : len(host)-1]); err == nil && ip.Is6() {
			host = ip.String()
		}
	}
	originalIP, _ := netip.ParseAddr(host)
	if originalIP.IsValid() && originalIP.Zone() == "" {
		originalIP = originalIP.Unmap()
		host = originalIP.String()
	}
	if !validHost(host) || server.Port == 0 {
		return Node{}, errors.New("VMess server address or port is invalid")
	}
	if user.AlterID != 0 || !uuidPattern.MatchString(user.ID) {
		return Node{}, errors.New("TUN requires a VMess AEAD user with a UUID")
	}
	switch user.Security {
	case "", "auto", "aes-128-gcm", "chacha20-poly1305":
	default:
		return Node{}, errors.New("VMess payload encryption is unsupported for TUN")
	}

	input := outbound.StreamSettings
	if input.Sockopt.Mark != 0 || input.Sockopt.TCPFastOpen || input.Sockopt.TCPKeepAliveInterval != 0 ||
		(input.Sockopt.TProxy != "" && input.Sockopt.TProxy != "off") {
		return Node{}, errors.New("Custom socket options are unsupported for TUN")
	}
	stream := object{}
	// Pin the original transport names before substituting a resolved IP.
	// Both Xray transports prefer explicit TLS ServerName to the dial host
	// when no WebSocket Host or gRPC authority has been set.
	explicitTLSName := input.Security == "tls" && input.TLSSettings.ServerName != ""
	transportHost := host
	if explicitTLSName {
		transportHost = input.TLSSettings.ServerName
	} else if originalIP.Is6() {
		transportHost = "[" + host + "]"
	}
	switch input.Network {
	case "", "tcp", "raw":
		for _, header := range []string{input.TCPSettings.Header.Type, input.RawSettings.Header.Type} {
			if header != "" && header != "none" {
				return Node{}, errors.New("TCP header obfuscation is unsupported for TUN")
			}
		}
		stream["network"] = "raw"
	case "ws", "websocket":
		ws := input.WSSettings
		if ws.UseBrowserForwarding || ws.MaxEarlyData != 0 || ws.EarlyDataHeaderName != "" {
			return Node{}, errors.New("WebSocket browser forwarding and legacy early data settings are unsupported for TUN")
		}
		for name, value := range ws.Headers {
			if name == "" || strings.ContainsAny(name, "\r\n:") || strings.ContainsAny(value, "\r\n") {
				return Node{}, errors.New("WebSocket headers are invalid")
			}
			if strings.EqualFold(name, "Host") && value == "" {
				delete(ws.Headers, name)
			}
		}
		if ws.Path != "" && (!strings.HasPrefix(ws.Path, "/") || strings.ContainsAny(ws.Path, "\r\n")) {
			return Node{}, errors.New("WebSocket path is invalid")
		}
		host := transportHost
		foundHost := ws.Host != ""
		if foundHost {
			if strings.ContainsAny(ws.Host, "\r\n") {
				return Node{}, errors.New("WebSocket headers are invalid")
			}
			host = ws.Host
		}
		for name, value := range ws.Headers {
			if strings.EqualFold(name, "Host") {
				if foundHost && value != host {
					return Node{}, errors.New("Conflicting WebSocket Host values. Keep only one Host in the node settings.")
				}
				foundHost = true
				host = value
				delete(ws.Headers, name)
			}
		}
		stream["network"] = "ws"
		stream["wsSettings"] = object{"path": ws.Path, "host": host, "headers": ws.Headers}
	case "grpc":
		grpc := input.GRPCSettings
		if strings.ContainsAny(grpc.ServiceName, "\r\n") {
			return Node{}, errors.New("gRPC service name is invalid")
		}
		stream["network"] = "grpc"
		settings := object{"serviceName": grpc.ServiceName, "multiMode": grpc.MultiMode}
		if !originalIP.IsValid() || explicitTLSName {
			settings["authority"] = transportHost
		}
		stream["grpcSettings"] = settings
	default:
		return Node{}, errors.New("TUN supports VMess over TCP, WebSocket or gRPC")
	}
	switch input.Security {
	case "", "none":
		stream["security"] = "none"
	case "tls":
		tls := input.TLSSettings
		if tls.AllowInsecure || tls.DisableSystemRoot || len(tls.Certificates) != 0 || len(tls.PinnedPeerCertificateChainSha256) != 0 {
			return Node{}, errors.New("Custom TLS trust settings are unsupported for TUN")
		}
		name := tls.ServerName
		if name == "" && !originalIP.IsValid() {
			name = host
		}
		if name != "" && !validHost(name) {
			return Node{}, errors.New("TLS server name is invalid")
		}
		stream["security"] = "tls"
		settings := object{"alpn": tls.ALPN, "enableSessionResumption": tls.EnableSessionResumption}
		// Only pass the named TLS presets accepted by our bundled core. No
		// imported certificates, custom trust policies or arbitrary options.
		switch tls.Fingerprint {
		case "":
		case "chrome", "firefox", "safari", "ios", "edge", "android", "qq", "360", "random", "randomized":
			settings["fingerprint"] = tls.Fingerprint
		default:
			return Node{}, errors.New("Unsupported TLS fingerprint for TUN")
		}
		if name != "" {
			settings["serverName"] = name
		}
		stream["tlsSettings"] = settings
	default:
		return Node{}, errors.New("TUN supports VMess with standard TLS or without transport encryption")
	}
	security := user.Security
	if security == "" {
		security = "auto"
	}
	return Node{host: host, port: server.Port, id: user.ID, security: security, stream: stream}, nil
}

func validHost(host string) bool {
	if address, err := netip.ParseAddr(host); err == nil {
		return address.Zone() == "" && !address.IsUnspecified() && !address.IsMulticast()
	}
	if len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(strings.TrimSuffix(host, "."), ".") {
		if !dnsLabel.MatchString(label) {
			return false
		}
	}
	return true
}

// TunnelConfig uses addresses chosen by the helper. The Darwin adapter owns
// the utun descriptor and routes. Xray gets the descriptor, not route privileges.
type TunnelConfig struct {
	Interface         string
	PhysicalInterface string
	NodeAddress       netip.Addr
	DNSAddress        netip.Addr
	DNSUpstreams      []netip.Addr
}

func (n Node) XrayConfig(tunnel TunnelConfig) ([]byte, error) {
	if n.host == "" || !utunName.MatchString(tunnel.Interface) || !physicalName.MatchString(tunnel.PhysicalInterface) {
		return nil, errors.New("VMess node and tunnel interfaces are required")
	}
	if len(tunnel.DNSUpstreams) == 0 {
		return nil, errors.New("TUN requires a DNS upstream")
	}
	addresses := append([]netip.Addr{tunnel.NodeAddress, tunnel.DNSAddress}, tunnel.DNSUpstreams...)
	for _, address := range addresses {
		if !address.IsValid() || address.Zone() != "" || address.IsUnspecified() || address.IsLoopback() ||
			address.IsMulticast() || address.IsLinkLocalUnicast() || address.Is4In6() {
			return nil, errors.New("Tunnel requires usable node and DNS addresses")
		}
	}
	stream := make(object, len(n.stream)+1)
	for field, value := range n.stream {
		stream[field] = value
	}
	stream["sockopt"] = object{"interface": tunnel.PhysicalInterface}
	dnsServers := make([]string, 0, len(tunnel.DNSUpstreams))
	for _, upstream := range tunnel.DNSUpstreams {
		dnsServers = append(dnsServers, upstream.String())
	}
	tunTag, dnsTag, proxyTag := "qv2ray-tun", "qv2ray-dns", "qv2ray-vmess"
	dnsAddress := fmt.Sprintf("%s/%d", tunnel.DNSAddress, tunnel.DNSAddress.BitLen())
	return json.Marshal(object{
		"log":      object{"loglevel": "warning", "access": "none"},
		"inbounds": []object{{"protocol": "tun", "tag": tunTag, "port": 0, "settings": object{"name": tunnel.Interface}}},
		"outbounds": []object{
			{"protocol": "vmess", "tag": proxyTag, "streamSettings": stream, "settings": object{
				"address": tunnel.NodeAddress.String(), "port": n.port, "id": n.id, "security": n.security,
			}},
			{"protocol": "dns", "tag": dnsTag,
				// ADDRESS queries retain the built-in client's alternate
				// upstreams. Other record types preserve the DNS wire message.
				"settings": object{
					"rewriteAddress": dnsServers[0],
					"rewritePort":    53,
					"rules": []object{
						{"action": "hijack", "qType": "1,28"},
						{"action": "direct"},
					},
				},
				// Xray's DNS action "direct" dials the rewritten resolver
				// using this outbound's dialer. Chain it to VMess explicitly.
				"streamSettings": object{"sockopt": object{"dialerProxy": proxyTag}},
			},
		},
		"dns": object{"servers": dnsServers},
		"routing": object{"rules": []object{
			{"type": "field", "inboundTag": []string{tunTag}, "ip": []string{dnsAddress}, "port": 53, "outboundTag": dnsTag},
		}},
	})
}
