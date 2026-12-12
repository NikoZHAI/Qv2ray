package tun

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"reflect"
	"slices"
	"time"
)

// FilterController is the independently persistent PF guard. Apply must
// atomically replace the service's rules while preserving the terminal block,
// and return only after existing states cannot bypass the new rules.
type FilterController interface {
	Preflight(context.Context, FilterConfig) error
	Apply(context.Context, FilterConfig) error
	Verify(context.Context) error
	Release(context.Context) error
}

type DarwinPlatform struct {
	filter      FilterController
	journal     *Journal
	xray        *Xray
	resolverUID uint32
	resolverGID uint32
	routes      []netip.Prefix
	probeHost   string
	onExit      func(uint64)
	progress    func(string)
	report      func(string, string)

	device       *os.File
	deviceName   string
	nodeAddress  netip.Addr
	physicalName string
	child        *XrayProcess
	resolver     *ResolverLease
	nextNode     int
	lastHost     string
	lastAddrs    []netip.Addr
}

// Capture only the supplied prefixes in the limited-route test stage. The full
// configuration uses split default routes by leaving capturePrefixes empty.
func NewDarwinPlatform(filter FilterController, journal *Journal, xray *Xray, resolverUID, resolverGID uint32,
	capturePrefixes []netip.Prefix, probeHost string, onExit func(uint64)) (*DarwinPlatform, error) {
	if filter == nil || journal == nil || resolverUID < 100 || resolverGID == 0 ||
		(xray != nil && resolverUID == xray.identity.Uid) || !validHost(probeHost) || onExit == nil {
		return nil, errors.New("TUN requires a filter, two dedicated service users and a DNS probe hostname")
	}
	if _, err := netip.ParseAddr(probeHost); err == nil {
		return nil, errors.New("the TUN resolver probe must use a DNS name")
	}
	if len(capturePrefixes) == 0 {
		capturePrefixes = publicRoutes
	}
	return &DarwinPlatform{
		filter: filter, journal: journal, xray: xray, resolverUID: resolverUID, resolverGID: resolverGID,
		routes: slices.Clone(capturePrefixes), probeHost: probeHost, onExit: onExit,
	}, nil
}

// Report only fixed descriptions, never raw network commands or profiles.
func (p *DarwinPlatform) SetReporter(progress func(string), report func(string, string)) {
	p.progress, p.report = progress, report
}

func (p *DarwinPlatform) stage(name string) {
	if p.progress != nil {
		p.progress(name)
	}
}

func physicalFilter(network PhysicalNetwork) (FilterConfig, error) {
	interfaces, err := networkControlInterfaces()
	return FilterConfig{PhysicalInterface: network.Name, ConnectedLAN: network.LAN, ControlInterfaces: interfaces}, err
}

// Preflight checks the installed filter and generated Xray schema before the
// GUI stops an existing ordinary connection. No DNS query or device is needed:
// the Xray test command constructs its handlers without starting them.
func (p *DarwinPlatform) Preflight(ctx context.Context, node Node) error {
	if p.xray == nil {
		return errors.New("TUN 所需的 Xray 不可用或版本不匹配，请运行 AIO 维护工具")
	}
	network, err := DiscoverPhysicalNetwork()
	if err != nil {
		return err
	}
	filter, err := physicalFilter(network)
	if err != nil {
		return err
	}
	if err := p.filter.Preflight(ctx, filter); err != nil {
		return err
	}
	tunnel, err := ChooseTunnelAddresses()
	if err != nil {
		return err
	}
	address, err := netip.ParseAddr(node.Host())
	if err != nil {
		address = netip.MustParseAddr("192.0.2.1")
	}
	configuration, err := node.XrayConfig(TunnelConfig{
		Interface: "utun0", PhysicalInterface: network.Name, NodeAddress: address.Unmap(),
		DNSAddress: tunnel.Peer, DNSUpstreams: publicDNSUpstreams,
	})
	if err != nil {
		return err
	}
	return p.xray.Validate(ctx, configuration)
}

func (p *DarwinPlatform) Arm(ctx context.Context) error {
	network, _ := DiscoverPhysicalNetwork()
	config, err := physicalFilter(network)
	if err != nil {
		return err
	}
	return p.filter.Apply(ctx, config)
}

func (p *DarwinPlatform) Verify(ctx context.Context) error { return p.filter.Verify(ctx) }

func (p *DarwinPlatform) CheckTunnel(ctx context.Context) error {
	if p.child == nil || p.resolver == nil || p.deviceName == "" {
		return errors.New("the running TUN session is incomplete")
	}
	select {
	case <-p.child.Done():
		return errors.New("the Xray process has exited")
	default:
	}
	if err := checkUTunRoutes(ctx, p.deviceName, p.resolver.address, p.routes, p.nodeAddress); err != nil {
		return err
	}
	if err := p.checkNodeRoute(ctx); err != nil {
		return err
	}
	output, err := macCommand(ctx, "/usr/sbin/scutil", "--dns")
	if err != nil {
		return err
	}
	if !primaryResolver(output, p.resolver.address) {
		return errors.New("macOS no longer uses the TUN resolver as the primary resolver")
	}
	return nil
}

func (p *DarwinPlatform) checkNodeRoute(ctx context.Context) error {
	iface, err := routeInterface(ctx, p.nodeAddress)
	if err != nil || iface != p.physicalName {
		return errors.New("VMess server route does not use the selected physical interface")
	}
	return nil
}

// Start is serialized by Session and runs only with the guard installed.
// On failure Session calls Stop with a separate, bounded cleanup context.
func (p *DarwinPlatform) Start(ctx context.Context, node Node, generation uint64) error {
	if p.xray == nil {
		return errors.New("TUN 所需的 Xray 不可用或版本不匹配，请运行 AIO 维护工具")
	}
	if p.device != nil || p.deviceName != "" || p.child != nil || p.resolver != nil {
		return errors.New("a previous TUN device still needs cleanup")
	}
	p.stage("识别物理网络")
	network, err := DiscoverPhysicalNetwork()
	if err != nil {
		return &tunnelStartError{"识别物理网络", err}
	}
	rules, err := physicalFilter(network)
	if err != nil {
		return &tunnelStartError{"生成网络保护规则", err}
	}
	if _, err := netip.ParseAddr(node.Host()); err != nil {
		endpoint := BootstrapEndpoint(network, p.resolverUID)
		rules.Resolver = &endpoint
		if err := p.filter.Apply(ctx, rules); err != nil {
			return &tunnelStartError{"安装引导解析规则", err}
		}
	}
	p.stage("解析所选节点")
	addresses, err := ResolveNode(ctx, network, node.Host(), p.resolverUID, p.resolverGID)
	if err != nil {
		return &tunnelStartError{"解析所选节点", err}
	}
	if node.Host() != p.lastHost || !slices.Equal(addresses, p.lastAddrs) {
		p.nextNode = 0
		p.lastHost, p.lastAddrs = node.Host(), addresses
	}
	nodeIP := addresses[p.nextNode]
	p.nextNode = (p.nextNode + 1) % len(addresses)

	tunnel, err := ChooseTunnelAddresses()
	if err != nil {
		return &tunnelStartError{"分配隧道地址", err}
	}
	p.stage("创建 utun 接口")
	name, device, err := OpenUTun()
	if err != nil {
		return &tunnelStartError{"创建 utun 接口", err}
	}
	p.device = device
	p.deviceName = name
	if err := p.journal.recordTunnelResources(name, tunnel.Peer); err != nil {
		return &tunnelStartError{"记录隧道资源", err}
	}
	// The VMess server's egress can have a different address family from
	// this Mac's network. Let Xray use either DNS upstream through the proxy.
	configuration, err := node.XrayConfig(TunnelConfig{
		Interface: name, PhysicalInterface: network.Name, NodeAddress: nodeIP,
		DNSAddress: tunnel.Peer, DNSUpstreams: publicDNSUpstreams,
	})
	if err != nil {
		return &tunnelStartError{"生成 Xray 配置", err}
	}
	p.stage("校验 Xray 配置")
	if err := p.xray.Validate(ctx, configuration); err != nil {
		return &tunnelStartError{"校验 Xray 配置", err}
	}
	p.stage("安装节点出口规则")
	rules.Resolver = nil
	rules.TunnelInterface = name
	rules.Node = &Endpoint{Address: netip.AddrPortFrom(nodeIP, node.Port()), UID: p.xray.identity.Uid}
	if err := p.filter.Apply(ctx, rules); err != nil {
		return &tunnelStartError{"安装节点出口规则", err}
	}
	p.stage("配置双栈路由")
	p.nodeAddress, p.physicalName = nodeIP, network.Name
	if err := configureUTun(ctx, name, tunnel, p.routes, nodeIP, network.LAN...); err != nil {
		return &tunnelStartError{"配置双栈路由", err}
	}
	if err := p.checkNodeRoute(ctx); err != nil {
		return &tunnelStartError{"核验节点物理出口", err}
	}
	p.stage("启动 Xray")
	p.child, err = p.xray.Start(configuration, device, func() { p.onExit(generation) }, p.report)
	if err != nil {
		return &tunnelStartError{"启动 Xray", err}
	}
	p.stage("注册系统 DNS")
	p.resolver, err = InstallResolver(tunnel.Peer)
	if err != nil {
		return &tunnelStartError{"注册系统 DNS", err}
	}
	p.stage("校验隧道 DNS")
	probe, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	if err := p.resolver.Verify(probe, p.probeHost); err != nil {
		select {
		case <-p.child.Done():
			return &tunnelStartError{"Xray 在 DNS 检查期间退出", err}
		default:
		}
		switch {
		case errors.Is(err, errResolverNotPrimary):
			return &tunnelStartError{"系统未选用隧道 DNS", err}
		case errors.Is(err, errResolverNoAnswer):
			return &tunnelStartError{"隧道 DNS 未返回有效应答", err}
		default:
			return &tunnelStartError{"校验系统 DNS", err}
		}
	}
	select {
	case <-p.child.Done():
		return &tunnelStartError{"Xray 在启动期间退出", errors.New("Xray exited during tunnel setup")}
	default:
		return nil
	}
}

func (p *DarwinPlatform) Stop(ctx context.Context) error {
	var cleanupError error
	if p.resolver != nil {
		dnsCleanup, cancel := context.WithTimeout(ctx, 3*time.Second)
		err := p.resolver.Close(dnsCleanup)
		cancel()
		if err == nil {
			p.resolver = nil
		} else {
			cleanupError = err
		}
	}
	if p.child != nil {
		if err := p.child.Stop(ctx); err != nil {
			return errors.Join(cleanupError, err)
		}
		p.child = nil
	}
	if p.device != nil {
		err := p.device.Close()
		p.device = nil
		if err != nil {
			cleanupError = errors.Join(cleanupError, err)
		}
	}
	if p.deviceName != "" {
		interfaces, err := net.Interfaces()
		if err != nil {
			return errors.Join(cleanupError, err)
		}
		for _, iface := range interfaces {
			if iface.Name == p.deviceName {
				return errors.Join(cleanupError, errors.New("macOS still reports the previous TUN interface"))
			}
		}
		p.deviceName = ""
	}
	if cleanupError != nil {
		return cleanupError
	}
	verify, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	return p.journal.VerifyTunnelCleanup(verify)
}

func (p *DarwinPlatform) Release(ctx context.Context) error { return p.filter.Release(ctx) }

// MonitorNetwork reconciles only an existing intent. A missed interval
// triggers a fresh connection even when the interface retained its address,
// which can happen after sleep.
func MonitorNetwork(ctx context.Context, session *Session, onError func(error)) {
	const interval = 5 * time.Second
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	previous, _ := DiscoverPhysicalNetwork()
	previousControls, _ := networkControlInterfaces()
	last := time.Now().Round(0)
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			session.sampleTraffic()
			now := time.Now().Round(0)
			state := session.Status()
			due := state.RetryAt > 0 && now.UnixMilli() >= state.RetryAt
			if !due && !now.Before(last) && now.Sub(last) < interval {
				continue
			}
			current, _ := DiscoverPhysicalNetwork()
			controls, _ := networkControlInterfaces()
			changed := now.Sub(last) > 2*interval || now.Before(last) ||
				!reflect.DeepEqual(previous, current) || !slices.Equal(previousControls, controls)
			previous, previousControls = current, controls
			if state.State != Disabled {
				reconcile, cancel := context.WithTimeout(ctx, 25*time.Second)
				err := session.Reconcile(reconcile, changed)
				cancel()
				if err != nil && onError != nil && ctx.Err() == nil {
					onError(err)
				}
			}
			last = time.Now().Round(0)
		}
	}
}
