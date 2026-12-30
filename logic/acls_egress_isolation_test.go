package logic

import (
	"context"
	"fmt"
	"net"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/gravitl/netmaker/db"
	"github.com/gravitl/netmaker/models"
	"github.com/gravitl/netmaker/schema"
	"github.com/gravitl/netmaker/scope"
	"github.com/stretchr/testify/require"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"gorm.io/datatypes"
)

// isolationNet is a dual-stack network with two internet exits that are also
// gateways. Each gateway serves an internet-only client and an administrator.
//
//	gw-a  .6  internet-a, lan-a (10.77.16.0/24)   inet-a .253, admin-a .254, lan-only .249
//	gw-b  .2  internet-b                          inet-b .252, admin-b .251
//	site  .1  lan-site (10.78.16.0/24)
//	other .3
type isolationNet struct {
	ctx       context.Context
	network   string
	networkID string
	hosts     []schema.Host
	nodes     []models.Node
	byName    map[string]int
	clients   map[string]models.ExtClient
	egress    map[string]string
}

const (
	isolationLanA    = "10.77.16.9"
	isolationLanSite = "10.78.16.9"
	isolationPublic4 = "198.51.100.10"
	isolationPublic6 = "2001:db8:ffff::10"
)

func newIsolationNet(t *testing.T) *isolationNet {
	t.Helper()
	ctx := scopedTestContext(t)
	n := &isolationNet{
		ctx: ctx, network: "iso-" + uuid.NewString()[:8],
		byName: map[string]int{}, clients: map[string]models.ExtClient{}, egress: map[string]string{},
	}
	network := schema.Network{Name: n.network, TenantID: scope.ID(ctx), AddressRange: "100.90.0.0/24", AddressRange6: "fd90::/64"}
	require.NoError(t, network.Create(ctx))
	t.Cleanup(func() { db.FromContext(ctx).Delete(&network) })
	n.networkID = network.ID

	for _, spec := range []struct {
		name string
		ip   int
		gw   bool
	}{{"gw-a", 6, true}, {"gw-b", 2, true}, {"site", 1, false}, {"other", 3, false}} {
		n.addHost(t, spec.name, spec.ip, spec.gw, "")
	}
	n.reload(t)
	require.NotNil(t, n.node("gw-a").NetworkRange.IP, "fixture must carry the mesh range")

	n.addEgress(t, "internet-a", "gw-a", schema.EgressTypeInternet, "*")
	n.addEgress(t, "internet-b", "gw-b", schema.EgressTypeInternet, "*")
	n.addEgress(t, "lan-a", "gw-a", schema.EgressTypeCIDR, "10.77.16.0/24")
	n.addEgress(t, "lan-site", "site", schema.EgressTypeCIDR, "10.78.16.0/24")
	n.addClient(t, "inet-a", "gw-a", 253)
	n.addClient(t, "admin-a", "gw-a", 254)
	n.addClient(t, "lan-only", "gw-a", 249)
	n.addClient(t, "inet-b", "gw-b", 252)
	n.addClient(t, "admin-b", "gw-b", 251)

	all := n.policy("all-nodes", schema.TrafficDirectionBi, "*", "*")
	all.ID, all.Default, all.Enabled = n.network+".all-nodes", true, false
	n.addPolicy(t, all)
	return n
}

func (n *isolationNet) addHost(t *testing.T, name string, ip int, gw bool, owner string) {
	nodeID := uuid.NewString()
	key, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)
	host := schema.Host{ID: uuid.New(), TenantID: scope.ID(n.ctx), Name: name, OS: "linux", Version: "v1.8.5",
		PublicKey: schema.WgKey{Key: key.PublicKey()}, Nodes: []string{nodeID}, OwnerUsername: owner}
	require.NoError(t, host.Create(n.ctx))
	t.Cleanup(func() { require.NoError(t, host.Delete(n.ctx)) })
	node := schema.Node{ID: nodeID, HostID: host.ID.String(), NetworkID: n.networkID, TenantID: scope.ID(n.ctx),
		Address: fmt.Sprintf("100.90.0.%d/24", ip), Address6: fmt.Sprintf("fd90::%d/64", ip),
		Connected: true, IsGateway: gw}
	require.NoError(t, node.Create(n.ctx))
	t.Cleanup(func() { require.NoError(t, node.Delete(n.ctx)) })
	n.byName[name] = len(n.nodes)
	n.hosts = append(n.hosts, host)
	n.nodes = append(n.nodes, models.Node{})
}

func (n *isolationNet) reload(t *testing.T) {
	for i := range n.hosts {
		node, err := GetNodeByID(n.hosts[i].Nodes[0])
		require.NoError(t, err)
		n.nodes[i] = node
	}
}

func (n *isolationNet) node(name string) models.Node { return n.nodes[n.byName[name]] }

func (n *isolationNet) addEgress(t *testing.T, name, router string, kind schema.EgressType, cidr string) {
	e := schema.Egress{ID: uuid.NewString(), TenantID: scope.ID(n.ctx), Name: name, Network: n.network, Type: kind,
		Range: cidr, Nat: true, Mode: schema.DirectNAT, Status: true, Tags: datatypes.JSONMap{},
		Nodes: datatypes.JSONMap{n.node(router).ID.String(): 256}}
	require.NoError(t, e.Create(n.ctx))
	t.Cleanup(func() { require.NoError(t, e.Delete(n.ctx)) })
	n.egress[name] = e.ID
}

func (n *isolationNet) addClient(t *testing.T, name, gw string, ip int) {
	key, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)
	ec := models.ExtClient{ClientID: n.network + "-" + name, Network: n.network, PublicKey: key.PublicKey().String(),
		Address: fmt.Sprintf("100.90.0.%d", ip), Address6: fmt.Sprintf("fd90::%d", ip),
		IngressGatewayID: n.node(gw).ID.String(), Enabled: true}
	require.NoError(t, SaveExtClient(n.ctx, &ec))
	t.Cleanup(func() { require.NoError(t, DeleteExtClient(n.ctx, ec)) })
	n.clients[name] = ec
}

func (n *isolationNet) tag(name string) models.AclPolicyTag {
	if name == "*" {
		return models.AclPolicyTag{ID: schema.NodeTagID, Value: "*"}
	}
	if id, ok := n.egress[name]; ok {
		return models.AclPolicyTag{ID: schema.EgressID, Value: id}
	}
	if ec, ok := n.clients[name]; ok {
		return models.AclPolicyTag{ID: schema.NodeID, Value: ec.ClientID}
	}
	return models.AclPolicyTag{ID: schema.NodeID, Value: n.node(name).ID.String()}
}

func (n *isolationNet) policy(name string, dir models.AllowedTrafficDirection, src string, dsts ...string) models.Acl {
	a := models.Acl{ID: uuid.NewString(), Name: name, NetworkID: schema.NetworkID(n.network), RuleType: schema.DevicePolicy,
		Enabled: true, AllowedDirection: dir, Proto: schema.ALL, ServiceType: models.Any,
		Src: []models.AclPolicyTag{n.tag(src)}}
	for _, dst := range dsts {
		a.Dst = append(a.Dst, n.tag(dst))
	}
	return a
}

func (n *isolationNet) addPolicy(t *testing.T, a models.Acl) {
	require.NoError(t, UpsertAcl(n.ctx, a))
	t.Cleanup(func() { require.NoError(t, DeleteAcl(n.ctx, a)) })
}

func (n *isolationNet) allow(t *testing.T, src string, dsts ...string) {
	n.addPolicy(t, n.policy(src, schema.TrafficDirectionUni, src, dsts...))
}

// production installs the reported policy set: every policy is one-way.
func (n *isolationNet) production(t *testing.T) {
	n.allow(t, "inet-a", "internet-a")
	n.allow(t, "inet-b", "internet-b")
	n.allow(t, "lan-only", "lan-a")
	for _, admin := range []string{"admin-a", "admin-b", "gw-a", "gw-b"} {
		n.allow(t, admin, "*")
	}
}

func (n *isolationNet) update(t *testing.T, name string) models.HostPeerUpdate {
	t.Helper()
	u, err := NewPeerGraph(n.hosts, n.nodes).PeerUpdateForHost(n.ctx, n.network, &n.hosts[n.byName[name]], nil, nil, nil)
	require.NoError(t, err)
	require.False(t, u.FwUpdate.AllowAll)
	return u
}

func (n *isolationNet) addrs(name string) [2]string {
	if ec, ok := n.clients[name]; ok {
		return [2]string{ec.Address, ec.Address6}
	}
	node := n.node(name)
	return [2]string{node.Address.IP.String(), node.Address6.IP.String()}
}

// The matchers follow netclient: rules are IPList x Dst, and an empty
// destination list means any destination.
func netsMatch(nets []net.IPNet, ip net.IP) bool {
	for _, n := range nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func aclRulesMatch(rules map[string]models.AclRule, src, dst string) bool {
	s, d := net.ParseIP(src), net.ParseIP(dst)
	for _, r := range rules {
		srcs, dsts := r.IPList, r.Dst
		if s.To4() == nil {
			srcs, dsts = r.IP6List, r.Dst6
		}
		if r.Allowed && netsMatch(srcs, s) && (len(dsts) == 0 || netsMatch(dsts, d)) {
			return true
		}
	}
	return false
}

func fwRulesMatch(rules []models.FwRule, src, dst string) bool {
	for _, r := range rules {
		if r.Allow && r.SrcIP.Contains(net.ParseIP(src)) && (r.DstIP.IP == nil || r.DstIP.Contains(net.ParseIP(dst))) {
			return true
		}
	}
	return false
}

// aclIn is NETMAKER-ACL-IN: the gateway's INPUT and mesh-to-mesh forwarding.
func aclIn(u models.HostPeerUpdate, src, dst string) bool {
	for _, in := range u.FwUpdate.IngressInfo {
		if fwRulesMatch(in.Rules, src, dst) {
			return true
		}
	}
	return aclRulesMatch(u.FwUpdate.AclRules, src, dst)
}

// aclFwd is NETMAKER-ACL-FWD: traffic leaving the mesh through this host.
func aclFwd(u models.HostPeerUpdate, src, dst string) bool {
	for _, eg := range u.FwUpdate.EgressInfo {
		if aclRulesMatch(eg.EgressFwRules, src, dst) {
			return true
		}
	}
	return false
}

// fwdPairs counts each src>dst pair netclient would install in NETMAKER-ACL-FWD.
func fwdPairs(u models.HostPeerUpdate) map[string]int {
	pairs := map[string]int{}
	for _, eg := range u.FwUpdate.EgressInfo {
		for _, r := range eg.EgressFwRules {
			for _, f := range []struct{ srcs, dsts []net.IPNet }{{r.IPList, r.Dst}, {r.IP6List, r.Dst6}} {
				for _, s := range f.srcs {
					if len(f.dsts) == 0 {
						pairs[s.String()+">any"]++
					}
					for _, d := range f.dsts {
						pairs[s.String()+">"+d.String()]++
					}
				}
			}
		}
	}
	return pairs
}

func requireNoDefaultRouteInAclIn(t *testing.T, u models.HostPeerUpdate) {
	t.Helper()
	check := func(nets ...net.IPNet) {
		for _, n := range nets {
			require.False(t, n.IP != nil && isDefaultRouteIPNet(n), "default route in NETMAKER-ACL-IN")
		}
	}
	for _, in := range u.FwUpdate.IngressInfo {
		for _, r := range in.Rules {
			require.NotNil(t, r.DstIP.IP, "rule without destination in NETMAKER-ACL-IN: %+v", r)
			check(r.SrcIP, r.DstIP)
		}
	}
	for _, r := range u.FwUpdate.AclRules {
		check(r.IPList...)
		check(r.IP6List...)
		check(r.Dst...)
		check(r.Dst6...)
		require.False(t, len(r.IPList) > 0 && len(r.Dst) == 0, "v4 sources without destination: %+v", r)
		require.False(t, len(r.IP6List) > 0 && len(r.Dst6) == 0, "v6 sources without destination: %+v", r)
	}
}

func TestEgressIsolation_InternetOnlyClients(t *testing.T) {
	n := newIsolationNet(t)
	n.production(t)
	public := [2]string{isolationPublic4, isolationPublic6}

	for _, tc := range []struct{ client, gw, otherGw, admin, exit string }{
		{"inet-a", "gw-a", "gw-b", "admin-a", "internet-a"},
		{"inet-b", "gw-b", "gw-a", "admin-b", "internet-b"},
	} {
		t.Run(tc.client, func(t *testing.T) {
			u, other := n.update(t, tc.gw), n.update(t, tc.otherGw)
			requireNoDefaultRouteInAclIn(t, u)
			src := n.addrs(tc.client)
			for fam := range src {
				for _, peer := range []string{"gw-a", "gw-b", "site", "other", "inet-a", "inet-b", "admin-a", "admin-b", "lan-only"} {
					if peer == tc.client {
						continue
					}
					dst := n.addrs(peer)[fam]
					require.False(t, aclIn(u, src[fam], dst), "%s must not reach %s", tc.client, peer)
					require.False(t, aclIn(other, src[fam], dst), "%s must not reach %s via the other gateway", tc.client, peer)
				}
				require.False(t, aclIn(u, src[fam], public[fam]))
				require.True(t, aclFwd(u, src[fam], public[fam]), "internet egress must keep working")
				require.False(t, aclFwd(other, src[fam], public[fam]), "must not exit through the other gateway")
				require.False(t, aclFwd(u, public[fam], src[fam]), "one-way policy must not open the reverse path")
			}
			for _, r := range GetFwRulesOnIngressGateway(n.ctx, n.node(tc.gw)) {
				require.NotEqual(t, src[0]+"/32", r.SrcIP.String(), "no ACL-IN rule may start at %s: %+v", tc.client, r)
				require.NotEqual(t, src[1]+"/128", r.SrcIP.String(), "no ACL-IN rule may start at %s: %+v", tc.client, r)
			}

			pairs := fwdPairs(u)
			require.Equal(t, 1, pairs[src[0]+"/32>0.0.0.0/0"])
			require.Equal(t, 1, pairs[src[1]+"/128>::/0"])
			for pair, count := range pairs {
				require.Equal(t, 1, count, "duplicate forward rule %s", pair)
				require.False(t, strings.HasPrefix(pair, "0.0.0.0/0>") || strings.HasPrefix(pair, "::/0>"), "reverse rule %s", pair)
			}

			// WireGuard peering with the gateway stays.
			prepared := prepareDevicePolicies(n.ctx, ListNetworkAccessDevicePolicies(n.ctx, schema.NetworkID(n.network)))
			require.True(t, extclientAllowed(prepared, n.clients[tc.client], n.node(tc.gw), false))
			found := false
			for _, p := range u.Peers {
				if p.PublicKey.String() != n.clients[tc.client].PublicKey {
					continue
				}
				found = true
				require.False(t, p.Remove)
				require.True(t, netsMatch(p.AllowedIPs, net.ParseIP(src[0])) && netsMatch(p.AllowedIPs, net.ParseIP(src[1])))
			}
			require.True(t, found, "client must stay a WireGuard peer of its gateway")
		})
	}
}

func TestEgressIsolation_AdministratorsKeepAccess(t *testing.T) {
	n := newIsolationNet(t)
	n.production(t)
	updates := map[string]models.HostPeerUpdate{}
	for _, name := range []string{"gw-a", "gw-b", "site", "other"} {
		updates[name] = n.update(t, name)
		requireNoDefaultRouteInAclIn(t, updates[name])
	}
	public := [2]string{isolationPublic4, isolationPublic6}
	for _, tc := range []struct{ admin, gw string }{{"admin-a", "gw-a"}, {"admin-b", "gw-b"}} {
		src := n.addrs(tc.admin)
		for fam := range src {
			for _, dst := range []string{"gw-a", "gw-b", "site", "other"} {
				require.True(t, aclIn(updates[tc.gw], src[fam], n.addrs(dst)[fam]), "%s -> %s at its gateway", tc.admin, dst)
				require.True(t, aclIn(updates[dst], src[fam], n.addrs(dst)[fam]), "%s -> %s at the destination", tc.admin, dst)
			}
			for name, ec := range n.clients {
				if name == tc.admin {
					continue
				}
				require.True(t, aclIn(updates[tc.gw], src[fam], n.addrs(name)[fam]), "%s -> %s", tc.admin, ec.ClientID)
			}
			require.True(t, aclFwd(updates[tc.gw], src[fam], public[fam]), "%s internet egress", tc.admin)
		}
		// lan-site is on a remote node: relayed by the gateway in ACL-IN, then
		// forwarded by the routing node.
		require.True(t, aclIn(updates[tc.gw], src[0], isolationLanSite))
		require.True(t, aclFwd(updates["site"], src[0], isolationLanSite))
		require.True(t, aclFwd(updates["gw-a"], src[0], isolationLanA))
	}
	for _, gw := range []string{"gw-a", "gw-b"} {
		for _, dst := range []string{"gw-a", "gw-b", "site", "other"} {
			if gw != dst {
				require.True(t, aclIn(updates[dst], n.addrs(gw)[0], n.addrs(dst)[0]), "%s -> %s", gw, dst)
			}
		}
	}
	require.True(t, aclFwd(updates["gw-a"], n.addrs("gw-b")[0], isolationPublic4))
}

// A gateway's own LAN address (INPUT) and Docker bridge ranges (DOCKER-USER) are
// checked in ACL-IN even though the gateway routes the egress itself.
func TestEgressIsolation_OwnedCIDRGrantsRangeNotHost(t *testing.T) {
	n := newIsolationNet(t)
	n.production(t)
	n.allow(t, "other", "lan-a", "internet-a")
	gw := n.update(t, "gw-a")
	requireNoDefaultRouteInAclIn(t, gw)

	for _, src := range []string{"lan-only", "other"} {
		addr := n.addrs(src)
		require.True(t, aclIn(gw, addr[0], isolationLanA), src)
		require.True(t, aclFwd(gw, addr[0], isolationLanA), src)
		for fam := range addr {
			require.False(t, aclIn(gw, addr[fam], n.addrs("gw-a")[fam]), "%s must not reach the routing node", src)
			require.False(t, aclIn(gw, addr[fam], n.addrs("admin-a")[fam]), src)
		}
	}
	lanOnly := n.addrs("lan-only")
	require.False(t, aclFwd(gw, lanOnly[0], isolationPublic4), "a CIDR egress is not internet egress")
	require.False(t, aclFwd(gw, lanOnly[1], isolationPublic6), "a v4-only egress must not open v6")
	require.True(t, aclFwd(gw, n.addrs("other")[0], isolationPublic4))

	// Naming the node as well grants its overlay address.
	n.allow(t, "lan-only", "lan-a", "gw-a")
	require.True(t, aclIn(n.update(t, "gw-a"), lanOnly[0], n.addrs("gw-a")[0]))
}

func TestEgressIsolation_RemoteInternetPolicyDoesNotOpenLocalExit(t *testing.T) {
	n := newIsolationNet(t)
	n.allow(t, "lan-only", "internet-b")
	gw := n.update(t, "gw-a")
	requireNoDefaultRouteInAclIn(t, gw)
	src := n.addrs("lan-only")
	require.False(t, aclFwd(gw, src[0], isolationPublic4))
	require.False(t, aclFwd(gw, src[1], isolationPublic6))
	require.False(t, aclIn(gw, src[0], n.addrs("gw-a")[0]))
	require.False(t, aclIn(gw, src[0], n.addrs("gw-b")[0]))
}

func TestGetAclRuleForInetGw_OnlyAuthorizedSources(t *testing.T) {
	n := newIsolationNet(t)
	require.Empty(t, GetAclRuleForInetGw(n.node("gw-a")), "being an internet gateway must not authorize anyone")
	n.production(t)
	rules := GetAclRuleForInetGw(n.node("gw-a"))
	for name, want := range map[string]bool{"inet-a": true, "admin-a": true, "admin-b": true, "gw-b": true,
		"inet-b": false, "lan-only": false, "site": false, "other": false} {
		require.Equal(t, want, aclRulesMatch(rules, n.addrs(name)[0], isolationPublic4), name)
		require.Equal(t, want, aclRulesMatch(rules, n.addrs(name)[1], isolationPublic6), name)
	}
	require.Empty(t, GetAclRuleForInetGw(n.node("other")))
}

func TestEgressIsolation_DefaultDevicePolicyKeepsAccess(t *testing.T) {
	n := newIsolationNet(t)
	all := n.policy("all-nodes", schema.TrafficDirectionBi, "*", "*")
	all.ID, all.Default = n.network+".all-nodes", true
	require.NoError(t, UpsertAcl(n.ctx, all))
	gw := n.update(t, "gw-a")
	requireNoDefaultRouteInAclIn(t, gw)
	src := n.addrs("inet-a")
	for _, dst := range []string{"gw-a", "gw-b", "site", "admin-a"} {
		require.True(t, aclIn(gw, src[0], n.addrs(dst)[0]), dst)
	}
	require.True(t, aclIn(gw, src[0], isolationLanSite))
	require.True(t, aclFwd(gw, src[0], isolationPublic4))
	require.True(t, aclFwd(gw, src[1], isolationPublic6))
}

func TestAclInDstAllowed(t *testing.T) {
	cidr := func(s string) net.IPNet { _, n, err := net.ParseCIDR(s); require.NoError(t, err); return *n }
	node := models.Node{CommonNode: models.CommonNode{
		Address:       net.IPNet{IP: net.ParseIP("100.90.0.6"), Mask: net.CIDRMask(24, 32)},
		Address6:      net.IPNet{IP: net.ParseIP("fd90::6"), Mask: net.CIDRMask(64, 128)},
		NetworkRange:  cidr("100.90.0.0/24"),
		NetworkRange6: cidr("fd90::/64"),
	}}
	for s, want := range map[string]bool{
		"0.0.0.0/0": false, "::/0": false, "0.0.0.0/1": false, "100.64.0.0/10": false, "100.90.0.0/24": false,
		"100.90.0.6/32": false, "fd00::/8": false, "100.90.0.128/25": false, "100.90.0.20/32": false,
		"fd90::/80": false, "fd90::20/128": false,
		"128.0.0.0/1": true, "10.77.16.0/24": true, "10.77.16.9/32": true, "fd91::/64": true,
	} {
		require.Equal(t, want, aclInDstAllowed(node, cidr(s)), s)
	}
	require.False(t, aclInDstAllowed(node, net.IPNet{}))
}

// A relay that is not an egress gateway publishes hairpin rules in both chains.
func TestEgressRuleForAclIn(t *testing.T) {
	cidr := func(s string) net.IPNet { _, n, err := net.ParseCIDR(s); require.NoError(t, err); return *n }
	relay := models.Node{CommonNode: models.CommonNode{NetworkRange: cidr("100.90.0.0/24"), NetworkRange6: cidr("fd90::/64")}}
	client, lan := cidr("100.90.0.20/32"), cidr("10.78.16.0/24")

	rule, ok := egressRuleForAclIn(relay, models.AclRule{IPList: []net.IPNet{client}, IP6List: []net.IPNet{cidr("fd90::20/128")},
		Dst: []net.IPNet{cidr("0.0.0.0/0"), lan}, Dst6: []net.IPNet{cidr("::/0")}})
	require.True(t, ok)
	require.Equal(t, []net.IPNet{lan}, rule.Dst)
	require.Empty(t, rule.IP6List, "v6 sources must not be left without a destination")

	_, ok = egressRuleForAclIn(relay, models.AclRule{IPList: []net.IPNet{client}, Dst: []net.IPNet{cidr("0.0.0.0/0")}})
	require.False(t, ok)
	_, ok = egressRuleForAclIn(relay, models.AclRule{IPList: []net.IPNet{client}, Dst: []net.IPNet{cidr("100.90.0.128/25")}})
	require.False(t, ok, "an egress inside the mesh would open peers")

	reverse := models.AclRule{ID: "p" + relayedEgressFwdSuffix + egressSiteACLReverseSuffix,
		IPList: []net.IPNet{cidr("0.0.0.0/0"), lan, cidr("100.90.0.128/25")}, Dst: []net.IPNet{client},
		IP6List: []net.IPNet{cidr("::/0")}, Dst6: []net.IPNet{cidr("fd90::20/128")}}
	rule, ok = egressRuleForAclIn(relay, reverse)
	require.True(t, ok)
	require.Equal(t, []net.IPNet{lan}, rule.IPList)
	require.Equal(t, []net.IPNet{client}, rule.Dst, "the mesh endpoint of a reverse rule stays")
	require.Empty(t, rule.IP6List)
	require.Empty(t, rule.Dst6)
	reverse.IPList = reverse.IPList[:1]
	_, ok = egressRuleForAclIn(relay, reverse)
	require.False(t, ok, "reverse companion of an internet policy")

	for _, id := range []string{"p" + autoRelayPeerAclSuffix, "p" + autoRelayPeerAclSuffix + egressSiteACLReverseSuffix} {
		rule, ok = egressRuleForAclIn(relay, models.AclRule{ID: id, IPList: []net.IPNet{client}, Dst: []net.IPNet{cidr("100.90.0.30/32")}})
		require.True(t, ok, id)
		require.Len(t, rule.Dst, 1, "auto-relay rules hold mesh endpoints on both sides")
	}
}

func TestEgressIsolation_RelayPublishesOnlySpecificRangesInAclIn(t *testing.T) {
	n := newIsolationNet(t)
	n.addEgress(t, "internet-site", "site", schema.EgressTypeInternet, "*")
	n.allow(t, "gw-b", "lan-site", "internet-site")
	relay := &n.nodes[n.byName["other"]]
	relay.IsRelay, relay.RelayedNodes = true, []string{n.node("site").ID.String()}
	u := n.update(t, "other")
	requireNoDefaultRouteInAclIn(t, u)
	src := n.addrs("gw-b")
	require.True(t, aclIn(u, src[0], isolationLanSite))
	for _, dst := range []string{"other", "gw-a", "admin-a"} {
		require.False(t, aclIn(u, src[0], n.addrs(dst)[0]), dst)
	}
	require.False(t, aclIn(u, src[0], isolationPublic4))
	require.False(t, aclFwd(u, src[0], isolationPublic4), "a relay is not the exit")
}

// requireNoDefaultRouteSource checks every published rule: netclient guards
// default-route destinations, not sources.
func requireNoDefaultRouteSource(t *testing.T, u models.HostPeerUpdate) {
	t.Helper()
	check := func(id string, r models.AclRule) {
		for _, src := range append(append([]net.IPNet{}, r.IPList...), r.IP6List...) {
			require.False(t, isDefaultRouteIPNet(src), "default route as source in %s", id)
		}
		require.False(t, len(r.IPList) > 0 && len(r.Dst) == 0, "v4 sources without destination in %s", id)
		require.False(t, len(r.IP6List) > 0 && len(r.Dst6) == 0, "v6 sources without destination in %s", id)
	}
	for id, r := range u.FwUpdate.AclRules {
		check(id, r)
	}
	for _, eg := range u.FwUpdate.EgressInfo {
		for id, r := range eg.EgressFwRules {
			check(id, r)
		}
	}
}

func TestEgressIsolation_BiInternetPolicyHasNoReverseDefaultRoute(t *testing.T) {
	n := newIsolationNet(t)
	n.addEgress(t, "lan6-a", "gw-a", schema.EgressTypeCIDR, "fd77::/64")
	n.addEgress(t, "internet-site", "site", schema.EgressTypeInternet, "*")
	bi := func(src string, dsts ...string) models.Acl {
		p := n.policy(src, schema.TrafficDirectionBi, src, dsts...)
		n.addPolicy(t, p)
		return p
	}
	internetOnly := bi("inet-a", "internet-a")
	bi("lan-only", "internet-a", "lan-a")
	bi("other", "internet-a", "lan-a", "lan6-a")
	bi("admin-a", "internet-b", "lan-site")
	bi("gw-b", "internet-site", "lan-site")
	relay := &n.nodes[n.byName["other"]]
	relay.IsRelay, relay.RelayedNodes = true, []string{n.node("site").ID.String()}

	gw, hop := n.update(t, "gw-a"), n.update(t, "other")
	for _, u := range []models.HostPeerUpdate{gw, hop, n.update(t, "gw-b"), n.update(t, "site")} {
		requireNoDefaultRouteInAclIn(t, u)
		requireNoDefaultRouteSource(t, u)
	}
	require.NotContains(t, gw.FwUpdate.EgressInfo[n.node("gw-a").ID.String()].EgressFwRules, internetOnly.ID+egressSiteACLReverseSuffix)

	public := [2]string{isolationPublic4, isolationPublic6}
	for _, src := range []string{"inet-a", "lan-only", "other"} {
		for fam, addr := range n.addrs(src) {
			require.True(t, aclFwd(gw, addr, public[fam]), src)
			require.False(t, aclFwd(gw, public[fam], addr), "the internet must not reach %s", src)
		}
	}
	require.False(t, aclFwd(gw, isolationLanA, n.addrs("inet-a")[0]))
	require.True(t, aclFwd(gw, isolationLanA, n.addrs("lan-only")[0]), "a specific range keeps its reverse direction")
	require.True(t, aclFwd(gw, isolationLanA, n.addrs("other")[0]))
	require.True(t, aclFwd(gw, "fd77::9", n.addrs("other")[1]))
	require.False(t, aclFwd(gw, "fd77::9", n.addrs("lan-only")[1]))

	// Remote ranges at the client's gateway, and hairpinned ranges at a relay.
	require.True(t, aclFwd(gw, isolationLanSite, n.addrs("admin-a")[0]))
	require.True(t, aclIn(hop, n.addrs("gw-b")[0], isolationLanSite))
	require.True(t, aclIn(hop, isolationLanSite, n.addrs("gw-b")[0]), "the mesh endpoint of a reverse rule stays")
	require.False(t, aclIn(hop, isolationPublic4, n.addrs("gw-b")[0]))
}

func (n *isolationNet) addUser(t *testing.T, name string) string {
	user := &schema.User{Username: n.network + "-" + name}
	require.NoError(t, user.Create(n.ctx))
	t.Cleanup(func() { db.FromContext(n.ctx).Delete(user) })
	member := &schema.TenantMembership{UserID: user.ID, TenantID: scope.ID(n.ctx), RoleID: schema.PlatformUser}
	require.NoError(t, member.Create(n.ctx))
	t.Cleanup(func() { db.FromContext(n.ctx).Delete(member) })
	return user.Username
}

// addUserSources gives a user a remote access client on gw-a and a host-backed
// device. They follow separate code paths and must end up with the same access.
func (n *isolationNet) addUserSources(t *testing.T, user string, ip int) (sources map[string]string) {
	owner := n.addUser(t, user)
	rac, device := user+"-rac", user+"-device"
	key, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)
	ec := models.ExtClient{ClientID: n.network + "-" + rac, Network: n.network, PublicKey: key.PublicKey().String(),
		Address: fmt.Sprintf("100.90.0.%d", ip), Address6: fmt.Sprintf("fd90::%d", ip), OwnerID: owner,
		RemoteAccessClientID: rac, IngressGatewayID: n.node("gw-a").ID.String(), Enabled: true}
	require.NoError(t, SaveExtClient(n.ctx, &ec))
	t.Cleanup(func() { require.NoError(t, DeleteExtClient(n.ctx, ec)) })
	n.clients[rac] = ec
	n.addHost(t, device, ip+1, false, owner)
	n.reload(t)
	return map[string]string{"rac": rac, "device": device}
}

func (n *isolationNet) allowUser(t *testing.T, user string, dir models.AllowedTrafficDirection, dsts ...string) models.Acl {
	p := n.policy(user, dir, "*", dsts...)
	p.RuleType = schema.UserPolicy
	p.Src = []models.AclPolicyTag{{ID: schema.UserAclID, Value: n.network + "-" + user}}
	n.addPolicy(t, p)
	return p
}

func TestEgressIsolation_UserPolicies(t *testing.T) {
	n := newIsolationNet(t)
	n.addEgress(t, "lan-mesh", "site", schema.EgressTypeCIDR, "100.90.0.128/25")
	users := map[string]map[string]string{}
	for i, user := range []string{"inet", "lan", "remote", "host", "both"} {
		users[user] = n.addUserSources(t, user, 20+2*i)
	}
	n.allowUser(t, "inet", schema.TrafficDirectionBi, "internet-a")
	n.allowUser(t, "lan", schema.TrafficDirectionUni, "lan-a")
	n.allowUser(t, "remote", schema.TrafficDirectionBi, "lan-site", "internet-b", "lan-mesh")
	n.allowUser(t, "host", schema.TrafficDirectionUni, "gw-a")
	n.allowUser(t, "both", schema.TrafficDirectionUni, "gw-a", "internet-a", "lan-a")

	updates := map[string]models.HostPeerUpdate{}
	for _, name := range []string{"gw-a", "gw-b", "site", "other"} {
		updates[name] = n.update(t, name)
		requireNoDefaultRouteInAclIn(t, updates[name])
		requireNoDefaultRouteSource(t, updates[name])
	}
	gw := updates["gw-a"]
	public := [2]string{isolationPublic4, isolationPublic6}
	for user, want := range map[string]struct{ gw, internet, lanA, lanSite bool }{
		"inet":   {internet: true},
		"lan":    {lanA: true},
		"remote": {lanSite: true},
		"host":   {gw: true},
		"both":   {gw: true, internet: true, lanA: true},
	} {
		for kind, source := range users[user] {
			t.Run(user+"/"+kind, func(t *testing.T) {
				addr := n.addrs(source)
				for fam := range addr {
					require.Equal(t, want.gw, aclIn(gw, addr[fam], n.addrs("gw-a")[fam]), "gateway overlay")
					for _, peer := range []string{"gw-b", "site", "other", "inet-a", "admin-a", "inet-b"} {
						for at, u := range updates {
							require.False(t, aclIn(u, addr[fam], n.addrs(peer)[fam]), "%s at %s", peer, at)
						}
					}
					require.False(t, aclIn(gw, addr[fam], public[fam]))
					require.Equal(t, want.internet, aclFwd(gw, addr[fam], public[fam]), "internet, family %d", fam)
					require.False(t, aclFwd(gw, public[fam], addr[fam]))
				}
				require.Equal(t, want.lanA, aclIn(gw, addr[0], isolationLanA))
				require.Equal(t, want.lanA || want.internet, aclFwd(gw, addr[0], isolationLanA))
				require.Equal(t, want.lanSite, aclIn(gw, addr[0], isolationLanSite))
				require.Equal(t, want.lanSite, aclFwd(updates["site"], addr[0], isolationLanSite))
			})
		}
	}

	// The routing node stays a WireGuard peer.
	ok, _ := IsUserAllowedToCommunicate(n.ctx, n.network+"-inet", n.node("gw-a"))
	require.True(t, ok)
}

func TestEgressIsolation_AllResourcesUserPolicies(t *testing.T) {
	for name, src := range map[string]string{"named user": "", "all users": "*"} {
		t.Run(name, func(t *testing.T) {
			n := newIsolationNet(t)
			sources := n.addUserSources(t, "root", 20)
			policy := n.policy("root", schema.TrafficDirectionUni, "*", "*")
			policy.RuleType = schema.UserPolicy
			policy.Src = []models.AclPolicyTag{{ID: schema.UserAclID, Value: n.network + "-root"}}
			if src == "*" {
				policy.ID, policy.Default = n.network+".all-users", true
				policy.Src[0].Value = "*"
			}
			n.addPolicy(t, policy)
			gw, site := n.update(t, "gw-a"), n.update(t, "site")
			for kind, source := range sources {
				for fam, addr := range n.addrs(source) {
					for _, peer := range []string{"gw-a", "gw-b", "site", "other", "inet-a"} {
						require.True(t, aclIn(gw, addr, n.addrs(peer)[fam]), "%s -> %s", kind, peer)
					}
					require.True(t, aclIn(site, addr, n.addrs("site")[fam]), kind)
					require.True(t, aclFwd(gw, addr, [2]string{isolationPublic4, isolationPublic6}[fam]), kind)
				}
				require.True(t, aclFwd(gw, n.addrs(source)[0], isolationLanA), kind)
				require.True(t, aclIn(gw, n.addrs(source)[0], isolationLanSite), kind)
				require.True(t, aclFwd(site, n.addrs(source)[0], isolationLanSite), kind)
			}
			rule, ok := gw.FwUpdate.EgressInfo[n.node("gw-a").ID.String()].EgressFwRules[policy.ID]
			require.True(t, ok)
			require.Equal(t, src == "*", len(rule.Dst) == 0 && len(rule.Dst6) == 0, "only All Users leaves the destination empty")
		})
	}
}

// A policy whose egress has no usable range must not become an allow-all.
func TestEgressIsolation_UserPolicyWithoutDestinationIsDropped(t *testing.T) {
	n := newIsolationNet(t)
	n.addEgress(t, "domain-a", "gw-a", schema.EgressTypeDomain, "")
	sources := n.addUserSources(t, "dom", 20)
	policy := n.allowUser(t, "dom", schema.TrafficDirectionBi, "domain-a")
	gw := n.update(t, "gw-a")
	for id := range gw.FwUpdate.EgressInfo[n.node("gw-a").ID.String()].EgressFwRules {
		require.False(t, strings.HasPrefix(id, policy.ID), id)
	}
	for kind, source := range sources {
		addr := n.addrs(source)
		require.False(t, aclFwd(gw, addr[0], isolationPublic4), kind)
		require.False(t, aclFwd(gw, addr[1], isolationPublic6), kind)
		require.False(t, aclIn(gw, addr[0], n.addrs("gw-a")[0]), kind)
	}
}

// On a relay the policy's overlay destinations and its hairpinned egress ranges
// come from two producers that use the same rule ID.
func TestEgressIsolation_RelayKeepsUserDeviceOverlayAndEgress(t *testing.T) {
	n := newIsolationNet(t)
	sources := n.addUserSources(t, "eve", 20)
	n.allowUser(t, "eve", schema.TrafficDirectionUni, "other", "lan-site")
	relay := &n.nodes[n.byName["other"]]
	relay.IsRelay, relay.RelayedNodes = true, []string{n.node("site").ID.String()}
	u := n.update(t, "other")
	addr := n.addrs(sources["device"])
	require.True(t, aclIn(u, addr[0], n.addrs("other")[0]))
	require.True(t, aclIn(u, addr[1], n.addrs("other")[1]))
	require.True(t, aclIn(u, addr[0], isolationLanSite))
	require.False(t, aclIn(u, addr[0], n.addrs("site")[0]))
}

func TestEgressIsolation_IngressRelayFollowsPolicies(t *testing.T) {
	for _, mode := range []string{"relay", "auto-relay"} {
		t.Run(mode, func(t *testing.T) {
			n := newIsolationNet(t)
			setup := func() {
				if mode == "relay" {
					n.nodes[n.byName["gw-a"]].RelayedNodes = []string{n.node("site").ID.String()}
					return
				}
				gwID, siteID := n.node("gw-a").ID.String(), n.node("site").ID.String()
				require.NoError(t, (&schema.Node{ID: gwID, IsAutoRelay: "yes"}).Update(n.ctx))
				require.NoError(t, (&schema.Node{ID: siteID,
					AutoRelayedPeers: datatypes.NewJSONType(map[string]string{n.node("other").ID.String(): gwID})}).Update(n.ctx))
				n.reload(t)
				require.True(t, n.node("gw-a").IsAutoRelay)
				require.Len(t, n.node("site").AutoRelayedPeers, 1)
			}
			setup()
			n.production(t)
			sources := n.addUserSources(t, "bob", 20)
			setup()
			n.allowUser(t, "bob", schema.TrafficDirectionUni, "site")
			u := n.update(t, "gw-a")
			for fam, site := range n.addrs("site") {
				for _, src := range []string{"inet-a", "lan-only", "inet-b", "other"} {
					require.False(t, aclIn(u, n.addrs(src)[fam], site), "%s must not reach the relayed node", src)
					require.False(t, aclIn(u, site, n.addrs(src)[fam]), "the relayed node must not reach %s", src)
				}
				for _, src := range []string{"admin-a", "admin-b", "gw-b", sources["rac"], sources["device"]} {
					require.True(t, aclIn(u, n.addrs(src)[fam], site), "%s must reach the relayed node", src)
				}
				require.False(t, aclIn(u, site, n.addrs("gw-b")[fam]), "one-way policy")
			}

			n.allow(t, "site", "inet-b")
			n.addPolicy(t, n.policy("peers", schema.TrafficDirectionBi, "other", "site"))
			u = n.update(t, "gw-a")
			for fam, site := range n.addrs("site") {
				require.True(t, aclIn(u, n.addrs("other")[fam], site))
				require.True(t, aclIn(u, site, n.addrs("other")[fam]))
				require.True(t, aclIn(u, site, n.addrs("inet-b")[fam]), "the relayed node as a source")
				require.False(t, aclIn(u, n.addrs("inet-b")[fam], site))
			}
			for _, in := range u.FwUpdate.IngressInfo {
				for _, r := range in.Rules {
					ones, _ := r.SrcIP.Mask.Size()
					require.GreaterOrEqual(t, ones, 32, "mesh range as a source: %+v", r)
				}
			}

			// All Nodes still opens the mesh to the relayed node.
			all := n.policy("all-nodes", schema.TrafficDirectionBi, "*", "*")
			all.ID, all.Default = n.network+".all-nodes", true
			require.NoError(t, UpsertAcl(n.ctx, all))
			u = n.update(t, "gw-a")
			require.True(t, aclIn(u, n.addrs("inet-a")[0], n.addrs("site")[0]))
			require.True(t, aclIn(u, n.addrs("site")[0], n.addrs("inet-b")[0]))
		})
	}
}

// Selected public IPs replace the default route of the exit the policy names, and
// belong to that exit only, not to the gateway the client is attached to.
func TestEgressIsolation_InternetSelectedIPs(t *testing.T) {
	n := newIsolationNet(t)
	sources := n.addUserSources(t, "pick", 20)
	policy := n.allowUser(t, "pick", schema.TrafficDirectionUni, "internet-b")
	for _, ip := range []string{isolationPublic4 + "/32", isolationPublic6 + "/128"} {
		policy.Dst = append(policy.Dst, models.AclPolicyTag{ID: schema.NetmakerIPAclID, Value: ip})
	}
	require.NoError(t, UpsertAcl(n.ctx, policy))
	local, exit := n.update(t, "gw-a"), n.update(t, "gw-b")
	selected := [2]string{isolationPublic4, isolationPublic6}
	unselected := [2]string{"198.51.100.11", "2001:db8:ffff::11"}
	for kind, source := range sources {
		for fam, addr := range n.addrs(source) {
			require.True(t, aclFwd(exit, addr, selected[fam]), "%s family %d", kind, fam)
			require.False(t, aclFwd(exit, addr, unselected[fam]), "%s must not reach an unselected address", kind)
			for _, dst := range []string{selected[fam], unselected[fam]} {
				require.False(t, aclFwd(local, addr, dst), kind)
				require.False(t, aclIn(local, addr, dst), kind)
				require.False(t, aclIn(exit, addr, dst), "%s: internet egress is not for NETMAKER-ACL-IN", kind)
			}
		}
	}
}

// One selection covers every egress in the policy. A routing node may only allow
// the part inside its own range, and the exit only what no other egress claims.
func TestEgressIsolation_SelectedIPsStayInTheirEgress(t *testing.T) {
	const publicLan4, publicLan6 = "203.0.113.9", "2001:db8:aaaa::9"
	n := newIsolationNet(t)
	n.addEgress(t, "public-lan", "site", schema.EgressTypeCIDR, "203.0.113.0/24")
	n.addEgress(t, "public-lan6", "site", schema.EgressTypeCIDR, "2001:db8:aaaa::/64")
	sources := n.addUserSources(t, "pick", 20)
	policy := n.allowUser(t, "pick", schema.TrafficDirectionUni, "internet-b", "lan-a", "lan-site", "public-lan", "public-lan6")
	notForExit := [2][]string{
		{isolationLanSite, publicLan4, "10.99.0.1", "127.0.0.1", "169.254.169.254", n.addrs("gw-b")[0], n.addrs("admin-b")[0]},
		{publicLan6, "fd77::1", "::1", "fe80::1", n.addrs("gw-b")[1], n.addrs("admin-b")[1]},
	}
	for _, ip := range append(append([]string{isolationPublic4, isolationPublic6}, notForExit[0]...), notForExit[1]...) {
		policy.Dst = append(policy.Dst, models.AclPolicyTag{ID: schema.NetmakerIPAclID, Value: ip})
	}
	require.NoError(t, UpsertAcl(n.ctx, policy))
	relay := &n.nodes[n.byName["other"]]
	relay.IsRelay, relay.RelayedNodes = true, []string{n.node("site").ID.String()}
	gwA, exit, site, hop := n.update(t, "gw-a"), n.update(t, "gw-b"), n.update(t, "site"), n.update(t, "other")
	public := [2]string{isolationPublic4, isolationPublic6}
	for kind, source := range sources {
		addr := n.addrs(source)
		for fam := range addr {
			require.True(t, aclFwd(exit, addr[fam], public[fam]), "%s family %d", kind, fam)
			for _, dst := range notForExit[fam] {
				require.False(t, aclFwd(exit, addr[fam], dst), "%s: the exit must not carry %s", kind, dst)
			}
			for name, u := range map[string]models.HostPeerUpdate{"gw-a": gwA, "site": site, "other": hop} {
				require.False(t, aclFwd(u, addr[fam], public[fam]), "%s: %s is not the exit", kind, name)
				require.False(t, aclIn(u, addr[fam], public[fam]), "%s at %s", kind, name)
			}
		}
		require.True(t, aclFwd(site, addr[0], isolationLanSite), kind)
		require.True(t, aclFwd(site, addr[0], publicLan4), kind)
		require.True(t, aclFwd(site, addr[1], publicLan6), kind)
		require.False(t, aclFwd(site, addr[0], "10.78.16.10"), "%s: unselected address", kind)
		require.False(t, aclFwd(gwA, addr[0], isolationLanA), "%s: nothing selected in lan-a", kind)
	}
	require.True(t, aclIn(hop, n.addrs(sources["device"])[0], isolationLanSite), "hairpinned selection")
	require.True(t, aclIn(gwA, n.addrs(sources["rac"])[0], isolationLanSite), "the client's gateway relays to the site")
	require.True(t, aclFwd(gwA, n.addrs(sources["rac"])[0], isolationLanSite))
}

// A selected range may equal the range of an egress the policy does not name. It
// stays a selection of the internet egress and grants nothing on the other one.
func TestEgressIsolation_SelectedRangeIsNotAnEgressReference(t *testing.T) {
	n := newIsolationNet(t)
	ranges := [2]string{"203.0.113.0/24", "2001:db8:aaaa::/64"}
	n.addEgress(t, "unnamed4", "site", schema.EgressTypeCIDR, ranges[0])
	n.addEgress(t, "unnamed6", "site", schema.EgressTypeCIDR, ranges[1])
	sources := n.addUserSources(t, "pick", 20)
	policy := n.allowUser(t, "pick", schema.TrafficDirectionUni, "internet-b")
	for _, r := range ranges {
		policy.Dst = append(policy.Dst, models.AclPolicyTag{ID: schema.NetmakerIPAclID, Value: r})
	}
	require.NoError(t, UpsertAcl(n.ctx, policy))
	relay := &n.nodes[n.byName["other"]]
	relay.IsRelay, relay.RelayedNodes = true, []string{n.node("site").ID.String()}
	exit := n.update(t, "gw-b")
	for kind, source := range sources {
		for fam, dst := range [2]string{"203.0.113.9", "2001:db8:aaaa::9"} {
			addr := n.addrs(source)[fam]
			require.True(t, aclFwd(exit, addr, dst), "%s family %d: a public selection of the internet egress", kind, fam)
			for _, name := range []string{"site", "other", "gw-a"} {
				u := n.update(t, name)
				require.False(t, aclFwd(u, addr, dst), "%s: egress not named by the policy, at %s", kind, name)
				require.False(t, aclIn(u, addr, dst), "%s: egress not named by the policy, at %s", kind, name)
			}
		}
	}
	e := schema.Egress{ID: "e", Range: ranges[0]}
	require.False(t, egressMatchesPolicyDst(e, policy.Dst))
	require.True(t, egressMatchesPolicyDst(e, []models.AclPolicyTag{{ID: schema.EgressID, Value: "e"}}))
	require.True(t, egressMatchesPolicyDst(e, []models.AclPolicyTag{{ID: schema.NodeTagID, Value: "*"}}))
}

func TestSelectedIPsForInternet(t *testing.T) {
	_, mesh4, err := net.ParseCIDR("192.0.2.0/24")
	require.NoError(t, err)
	_, mesh6, err := net.ParseCIDR("2001:db8:bbbb::/64")
	require.NoError(t, err)
	node := &models.Node{CommonNode: models.CommonNode{NetworkRange: *mesh4, NetworkRange6: *mesh6}}
	egs := []schema.Egress{
		{ID: "inet", Status: true, Type: schema.EgressTypeInternet, Range: "*"},
		{ID: "off", Range: "203.0.113.128/25"},
		{ID: "unnamed", Status: true, Range: "198.51.100.0/24"},
	}
	for ip, want := range map[string]bool{
		"8.8.8.8": true, "1.1.1.0/24": true, "198.51.100.10": true, "203.0.113.9": true, "2606:4700::1111": true, "2606:4700::/32": true,
		"0.1.2.3": false, "10.1.2.3": false, "100.64.0.1": false, "127.0.0.1": false, "169.254.1.1": false,
		"172.16.0.1": false, "192.168.1.1": false, "224.0.0.1": false, "255.255.255.255": false,
		"::": false, "::1": false, "::ffff:10.1.2.3": false, "::fffe:0:0/95": false, "64:ff9b::a01:203": false,
		"100::1": false, "fd00::1": false, "fe80::1": false, "ff02::1": false,
		"192.0.2.7": false, "2001:db8:bbbb::7": false, // the mesh, though not a reserved range
		"203.0.113.200": false, "203.0.113.0/24": false, // another egress, whole or in part
		"0.0.0.0/0": false, "::/0": false, "8.0.0.0/6": false,
	} {
		policy := models.Acl{Dst: []models.AclPolicyTag{{ID: schema.EgressID, Value: "inet"}, {ID: schema.EgressID, Value: "off"},
			{ID: schema.NetmakerIPAclID, Value: ip}}}
		in4, in6 := selectedIPsForInternet(node, policy, egs)
		require.Equal(t, want, len(in4)+len(in6) == 1, ip)
	}
}

func TestIntersectIPNets(t *testing.T) {
	cidrs := func(in ...string) (out []net.IPNet) {
		for _, s := range in {
			_, c, err := net.ParseCIDR(s)
			require.NoError(t, err)
			out = append(out, *c)
		}
		return
	}
	require.Equal(t, cidrs("10.1.2.3/32", "10.1.2.0/24"),
		intersectIPNets(cidrs("10.1.2.3/32", "10.1.0.0/16", "10.9.0.1/32"), cidrs("10.1.2.0/24")))
	require.Empty(t, intersectIPNets(cidrs("10.1.2.3/32"), nil))
}
