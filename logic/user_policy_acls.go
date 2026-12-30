package logic

import (
	"context"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"

	"github.com/gravitl/netmaker/models"
	"github.com/gravitl/netmaker/schema"
)

func init() {
	IsUserAllowedToCommunicate = isUserAllowedToCommunicate
	RemoveUserFromAclPolicy = removeUserFromAclPolicy
	GetFwRulesForUserNodesOnGw = getFwRulesForUserNodesOnGw
	GetUserAclRulesForNode = getUserAclRulesForNode
	GetEgressUserRulesForNode = getEgressUserRulesForNode
}

// Default group IDs; must match the slugs created in pro/logic/user_mgmt.go.
var (
	globalNetworksAdminGroupID = schema.UserGroupID(fmt.Sprintf("global-%s-grp", schema.NetworkAdmin))
	globalNetworksUserGroupID  = schema.UserGroupID(fmt.Sprintf("global-%s-grp", schema.NetworkUser))
)

func defaultNetworkGroupID(netID schema.NetworkID, role schema.UserRoleID) schema.UserGroupID {
	return schema.UserGroupID(fmt.Sprintf("%s-%s-grp", netID, role))
}

// userGroupsForNetwork includes members of the global admin and user groups in
// the network's default groups, matching listNetworkAccessPoliciesOfUser.
// GetUserGrpMap is empty on CE and populated by Pro.
func userGroupsForNetwork(ctx context.Context, netID schema.NetworkID) map[schema.UserGroupID]map[string]struct{} {
	grp := GetUserGrpMap(ctx)
	copyGroupMembers(grp, globalNetworksAdminGroupID, defaultNetworkGroupID(netID, schema.NetworkAdmin))
	copyGroupMembers(grp, globalNetworksUserGroupID, defaultNetworkGroupID(netID, schema.NetworkUser))
	return grp
}

func copyGroupMembers(grp map[schema.UserGroupID]map[string]struct{}, from, to schema.UserGroupID) {
	src, ok := grp[from]
	if !ok || from == to {
		return
	}
	dst := grp[to]
	if dst == nil {
		dst = make(map[string]struct{})
	}
	for userName := range src {
		dst[userName] = struct{}{}
	}
	grp[to] = dst
}

func getFwRulesForUserNodesOnGw(ctx context.Context, node models.Node, nodes []models.Node) (rules []models.FwRule) {
	defaultUserPolicy, _ := GetDefaultPolicy(ctx, schema.NetworkID(node.Network), schema.UserPolicy)
	userNodes := GetStaticUserNodesByNetwork(ctx, schema.NetworkID(node.Network))
	var egs []schema.Egress
	if !defaultUserPolicy.Enabled && len(userNodes) > 0 {
		egs, _ = (&schema.Egress{Network: node.Network}).ListByNetwork(ctx)
	}
	for _, userNodeI := range userNodes {
		if !userNodeI.StaticNode.Enabled {
			continue
		}
		if defaultUserPolicy.Enabled {
			if userNodeI.StaticNode.Address != "" {
				rules = append(rules, models.FwRule{
					SrcIP:           userNodeI.StaticNode.AddressIPNet4(),
					DstIP:           net.IPNet{},
					AllowedProtocol: schema.ALL,
					AllowedPorts:    []string{},
					Allow:           true,
				})
			}
			if userNodeI.StaticNode.Address6 != "" {
				rules = append(rules, models.FwRule{
					SrcIP:           userNodeI.StaticNode.AddressIPNet6(),
					DstIP:           net.IPNet{},
					AllowedProtocol: schema.ALL,
					AllowedPorts:    []string{},
					Allow:           true,
				})
			}
			continue
		}
		egressPolicies := make(map[string]models.Acl)
		for _, peer := range nodes {
			if peer.IsUserNode || IsUserOwnedDevice(&peer) {
				continue
			}

			if ok, allowedPolicies := IsUserAllowedToCommunicate(ctx, userNodeI.StaticNode.OwnerID, peer); ok {
				if peer.IsStatic {
					peer = models.ConvertToStaticNode(peer.StaticNode)
				}
				for _, policy := range allowedPolicies {
					egressPolicies[policy.ID] = policy
					if !policyGrantsNode(policy, peer) {
						continue
					}
					if userNodeI.StaticNode.Address != "" && peer.Address.IP != nil {
						rules = append(rules, models.FwRule{
							SrcIP: userNodeI.StaticNode.AddressIPNet4(),
							DstIP: net.IPNet{
								IP:   peer.Address.IP,
								Mask: net.CIDRMask(32, 32),
							},
							AllowedProtocol: policy.Proto,
							AllowedPorts:    policy.Port,
							Allow:           true,
						})
					}
					if userNodeI.StaticNode.Address6 != "" && peer.Address6.IP != nil {
						rules = append(rules, models.FwRule{
							SrcIP: userNodeI.StaticNode.AddressIPNet6(),
							DstIP: net.IPNet{
								IP:   peer.Address6.IP,
								Mask: net.CIDRMask(128, 128),
							},
							AllowedProtocol: policy.Proto,
							AllowedPorts:    policy.Port,
							Allow:           true,
						})
					}

					// Static extclients may advertise ExtraAllowedIPs (egress ranges).
					// AllowedIPs on the user client already include them via
					// GetEgressRangesOnNetwork; without matching forward rules here the
					// ingress gateway drops user -> ExtraAllowedIP traffic even when the
					// user policy grants access to that extclient (device policies already
					// emit these via GetFwRulesForNodeAndPeerOnGw).
					if len(peer.StaticNode.ExtraAllowedIPs) > 0 {
						for _, additionalAllowedIPNet := range peer.StaticNode.ExtraAllowedIPs {
							_, ipNet, err := net.ParseCIDR(additionalAllowedIPNet)
							if err != nil {
								continue
							}
							if ipNet.IP.To4() != nil {
								if userNodeI.StaticNode.Address != "" {
									rules = append(rules, models.FwRule{
										SrcIP:           userNodeI.StaticNode.AddressIPNet4(),
										DstIP:           *ipNet,
										AllowedProtocol: policy.Proto,
										AllowedPorts:    policy.Port,
										Allow:           true,
									})
								}
							} else if userNodeI.StaticNode.Address6 != "" {
								rules = append(rules, models.FwRule{
									SrcIP:           userNodeI.StaticNode.AddressIPNet6(),
									DstIP:           *ipNet,
									AllowedProtocol: policy.Proto,
									AllowedPorts:    policy.Port,
									Allow:           true,
								})
							}
						}
					}
				}
			}
		}
		for _, policy := range egressPolicies {
			var dst4, dst6 []net.IPNet
			if _, all := ConvAclTagToValueMap(policy.Dst)["*"]; all {
				// All resources: no destination, so any.
				dst4, dst6 = []net.IPNet{{}}, []net.IPNet{{}}
			} else {
				dst4, dst6 = userPolicyEgressDsts(&node, policy, withoutInternetEgresses(egs), true)
				dst4 = UniqueIPNetList(filterAclInDsts(node, dst4))
				dst6 = UniqueIPNetList(filterAclInDsts(node, dst6))
			}
			if userNodeI.StaticNode.Address != "" {
				for _, cidr := range dst4 {
					rules = append(rules, userDeviceFwRule(userNodeI.StaticNode.AddressIPNet4(), cidr, policy))
				}
			}
			if userNodeI.StaticNode.Address6 != "" {
				for _, cidr := range dst6 {
					rules = append(rules, userDeviceFwRule(userNodeI.StaticNode.AddressIPNet6(), cidr, policy))
				}
			}
		}
	}
	return
}

// policyGrantsNode reports whether a policy's destination names peer itself, by
// ID, tag or all resources. IsUserAllowedToCommunicate also returns policies that
// only name an egress peer routes, or an extclient attached to it. Those need
// WireGuard peering with peer, but do not grant access to its overlay address.
func policyGrantsNode(policy models.Acl, peer models.Node) bool {
	dst := ConvAclTagToValueMap(policy.Dst)
	if _, ok := dst["*"]; ok {
		return true
	}
	id := peer.ID.String()
	if peer.IsStatic {
		peer = models.ConvertToStaticNode(peer.StaticNode)
		id = peer.StaticNode.ClientID
	}
	if _, ok := dst[id]; ok {
		return true
	}
	if peer.IsGw || peer.IsIngressGateway {
		if _, ok := dst[fmt.Sprintf("%s.%s", peer.Network, models.GwTagName)]; ok {
			return true
		}
	}
	if peer.Mutex != nil {
		peer.Mutex.Lock()
		defer peer.Mutex.Unlock()
	}
	for tag := range peer.Tags {
		if _, ok := dst[tag.String()]; ok {
			return true
		}
	}
	return false
}

// userPolicyEgressDsts returns the egress ranges a user policy grants as seen from
// node: the virtual range when another node routes the egress, and the selected
// IPs inside the range instead of all of it when the policy has any. Internet egress and ranges
// overlapping the mesh are left out for egresses other nodes route, because here
// they would open node's own exit or its peers. remoteSelected says whether to
// include selected IPs of those egresses at all: only the gateway a client is
// attached to needs them.
func userPolicyEgressDsts(node *models.Node, policy models.Acl, egs []schema.Egress, remoteSelected bool) (dst4, dst6 []net.IPNet) {
	selected4, selected6 := getSelectedEgressIPNets(policy.Dst)
	hasSelected := len(selected4) > 0 || len(selected6) > 0
	dstTags := ConvAclTagToValueMap(policy.Dst)
	_, all := dstTags["*"]
	for i := range egs {
		e := egs[i]
		if _, ok := dstTags[e.ID]; !e.Status || (!ok && !all) {
			continue
		}
		routes, internet := nodeRoutesEgress(node, &e), IsEgressInternetGateway(e)
		if !routes && (internet || (hasSelected && !remoteSelected)) {
			continue
		}
		var e4, e6 []net.IPNet
		egressRange := e.Range
		if !routes && e.VirtualRange != "" {
			egressRange = e.VirtualRange
		}
		switch {
		case hasSelected && internet:
			e4, e6 = selectedIPsForInternet(node, policy, egs)
		case hasSelected:
			e4, e6 = selectedIPsInEgress(e, selected4, selected6)
		case egressRange != "" || internet:
			AppendEgressPolicyRange(e, egressRange, &e4, &e6)
		default:
			for _, domainAns := range AllDomainAnsFromEgress(e) {
				appendParsedCIDRToFamilies(domainAns, &e4, &e6)
			}
		}
		if !routes {
			e4, e6 = filterAclInDsts(*node, e4), filterAclInDsts(*node, e6)
		}
		dst4, dst6 = append(dst4, e4...), append(dst6, e6...)
	}
	return
}

// selectedIPsInEgress returns the part of a policy's selected IPs that lies in e.
// The selection is shared by every egress in the policy, so an IP of one egress
// must not be allowed on the routing node of another. Internet egress has no range
// of its own and gets nothing here, see selectedIPsForInternet.
func selectedIPsInEgress(e schema.Egress, selected4, selected6 []net.IPNet) (in4, in6 []net.IPNet) {
	range4, range6 := specificEgressRanges(e)
	return intersectIPNets(selected4, range4), intersectIPNets(selected6, range6)
}

func specificEgressRanges(e schema.Egress) (range4, range6 []net.IPNet) {
	if IsEgressInternetGateway(e) {
		return
	}
	if e.Range != "" {
		AppendEgressPolicyRange(e, e.Range, &range4, &range6)
		return
	}
	for _, domainAns := range AllDomainAnsFromEgress(e) {
		appendParsedCIDRToFamilies(domainAns, &range4, &range6)
	}
	return
}

// nonPublicPrefixes never belong to the internet.
var nonPublicPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("::/128"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("::ffff:0:0/96"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("100::/64"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("ff00::/8"),
}

// selectedIPsForInternet returns the selected IPs of a policy that its internet
// egress may carry. Netclient accepts them as explicit destinations, without the
// guard it puts on a default route, so only public addresses qualify. The mesh and
// anything in a specific egress of the same policy, even a disabled one, do not.
// A selected range that only partly overlaps one of these is left out entirely.
func selectedIPsForInternet(node *models.Node, policy models.Acl, egs []schema.Egress) (in4, in6 []net.IPNet) {
	excluded := append([]netip.Prefix(nil), nonPublicPrefixes...)
	exclude := func(nets ...net.IPNet) {
		for _, n := range nets {
			if prefix, err := netip.ParsePrefix(n.String()); err == nil {
				excluded = append(excluded, prefix)
			}
		}
	}
	exclude(node.NetworkRange, node.NetworkRange6)
	for _, e := range egs {
		if egressMatchesPolicyDst(e, policy.Dst) {
			range4, range6 := specificEgressRanges(e)
			exclude(range4...)
			exclude(range6...)
		}
	}
	public := func(selected []net.IPNet) (out []net.IPNet) {
		for _, n := range selected {
			prefix, err := netip.ParsePrefix(n.String())
			if err == nil && !slices.ContainsFunc(excluded, prefix.Overlaps) {
				out = append(out, n)
			}
		}
		return
	}
	selected4, selected6 := getSelectedEgressIPNets(policy.Dst)
	return public(selected4), public(selected6)
}

func intersectIPNets(a, b []net.IPNet) (out []net.IPNet) {
	for i := range a {
		for j := range b {
			if cidrContainsCIDR(&b[j], &a[i]) {
				out = append(out, a[i])
			} else if cidrContainsCIDR(&a[i], &b[j]) {
				out = append(out, b[j])
			}
		}
	}
	return
}

// listNetworkAccessPoliciesOfUser - lists all network access user acl policies applied to user in an network
func listNetworkAccessPoliciesOfUser(ctx context.Context, user *schema.User, netID schema.NetworkID) []models.Acl {
	allAcls := ListAcls(ctx)
	var userAcls []models.Acl
	if _, ok := user.UserGroups.Data()[globalNetworksAdminGroupID]; ok {
		user.UserGroups.Data()[defaultNetworkGroupID(netID, schema.NetworkAdmin)] = struct{}{}
	}
	if _, ok := user.UserGroups.Data()[globalNetworksUserGroupID]; ok {
		user.UserGroups.Data()[defaultNetworkGroupID(netID, schema.NetworkUser)] = struct{}{}
	}
	for _, acl := range allAcls {
		if acl.NetworkID == netID && acl.IsNetworkAccess() && acl.RuleType == schema.UserPolicy {
			srcMap := ConvAclTagToValueMap(acl.Src)
			if _, ok := srcMap["*"]; ok {
				userAcls = append(userAcls, acl)
				continue
			}
			if _, ok := srcMap[user.Username]; ok {
				userAcls = append(userAcls, acl)
				continue
			}
			for userG := range user.UserGroups.Data() {
				if _, ok := srcMap[userG.String()]; ok {
					userAcls = append(userAcls, acl)
					continue
				}
			}

		}
	}
	return userAcls
}

// aclsForUserOwner returns policies keyed to owner plus any user:* policies.
func aclsForUserOwner(allowedUsers map[string][]models.Acl, owner string) []models.Acl {
	if owner == "" {
		return append([]models.Acl(nil), allowedUsers["*"]...)
	}
	out := append([]models.Acl(nil), allowedUsers[owner]...)
	out = append(out, allowedUsers["*"]...)
	return out
}

// isUserAllowedToCommunicate - check if user is allowed to communicate with peer
func isUserAllowedToCommunicate(ctx context.Context, userName string, peer models.Node) (bool, []models.Acl) {
	var peerId string
	if peer.IsStatic {
		peerId = peer.StaticNode.ClientID
		peer = models.ConvertToStaticNode(peer.StaticNode)
	} else {
		peerId = peer.ID.String()
	}

	var peerTags map[models.TagID]struct{}
	if peer.Mutex != nil {
		peer.Mutex.Lock()
		peerTags = maps.Clone(peer.Tags)
		peer.Mutex.Unlock()
	} else {
		peerTags = maps.Clone(peer.Tags)
	}
	if peerTags == nil {
		peerTags = make(map[models.TagID]struct{})
	}
	peerTags[models.TagID(peerId)] = struct{}{}
	peerTags[models.TagID("*")] = struct{}{}
	user := &schema.User{Username: userName}
	err := user.GetWithMembership(ctx)
	if err != nil {
		return false, []models.Acl{}
	}
	acl, _ := GetDefaultPolicy(ctx, schema.NetworkID(peer.Network), schema.UserPolicy)
	if acl.Enabled {
		return true, []models.Acl{acl}
	}
	allowedPolicies := []models.Acl{}
	policies := listNetworkAccessPoliciesOfUser(ctx, user, schema.NetworkID(peer.Network))
	for _, policy := range policies {
		if !policy.Enabled {
			continue
		}
		dstMap := ConvAclTagToValueMap(policy.Dst)
		for _, dst := range policy.Dst {
			if dst.ID == schema.EgressID {
				e := schema.Egress{ID: dst.Value}
				err := e.Get(ctx)
				if err == nil && e.Status {
					for nodeID := range e.Nodes {
						dstMap[nodeID] = struct{}{}
					}
					// Routing nodes can be attached to an egress by tag
					// instead of individually, in which case e.Nodes is
					// empty. peerTags below carries the peer's tags.
					for tagID := range e.Tags {
						dstMap[tagID] = struct{}{}
					}
				}
			}
		}
		if _, ok := dstMap["*"]; ok {
			allowedPolicies = append(allowedPolicies, policy)
			continue
		}
		if _, ok := dstMap[peer.ID.String()]; ok {
			allowedPolicies = append(allowedPolicies, policy)
			continue
		}
		for tagID := range peerTags {
			if _, ok := dstMap[tagID.String()]; ok {
				allowedPolicies = append(allowedPolicies, policy)
				break
			}
		}

	}
	if len(allowedPolicies) > 0 {
		return true, allowedPolicies
	}
	// Host-backed user devices reach static/tagged extclients through the ingress
	// gateway. Allow the ingress itself when any attached (non-RAC) extclient is a
	// policy destination so peering and AllowedIPs via that gateway work.
	if peer.IsIngressGateway {
		if ok, policies := userAllowedToAnyExtClientOnIngress(ctx, userName, peer); ok {
			return true, policies
		}
	}
	return false, []models.Acl{}
}

// listExtClientsForUserACL lists extclients for user↔ingress ACL bridging; tests may override.
var listExtClientsForUserACL = func(ctx context.Context, network string) ([]models.ExtClient, error) {
	return GetNetworkExtClients(ctx, network)
}

// userAllowedToAnyExtClientOnIngress is true when userName may reach at least one
// enabled non-RAC extclient attached to ingress under a user policy.
func userAllowedToAnyExtClientOnIngress(ctx context.Context, userName string, ingress models.Node) (bool, []models.Acl) {
	if !ingress.IsIngressGateway {
		return false, nil
	}
	extclients, err := listExtClientsForUserACL(ctx, ingress.Network)
	if err != nil {
		return false, nil
	}
	ingressID := ingress.ID.String()
	seen := make(map[string]struct{})
	var allowed []models.Acl
	for i := range extclients {
		ec := extclients[i]
		if !ec.Enabled || ec.IngressGatewayID != ingressID || ec.RemoteAccessClientID != "" {
			continue
		}
		// Use the logic package hook so tests can stub nested static-peer checks
		// without re-entering this ingress bridge.
		ok, policies := IsUserAllowedToCommunicate(ctx, userName, models.ConvertToStaticNode(ec))
		if !ok {
			continue
		}
		for _, p := range policies {
			if _, exists := seen[p.ID]; exists {
				continue
			}
			seen[p.ID] = struct{}{}
			allowed = append(allowed, p)
		}
	}
	return len(allowed) > 0, allowed
}

func removeUserFromAclPolicy(ctx context.Context, userName string) {
	acls := ListAcls(ctx)
	for _, acl := range acls {
		delete := false
		update := false
		if acl.RuleType == schema.UserPolicy {
			for i := len(acl.Src) - 1; i >= 0; i-- {
				if acl.Src[i].ID == schema.UserAclID && acl.Src[i].Value == userName {
					if len(acl.Src) == 1 {
						// delete policy
						delete = true
						break
					} else {
						acl.Src = append(acl.Src[:i], acl.Src[i+1:]...)
						update = true
					}
				}
			}
			if delete {
				DeleteAcl(ctx, acl)
				continue
			}
			if update {
				UpsertAcl(ctx, acl)
			}
		}
	}
}

func getEgressUserRulesForNode(ctx context.Context, targetnode *models.Node,
	rules map[string]models.AclRule) map[string]models.AclRule {
	userNodes := GetStaticUserNodesByNetwork(ctx, schema.NetworkID(targetnode.Network))
	userGrpMap := userGroupsForNetwork(ctx, schema.NetworkID(targetnode.Network))
	allowedUsers := make(map[string][]models.Acl)
	acls := ListNetworkAccessUserPolicies(ctx, schema.NetworkID(targetnode.Network))
	var targetNodeTags = make(map[models.TagID]struct{})
	targetNodeTags["*"] = struct{}{}
	egs, _ := (&schema.Egress{Network: targetnode.Network}).ListByNetwork(ctx)
	if len(egs) == 0 {
		return rules
	}
	defaultPolicy, _ := GetDefaultPolicy(ctx, schema.NetworkID(targetnode.Network), schema.UserPolicy)

	for _, egI := range egs {
		if !egI.Status {
			continue
		}
		if nodeRoutesEgress(targetnode, &egI) {
			if egI.Range != "" {
				targetNodeTags[models.TagID(egI.Range)] = struct{}{}
			} else if HasEgressDomainAns(egI) {
				for _, domainAnsI := range AllDomainAnsFromEgress(egI) {
					targetNodeTags[models.TagID(domainAnsI)] = struct{}{}
				}
			}

			targetNodeTags[models.TagID(egI.ID)] = struct{}{}
		}
	}
	if !defaultPolicy.Enabled {
		for _, acl := range acls {
			if !acl.Enabled {
				continue
			}
			dstTags := ConvAclTagToValueMap(acl.Dst)
			for _, dst := range acl.Dst {
				if dst.ID == schema.EgressID {
					e := schema.Egress{ID: dst.Value}
					err := e.Get(ctx)
					if err == nil && e.Status {
						for nodeID := range e.Nodes {
							dstTags[nodeID] = struct{}{}
						}
						if e.Range != "" {
							dstTags[e.Range] = struct{}{}
						} else if HasEgressDomainAns(e) {
							for _, domainAnsI := range AllDomainAnsFromEgress(e) {
								dstTags[domainAnsI] = struct{}{}
							}
						}

					}
				}
			}
			_, all := dstTags["*"]
			addUsers := false
			if !all {
				for nodeTag := range targetNodeTags {
					if _, ok := dstTags[nodeTag.String()]; ok {
						addUsers = true
						break
					}
				}
			} else {
				addUsers = true
			}

			if addUsers {
				// get all src tags
				for _, srcAcl := range acl.Src {
					if srcAcl.ID == schema.UserAclID {
						allowedUsers[srcAcl.Value] = append(allowedUsers[srcAcl.Value], acl)
					} else if srcAcl.ID == schema.UserGroupAclID {
						// fetch all users in the group
						if usersMap, ok := userGrpMap[schema.UserGroupID(srcAcl.Value)]; ok {
							for userName := range usersMap {
								allowedUsers[userName] = append(allowedUsers[userName], acl)
							}
						}
					}
				}
			}

		}
	}

	if defaultPolicy.Enabled {
		r := models.AclRule{
			ID:              defaultPolicy.ID,
			AllowedProtocol: defaultPolicy.Proto,
			AllowedPorts:    defaultPolicy.Port,
			Direction:       defaultPolicy.AllowedDirection,
			Allowed:         true,
		}
		for _, userNode := range userNodes {
			if !userNode.StaticNode.Enabled {
				continue
			}

			// Get peers in the tags and add allowed rules
			if userNode.StaticNode.Address != "" {
				r.IPList = append(r.IPList, userNode.StaticNode.AddressIPNet4())
			}
			if userNode.StaticNode.Address6 != "" {
				r.IP6List = append(r.IP6List, userNode.StaticNode.AddressIPNet6())
			}
		}
		rules[defaultPolicy.ID] = r
	} else {
		for _, userNode := range userNodes {
			if !userNode.StaticNode.Enabled {
				continue
			}

			acls := aclsForUserOwner(allowedUsers, userNode.StaticNode.OwnerID)
			if len(acls) == 0 {
				continue
			}
			for _, acl := range acls {

				if !acl.Enabled {
					continue
				}
				r := models.AclRule{
					ID:              acl.ID,
					AllowedProtocol: acl.Proto,
					AllowedPorts:    acl.Port,
					Direction:       acl.AllowedDirection,
					Allowed:         true,
				}
				// Get peers in the tags and add allowed rules
				if userNode.StaticNode.Address != "" {
					r.IPList = append(r.IPList, userNode.StaticNode.AddressIPNet4())
				}
				if userNode.StaticNode.Address6 != "" {
					r.IP6List = append(r.IP6List, userNode.StaticNode.AddressIPNet6())
				}
				// All resources means every egress this node routes, so even
				// that policy lists its destinations. Only All Users leaves
				// them empty.
				r.Dst, r.Dst6 = userPolicyEgressDsts(targetnode, acl, egs, false)
				selected4, selected6 := getSelectedEgressIPNets(acl.Dst)
				if targetnode.IsInternetGateway && len(selected4) == 0 && len(selected6) == 0 {
					// Node-level internet gateways have no egress to list.
					if _, all := ConvAclTagToValueMap(acl.Dst)["*"]; all {
						for _, internetRange := range InternetEgressRanges(true) {
							appendParsedCIDRToFamilies(internetRange, &r.Dst, &r.Dst6)
						}
					}
				}
				r, ok := pruneAclRuleFamilies(r)
				if !ok {
					continue
				}
				if aclRule, ok := rules[acl.ID]; ok {

					aclRule.IPList = append(aclRule.IPList, r.IPList...)
					aclRule.IP6List = append(aclRule.IP6List, r.IP6List...)

					aclRule.Dst = append(aclRule.Dst, r.Dst...)
					aclRule.Dst6 = append(aclRule.Dst6, r.Dst6...)

					aclRule.IPList = UniqueIPNetList(aclRule.IPList)
					aclRule.IP6List = UniqueIPNetList(aclRule.IP6List)

					aclRule.Dst = UniqueIPNetList(aclRule.Dst)
					aclRule.Dst6 = UniqueIPNetList(aclRule.Dst6)

					rules[acl.ID] = aclRule
				} else {
					r.IPList = UniqueIPNetList(r.IPList)
					r.IP6List = UniqueIPNetList(r.IP6List)

					r.Dst = UniqueIPNetList(r.Dst)
					r.Dst6 = UniqueIPNetList(r.Dst6)
					rules[acl.ID] = r
				}
			}

		}

		appendUserExtClientRemoteEgressFwdRules(targetnode, acls, egs, userNodes, userGrpMap, rules)
	}

	return rules
}

// appendUserExtClientRemoteEgressFwdRules mirrors the device-path fix from logic/acls.go
// for user-policy static extclients: when a user is permitted to reach an egress
// hosted on a DIFFERENT node, targetnode's forward chain needs an explicit allow rule
// or the packet is dropped here even though the ingress chain permitted it. Emitted
// rules are keyed with the "#ext-fwd" suffix to avoid collision with the local-egress
// rules keyed by acl.ID, and a "-reverse" companion is added for Bi policies.
func appendUserExtClientRemoteEgressFwdRules(
	targetnode *models.Node,
	acls []models.Acl,
	egs []schema.Egress,
	userNodes []models.Node,
	userGrpMap map[schema.UserGroupID]map[string]struct{},
	rules map[string]models.AclRule,
) {
	var remoteEgresses []schema.Egress
	for _, egI := range egs {
		if !egI.Status {
			continue
		}
		if nodeRoutesEgress(targetnode, &egI) {
			continue
		}
		remoteEgresses = append(remoteEgresses, egI)
	}
	if len(remoteEgresses) == 0 {
		return
	}

	for _, acl := range acls {
		if !acl.Enabled {
			continue
		}
		dst4, dst6 := userPolicyEgressDsts(targetnode, acl, remoteEgresses, true)
		if len(dst4) == 0 && len(dst6) == 0 {
			continue
		}

		allowedOwners := make(map[string]struct{})
		for _, srcAcl := range acl.Src {
			if srcAcl.ID == schema.UserAclID {
				allowedOwners[srcAcl.Value] = struct{}{}
			} else if srcAcl.ID == schema.UserGroupAclID {
				if usersMap, ok := userGrpMap[schema.UserGroupID(srcAcl.Value)]; ok {
					for userName := range usersMap {
						allowedOwners[userName] = struct{}{}
					}
				}
			}
		}
		if len(allowedOwners) == 0 {
			continue
		}

		var srcIP4, srcIP6 []net.IPNet
		for _, userNode := range userNodes {
			if !userNode.StaticNode.Enabled {
				continue
			}
			if userNode.StaticNode.IngressGatewayID != targetnode.ID.String() {
				continue
			}
			_, ownerOK := allowedOwners[userNode.StaticNode.OwnerID]
			_, allUsers := allowedOwners["*"]
			if !ownerOK && !allUsers {
				continue
			}
			if userNode.StaticNode.Address != "" {
				srcIP4 = append(srcIP4, userNode.StaticNode.AddressIPNet4())
			}
			if userNode.StaticNode.Address6 != "" {
				srcIP6 = append(srcIP6, userNode.StaticNode.AddressIPNet6())
			}
		}
		if len(srcIP4) == 0 && len(srcIP6) == 0 {
			continue
		}

		ruleID := acl.ID + "#ext-fwd"
		aclRule, ok := pruneAclRuleFamilies(models.AclRule{
			ID:              ruleID,
			AllowedProtocol: acl.Proto,
			AllowedPorts:    acl.Port,
			Direction:       acl.AllowedDirection,
			Allowed:         true,
			IPList:          UniqueIPNetList(srcIP4),
			IP6List:         UniqueIPNetList(srcIP6),
			Dst:             UniqueIPNetList(dst4),
			Dst6:            UniqueIPNetList(dst6),
		})
		if !ok {
			continue
		}
		rules[ruleID] = aclRule
		addReverseEgressAclRule(rules, aclRule)
	}
}

func getUserAclRulesForNode(ctx context.Context, targetnode *models.Node,
	rules map[string]models.AclRule) map[string]models.AclRule {
	userNodes := GetStaticUserNodesByNetwork(ctx, schema.NetworkID(targetnode.Network))
	userGrpMap := userGroupsForNetwork(ctx, schema.NetworkID(targetnode.Network))
	allowedUsers := make(map[string][]models.Acl)
	acls := ListNetworkAccessUserPolicies(ctx, schema.NetworkID(targetnode.Network))
	var targetNodeTags = make(map[models.TagID]struct{})
	if targetnode.Mutex != nil {
		targetnode.Mutex.Lock()
		targetNodeTags = maps.Clone(targetnode.Tags)
		targetnode.Mutex.Unlock()
	} else {
		targetNodeTags = maps.Clone(targetnode.Tags)
	}
	if targetNodeTags == nil {
		targetNodeTags = make(map[models.TagID]struct{})
	}
	defaultPolicy, _ := GetDefaultPolicy(ctx, schema.NetworkID(targetnode.Network), schema.UserPolicy)
	targetNodeTags[models.TagID(targetnode.ID.String())] = struct{}{}
	if !defaultPolicy.Enabled {
		for _, acl := range acls {
			if !acl.Enabled {
				continue
			}
			dstTags := ConvAclTagToValueMap(acl.Dst)
			_, all := dstTags["*"]
			addUsers := false
			if !all {
				for _, dst := range acl.Dst {
					if dst.ID == schema.EgressID {
						e := schema.Egress{ID: dst.Value}
						err := e.Get(ctx)
						if err == nil && e.Status && len(e.Nodes) > 0 {
							if _, ok := e.Nodes[targetnode.ID.String()]; ok {
								dstTags[targetnode.ID.String()] = struct{}{}
							}
						}
					}
				}
				for nodeTag := range targetNodeTags {
					if _, ok := dstTags[nodeTag.String()]; ok {
						addUsers = true
						break
					}
				}
			} else {
				addUsers = true
			}

			if addUsers {
				// get all src tags
				for _, srcAcl := range acl.Src {
					if srcAcl.ID == schema.UserAclID {
						allowedUsers[srcAcl.Value] = append(allowedUsers[srcAcl.Value], acl)
					} else if srcAcl.ID == schema.UserGroupAclID {
						// fetch all users in the group
						if usersMap, ok := userGrpMap[schema.UserGroupID(srcAcl.Value)]; ok {
							for userName := range usersMap {
								allowedUsers[userName] = append(allowedUsers[userName], acl)
							}
						}
					}
				}
			}

		}
	}
	if defaultPolicy.Enabled {
		r := models.AclRule{
			ID:              defaultPolicy.ID,
			AllowedProtocol: defaultPolicy.Proto,
			AllowedPorts:    defaultPolicy.Port,
			Direction:       defaultPolicy.AllowedDirection,
			Allowed:         true,
		}
		for _, userNode := range userNodes {
			if !userNode.StaticNode.Enabled {
				continue
			}

			// Get peers in the tags and add allowed rules
			if userNode.StaticNode.Address != "" {
				r.IPList = append(r.IPList, userNode.StaticNode.AddressIPNet4())
			}
			if userNode.StaticNode.Address6 != "" {
				r.IP6List = append(r.IP6List, userNode.StaticNode.AddressIPNet6())
			}
		}
		rules[defaultPolicy.ID] = r
	} else {
		for _, userNode := range userNodes {
			if !userNode.StaticNode.Enabled {
				continue
			}
			acls := aclsForUserOwner(allowedUsers, userNode.StaticNode.OwnerID)
			if len(acls) == 0 {
				continue
			}
			for _, acl := range acls {

				if !acl.Enabled {
					continue
				}
				egressRanges4 := []net.IPNet{}
				egressRanges6 := []net.IPNet{}
				selectedIP4, selectedIP6 := getSelectedEgressIPNets(acl.Dst)

				for _, dst := range acl.Dst {
					if dst.Value == "*" {
						e := schema.Egress{Network: targetnode.Network}
						eli, _ := e.ListByNetwork(ctx)
						for _, eI := range eli {
							if !eI.Status || len(eI.Nodes) == 0 || IsEgressInternetGateway(eI) {
								continue
							}
							nodeOwnsEgress := false
							if _, ok := eI.Nodes[targetnode.ID.String()]; ok {
								nodeOwnsEgress = true
							}
							if nodeOwnsEgress {
								if len(selectedIP4) > 0 || len(selectedIP6) > 0 {
									in4, in6 := selectedIPsInEgress(eI, selectedIP4, selectedIP6)
									egressRanges4, egressRanges6 = append(egressRanges4, in4...), append(egressRanges6, in6...)
								} else if HasEgressDomainAns(eI) && eI.Range == "" {
									for _, domainAnsI := range AllDomainAnsFromEgress(eI) {
										_, cidr, err := net.ParseCIDR(domainAnsI)
										if err == nil {
											if cidr.IP.To4() != nil {
												egressRanges4 = append(egressRanges4, *cidr)
											} else {
												egressRanges6 = append(egressRanges6, *cidr)
											}
										}
									}
								} else {
									AppendEgressPolicyRange(eI, eI.Range, &egressRanges4, &egressRanges6)
								}
							} else if eI.VirtualRange != "" {
								// Use virtual range if target node doesn't own the egress
								_, cidr, err := net.ParseCIDR(eI.VirtualRange)
								if err == nil {
									if cidr.IP.To4() != nil {
										egressRanges4 = append(egressRanges4, *cidr)
									} else {
										egressRanges6 = append(egressRanges6, *cidr)
									}
								}
							}
						}
						break
					}
					if dst.ID == schema.EgressID {
						e := schema.Egress{ID: dst.Value}
						err := e.Get(ctx)
						if err == nil && e.Status && len(e.Nodes) > 0 && !IsEgressInternetGateway(e) {
							nodeOwnsEgress := false
							if _, ok := e.Nodes[targetnode.ID.String()]; ok {
								nodeOwnsEgress = true
							}
							if nodeOwnsEgress {
								if len(selectedIP4) > 0 || len(selectedIP6) > 0 {
									in4, in6 := selectedIPsInEgress(e, selectedIP4, selectedIP6)
									egressRanges4, egressRanges6 = append(egressRanges4, in4...), append(egressRanges6, in6...)
								} else if HasEgressDomainAns(e) && e.Range == "" {
									for _, domainAnsI := range AllDomainAnsFromEgress(e) {
										_, cidr, err := net.ParseCIDR(domainAnsI)
										if err == nil {
											if cidr.IP.To4() != nil {
												egressRanges4 = append(egressRanges4, *cidr)
											} else {
												egressRanges6 = append(egressRanges6, *cidr)
											}
										}
									}
								} else {
									AppendEgressPolicyRange(e, e.Range, &egressRanges4, &egressRanges6)
								}
							} else if e.VirtualRange != "" {
								// Use virtual range if target node doesn't own the egress
								_, cidr, err := net.ParseCIDR(e.VirtualRange)
								if err == nil {
									if cidr.IP.To4() != nil {
										egressRanges4 = append(egressRanges4, *cidr)
									} else {
										egressRanges6 = append(egressRanges6, *cidr)
									}
								}
							}

						}
					}

				}
				r := models.AclRule{
					ID:              acl.ID,
					AllowedProtocol: acl.Proto,
					AllowedPorts:    acl.Port,
					Direction:       acl.AllowedDirection,
					Allowed:         true,
					Dst:             filterAclInDsts(*targetnode, egressRanges4),
					Dst6:            filterAclInDsts(*targetnode, egressRanges6),
				}
				if policyGrantsNode(acl, *targetnode) {
					if targetnode.Address.IP != nil {
						r.Dst = append(r.Dst, targetnode.AddressIPNet4())
					}
					if targetnode.Address6.IP != nil {
						r.Dst6 = append(r.Dst6, targetnode.AddressIPNet6())
					}
				}
				// Get peers in the tags and add allowed rules
				if userNode.StaticNode.Address != "" {
					r.IPList = append(r.IPList, userNode.StaticNode.AddressIPNet4())
				}
				if userNode.StaticNode.Address6 != "" {
					r.IP6List = append(r.IP6List, userNode.StaticNode.AddressIPNet6())
				}
				r, ok := pruneAclRuleFamilies(r)
				if !ok {
					continue
				}
				if aclRule, ok := rules[acl.ID]; ok {

					aclRule.IPList = append(aclRule.IPList, r.IPList...)
					aclRule.IP6List = append(aclRule.IP6List, r.IP6List...)

					aclRule.Dst = append(aclRule.Dst, r.Dst...)
					aclRule.Dst6 = append(aclRule.Dst6, r.Dst6...)

					aclRule.IPList = UniqueIPNetList(aclRule.IPList)
					aclRule.IP6List = UniqueIPNetList(aclRule.IP6List)

					aclRule.Dst = UniqueIPNetList(aclRule.Dst)
					aclRule.Dst6 = UniqueIPNetList(aclRule.Dst6)

					rules[acl.ID] = aclRule
				} else {
					r.IPList = UniqueIPNetList(r.IPList)
					r.IP6List = UniqueIPNetList(r.IP6List)

					r.Dst = UniqueIPNetList(r.Dst)
					r.Dst6 = UniqueIPNetList(r.Dst6)
					rules[acl.ID] = r
				}
			}
		}
	}
	return rules
}
