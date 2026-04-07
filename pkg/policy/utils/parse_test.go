// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package utils

import (
	"fmt"
	"testing"

	"github.com/cilium/hive/hivetest"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8sTypes "k8s.io/apimachinery/pkg/types"

	ciliumv2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
	slim_metav1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/apis/meta/v1"
	"github.com/cilium/cilium/pkg/labels"
	"github.com/cilium/cilium/pkg/policy/api"
	"github.com/cilium/cilium/pkg/policy/types"
)

func TestParseCiliumRule(t *testing.T) {
	logger := hivetest.Logger(t)

	name := "test-policy"
	namespace := "default"
	clusterName := "test-cluster"
	uid := k8sTypes.UID("test-uid-123")

	nsLabel := labels.ParseSelectLabel(fmt.Sprintf("%s=%s", podPrefixLbl, namespace))
	clusterLabel := labels.ParseSelectLabel(fmt.Sprintf("%s=%s", clusterPrefixLbl, clusterName))
	testLabels := labels.ParseSelectLabelArray("k8s:app=test")

	ruleLabels := ParseToCiliumLabels(namespace, name, uid, nil)
	clusterwideRuleLabels := ParseToCiliumLabels("", name, uid, nil)
	ruleLabelsWithTestLabels := ParseToCiliumLabels(namespace, name, uid, testLabels)

	testES := api.NewESFromLabels(labels.ParseSelectLabel("foo=bar"))
	testESWithAnySource := api.NewESFromLabels(labels.ParseSelectLabel("any:foo=bar"))
	testESWithCustomSource := api.NewESFromLabels(labels.ParseSelectLabel("test:foo=bar"))
	testESWithAnySourceAndNS := api.NewESFromLabels(labels.ParseSelectLabel("any:foo=bar"), nsLabel)

	testLogConfig := api.LogConfig{Value: "test"}

	tests := []struct {
		name        string
		clusterwide bool
		arg         api.Rule
		want        types.PolicyEntries
	}{
		{
			name: "Empty rule",
			arg:  api.Rule{},
			want: types.PolicyEntries{},
		},
		{
			name: "Rule with EndpointSelector",
			arg: api.Rule{
				EndpointSelector: testES,
				Ingress:          []api.IngressRule{{}},
			},
			want: types.PolicyEntries{{
				Tier:        types.Normal,
				Subject:     types.NewLabelSelector(testESWithAnySourceAndNS),
				Node:        false,
				Labels:      ruleLabels,
				DefaultDeny: true,
				Ingress:     true,
				Verdict:     types.Allow,
				L3:          types.Selectors{},
				L4:          api.PortRules{},
			}},
		},
		{
			name: "Rule with Labels and EndpointSelector",
			arg: api.Rule{
				Labels:           testLabels,
				EndpointSelector: testES,
				Ingress:          []api.IngressRule{{}},
			},
			want: types.PolicyEntries{{
				Tier:        types.Normal,
				Subject:     types.NewLabelSelector(testESWithAnySourceAndNS),
				Node:        false,
				Labels:      ruleLabelsWithTestLabels,
				DefaultDeny: true,
				Ingress:     true,
				Verdict:     types.Allow,
				L3:          types.Selectors{},
				L4:          api.PortRules{},
			}},
		},
		{
			name:        "Clusterwide rule with EndpointSelector",
			clusterwide: true,
			arg: api.Rule{
				EndpointSelector: testESWithCustomSource,
				Ingress:          []api.IngressRule{{}},
			},
			want: types.PolicyEntries{{
				Tier:        types.Normal,
				Subject:     types.NewLabelSelector(testESWithCustomSource),
				Node:        false,
				Labels:      clusterwideRuleLabels,
				DefaultDeny: true,
				Ingress:     true,
				Verdict:     types.Allow,
				L3:          types.Selectors{},
				L4:          api.PortRules{},
			}},
		},
		{
			name: "Rule with NodeSelector",
			arg: api.Rule{
				NodeSelector: testES,
				Ingress:      []api.IngressRule{{}},
			},
			want: types.PolicyEntries{{
				Tier:        types.Normal,
				Subject:     types.NewLabelSelector(testESWithAnySource),
				Node:        true,
				Labels:      ruleLabels,
				DefaultDeny: true,
				Ingress:     true,
				Verdict:     types.Allow,
				L3:          types.Selectors{},
				L4:          api.PortRules{},
			}},
		},
		{
			name: "Rule with log config",
			arg: api.Rule{
				EndpointSelector: testES,
				Ingress:          []api.IngressRule{{}},
				Log:              testLogConfig,
			},
			want: types.PolicyEntries{{
				Tier:        types.Normal,
				Subject:     types.NewLabelSelector(testESWithAnySourceAndNS),
				Node:        false,
				Labels:      ruleLabels,
				DefaultDeny: true,
				Ingress:     true,
				Verdict:     types.Allow,
				Log:         testLogConfig,
				L3:          types.Selectors{},
				L4:          api.PortRules{},
			}},
		},
		{
			// When the ingress rule has FromEndpoints, the namespace and cluster are
			// injected into the L3 endpoint selectors.
			name: "Ingress FromEndpoints with namespace and cluster injection",
			arg: api.Rule{
				EndpointSelector: testES,
				Ingress: []api.IngressRule{{
					IngressCommonRule: api.IngressCommonRule{
						FromEndpoints: []api.EndpointSelector{
							api.NewESFromLabels(labels.ParseSelectLabel("role=frontend")),
						},
					},
					ToPorts: []api.PortRule{{
						Ports: []api.PortProtocol{{Port: "80", Protocol: api.ProtoTCP}},
					}},
				}},
			},
			want: types.PolicyEntries{{
				Tier:        types.Normal,
				Subject:     types.NewLabelSelector(testESWithAnySourceAndNS),
				Node:        false,
				Labels:      ruleLabels,
				DefaultDeny: true,
				Ingress:     true,
				Verdict:     types.Allow,
				L3: types.ToSelectors(
					api.NewESFromLabels(
						labels.ParseSelectLabel("any:role=frontend"),
						nsLabel,
						clusterLabel,
					),
				),
				L4: api.PortRules{{
					Ports: []api.PortProtocol{{Port: "80", Protocol: api.ProtoTCP}},
				}},
			}},
		},
		{
			// FromCIDR selectors are passed through unchanged without namespace/cluster injection.
			name: "Ingress with FromCIDR pass-through",
			arg: api.Rule{
				EndpointSelector: testES,
				Ingress: []api.IngressRule{{
					IngressCommonRule: api.IngressCommonRule{
						FromCIDR: []api.CIDR{"10.0.0.0/8"},
					},
				}},
			},
			want: types.PolicyEntries{{
				Tier:        types.Normal,
				Subject:     types.NewLabelSelector(testESWithAnySourceAndNS),
				Node:        false,
				Labels:      ruleLabels,
				DefaultDeny: true,
				Ingress:     true,
				Verdict:     types.Allow,
				L3:          types.ToSelectors(api.CIDR("10.0.0.0/8")),
				L4:          api.PortRules{},
			}},
		},
		{
			// For a clusterwide policy (empty namespace) a wildcard FromEndpoints
			// gets a namespace Exists match expression to avoid matching host-network
			// workloads that don't carry a namespace label.
			name:        "Clusterwide rule with wildcard FromEndpoints",
			clusterwide: true,
			arg: api.Rule{
				EndpointSelector: testESWithCustomSource,
				Ingress: []api.IngressRule{{
					IngressCommonRule: api.IngressCommonRule{
						FromEndpoints: []api.EndpointSelector{
							{LabelSelector: &slim_metav1.LabelSelector{}},
						},
					},
				}},
			},
			want: types.PolicyEntries{{
				Tier:        types.Normal,
				Subject:     types.NewLabelSelector(testESWithCustomSource),
				Node:        false,
				Labels:      clusterwideRuleLabels,
				DefaultDeny: true,
				Ingress:     true,
				Verdict:     types.Allow,
				L3: types.ToSelectors(
					api.NewESFromK8sLabelSelector(
						"",
						&slim_metav1.LabelSelector{
							MatchLabels: map[string]string{clusterPrefixLbl: clusterName},
							MatchExpressions: []slim_metav1.LabelSelectorRequirement{{
								Key:      podPrefixLbl,
								Operator: slim_metav1.LabelSelectorOpExists,
								Values:   []string{},
							}},
						},
					),
				),
				L4: api.PortRules{},
			}},
		},
		{
			// FromNodes selectors get a reserved:remote-node match expression added
			// to restrict matching to actual nodes, plus the cluster label.
			name: "Ingress with FromNodes",
			arg: api.Rule{
				EndpointSelector: testES,
				Ingress: []api.IngressRule{{
					IngressCommonRule: api.IngressCommonRule{
						FromNodes: []api.EndpointSelector{
							{LabelSelector: &slim_metav1.LabelSelector{}},
						},
					},
				}},
			},
			want: types.PolicyEntries{{
				Tier:        types.Normal,
				Subject:     types.NewLabelSelector(testESWithAnySourceAndNS),
				Node:        false,
				Labels:      ruleLabels,
				DefaultDeny: true,
				Ingress:     true,
				Verdict:     types.Allow,
				L3: types.ToSelectors(
					api.NewESFromK8sLabelSelector(
						"",
						&slim_metav1.LabelSelector{
							MatchLabels: map[string]string{clusterPrefixLbl: clusterName},
							MatchExpressions: []slim_metav1.LabelSelectorRequirement{{
								Key:      labels.LabelSourceReservedKeyPrefix + labels.IDNameRemoteNode,
								Operator: slim_metav1.LabelSelectorOpExists,
								Values:   []string{},
							}},
						},
					),
				),
				L4: api.PortRules{},
			}},
		},
		{
			// ToEndpoints in an egress rule receive the same namespace and cluster
			// injection as FromEndpoints in an ingress rule.
			name: "Egress ToEndpoints with namespace and cluster injection",
			arg: api.Rule{
				EndpointSelector: testES,
				Egress: []api.EgressRule{{
					EgressCommonRule: api.EgressCommonRule{
						ToEndpoints: []api.EndpointSelector{
							api.NewESFromLabels(labels.ParseSelectLabel("role=backend")),
						},
					},
					ToPorts: []api.PortRule{{
						Ports: []api.PortProtocol{{Port: "443", Protocol: api.ProtoTCP}},
					}},
				}},
			},
			want: types.PolicyEntries{{
				Tier:        types.Normal,
				Subject:     types.NewLabelSelector(testESWithAnySourceAndNS),
				Node:        false,
				Labels:      ruleLabels,
				DefaultDeny: true,
				Ingress:     false,
				Verdict:     types.Allow,
				L3: types.ToSelectors(
					api.NewESFromLabels(
						labels.ParseSelectLabel("any:role=backend"),
						nsLabel,
						clusterLabel,
					),
				),
				L4: api.PortRules{{
					Ports: []api.PortProtocol{{Port: "443", Protocol: api.ProtoTCP}},
				}},
			}},
		},
		{
			// Egress ToFQDNs are included in L3 when no other L3 selectors are present.
			name: "Egress with ToFQDNs",
			arg: api.Rule{
				EndpointSelector: testES,
				Egress: []api.EgressRule{{
					ToFQDNs: []api.FQDNSelector{{MatchName: "example.com"}},
					ToPorts: []api.PortRule{{
						Ports: []api.PortProtocol{{Port: "443", Protocol: api.ProtoTCP}},
					}},
				}},
			},
			want: types.PolicyEntries{{
				Tier:        types.Normal,
				Subject:     types.NewLabelSelector(testESWithAnySourceAndNS),
				Node:        false,
				Labels:      ruleLabels,
				DefaultDeny: true,
				Ingress:     false,
				Verdict:     types.Allow,
				L3: types.ToSelectors(
					api.FQDNSelector{MatchName: "example.com"},
				),
				L4: api.PortRules{{
					Ports: []api.PortProtocol{{Port: "443", Protocol: api.ProtoTCP}},
				}},
			}},
		},
		{
			// A rule with both ingress and egress directions produces one entry per
			// direction, each with the correct DefaultDeny value.
			name: "Rule with both ingress and egress produces separate entries",
			arg: api.Rule{
				EndpointSelector: testES,
				Ingress: []api.IngressRule{{
					IngressCommonRule: api.IngressCommonRule{
						FromCIDR: []api.CIDR{"10.0.0.0/8"},
					},
				}},
				Egress: []api.EgressRule{{
					EgressCommonRule: api.EgressCommonRule{
						ToCIDR: []api.CIDR{"192.168.1.0/24"},
					},
				}},
			},
			want: types.PolicyEntries{
				{
					Tier:        types.Normal,
					Subject:     types.NewLabelSelector(testESWithAnySourceAndNS),
					Node:        false,
					Labels:      ruleLabels,
					DefaultDeny: true,
					Ingress:     true,
					Verdict:     types.Allow,
					L3:          types.ToSelectors(api.CIDR("10.0.0.0/8")),
					L4:          api.PortRules{},
				},
				{
					Tier:        types.Normal,
					Subject:     types.NewLabelSelector(testESWithAnySourceAndNS),
					Node:        false,
					Labels:      ruleLabels,
					DefaultDeny: true,
					Ingress:     false,
					Verdict:     types.Allow,
					L3:          types.ToSelectors(api.CIDR("192.168.1.0/24")),
					L4:          api.PortRules{},
				},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ns := namespace
			if tt.clusterwide {
				ns = ""
			}
			entries := ParseCiliumRule(logger, clusterName, ns, name, uid, &tt.arg)
			require.Equal(t, tt.want, entries)
		})
	}
}

func TestParseCiliumNetworkPolicy(t *testing.T) {
	logger := hivetest.Logger(t)

	uid := k8sTypes.UID("test-uid-123")
	name := "test-policy"
	namespace := "default"

	nsLabel := labels.ParseSelectLabel(fmt.Sprintf("%s=%s", podPrefixLbl, namespace))
	ruleLabels := ParseToCiliumLabels(namespace, name, uid, nil)
	clusterwideLabels := ParseToCiliumLabels("", name, uid, nil)

	subjectES := api.NewESFromLabels(labels.ParseSelectLabel("app=backend"))
	subjectESWithNS := api.NewESFromLabels(
		labels.ParseSelectLabel("any:app=backend"),
		nsLabel,
	)

	tests := []struct {
		name string
		cnp  *ciliumv2.CiliumNetworkPolicy
		want types.PolicyEntries
	}{
		{
			// An empty CNP with neither Spec nor Specs produces no entries.
			name: "empty CNP - nil spec and specs",
			cnp: &ciliumv2.CiliumNetworkPolicy{
				ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name, UID: uid},
			},
			want: types.PolicyEntries{},
		},
		{
			// CNP with a single Spec produces entries from that spec only.
			// Namespace is injected into subject EndpointSelector and FromEndpoints L3.
			name: "CNP with Spec - ingress rule with FromEndpoints and ToPorts",
			cnp: &ciliumv2.CiliumNetworkPolicy{
				ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name, UID: uid},
				Spec: &api.Rule{
					EndpointSelector: subjectES,
					Ingress: []api.IngressRule{{
						IngressCommonRule: api.IngressCommonRule{
							FromEndpoints: []api.EndpointSelector{
								api.NewESFromLabels(labels.ParseSelectLabel("role=frontend")),
							},
						},
						ToPorts: []api.PortRule{{
							Ports: []api.PortProtocol{{Port: "80", Protocol: api.ProtoTCP}},
						}},
					}},
				},
			},
			want: types.PolicyEntries{{
				Tier:        types.Normal,
				Subject:     types.NewLabelSelector(subjectESWithNS),
				Node:        false,
				Labels:      ruleLabels,
				DefaultDeny: true,
				Ingress:     true,
				Verdict:     types.Allow,
				L3: types.ToSelectors(
					api.NewESFromLabels(
						labels.ParseSelectLabel("any:role=frontend"),
						nsLabel,
					),
				),
				L4: api.PortRules{{
					Ports: []api.PortProtocol{{Port: "80", Protocol: api.ProtoTCP}},
				}},
			}},
		},
		{
			// CNP with Spec containing both ingress (FromEndpoints + L7) and egress
			// (ToCIDR, ToCIDRSet) rules produces one entry per direction.
			name: "CNP with Spec - ingress L7 and multiple egress rules",
			cnp: &ciliumv2.CiliumNetworkPolicy{
				ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name, UID: uid},
				Spec: &api.Rule{
					EndpointSelector: subjectES,
					Ingress: []api.IngressRule{{
						IngressCommonRule: api.IngressCommonRule{
							FromEndpoints: []api.EndpointSelector{
								api.NewESFromLabels(labels.ParseSelectLabel("role=frontend")),
							},
						},
						ToPorts: []api.PortRule{{
							Ports: []api.PortProtocol{{Port: "80", Protocol: api.ProtoTCP}},
							Rules: &api.L7Rules{HTTP: []api.PortRuleHTTP{{Path: "/public", Method: "GET"}}},
						}},
					}},
					Egress: []api.EgressRule{
						{
							EgressCommonRule: api.EgressCommonRule{
								ToCIDR: []api.CIDR{"10.0.0.1"},
							},
						},
						{
							EgressCommonRule: api.EgressCommonRule{
								ToCIDRSet: []api.CIDRRule{{Cidr: "10.0.0.0/8", ExceptCIDRs: []api.CIDR{"10.96.0.0/12"}}},
							},
						},
					},
				},
			},
			want: types.PolicyEntries{
				{
					Tier:        types.Normal,
					Subject:     types.NewLabelSelector(subjectESWithNS),
					Node:        false,
					Labels:      ruleLabels,
					DefaultDeny: true,
					Ingress:     true,
					Verdict:     types.Allow,
					L3: types.ToSelectors(
						api.NewESFromLabels(
							labels.ParseSelectLabel("any:role=frontend"),
							nsLabel,
						),
					),
					L4: api.PortRules{{
						Ports: []api.PortProtocol{{Port: "80", Protocol: api.ProtoTCP}},
						Rules: &api.L7Rules{HTTP: []api.PortRuleHTTP{{Path: "/public", Method: "GET"}}},
					}},
				},
				{
					Tier:        types.Normal,
					Subject:     types.NewLabelSelector(subjectESWithNS),
					Node:        false,
					Labels:      ruleLabels,
					DefaultDeny: true,
					Ingress:     false,
					Verdict:     types.Allow,
					L3:          types.ToSelectors(api.CIDR("10.0.0.1")),
					L4:          api.PortRules{},
				},
				{
					Tier:        types.Normal,
					Subject:     types.NewLabelSelector(subjectESWithNS),
					Node:        false,
					Labels:      ruleLabels,
					DefaultDeny: true,
					Ingress:     false,
					Verdict:     types.Allow,
					L3:          types.ToSelectors(api.CIDRRule{Cidr: "10.0.0.0/8", ExceptCIDRs: []api.CIDR{"10.96.0.0/12"}}),
					L4:          api.PortRules{},
				},
			},
		},
		{
			// CNP with Specs (plural) processes each rule independently and
			// concatenates their entries.
			name: "CNP with Specs - two independent rules",
			cnp: &ciliumv2.CiliumNetworkPolicy{
				ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name, UID: uid},
				Specs: api.Rules{
					{
						EndpointSelector: subjectES,
						Ingress: []api.IngressRule{{
							IngressCommonRule: api.IngressCommonRule{
								FromCIDR: []api.CIDR{"10.0.0.0/8"},
							},
						}},
					},
					{
						EndpointSelector: subjectES,
						Egress: []api.EgressRule{{
							EgressCommonRule: api.EgressCommonRule{
								ToCIDR: []api.CIDR{"192.168.1.0/24"},
							},
						}},
					},
				},
			},
			want: types.PolicyEntries{
				{
					Tier:        types.Normal,
					Subject:     types.NewLabelSelector(subjectESWithNS),
					Node:        false,
					Labels:      ruleLabels,
					DefaultDeny: true,
					Ingress:     true,
					Verdict:     types.Allow,
					L3:          types.ToSelectors(api.CIDR("10.0.0.0/8")),
					L4:          api.PortRules{},
				},
				{
					Tier:        types.Normal,
					Subject:     types.NewLabelSelector(subjectESWithNS),
					Node:        false,
					Labels:      ruleLabels,
					DefaultDeny: true,
					Ingress:     false,
					Verdict:     types.Allow,
					L3:          types.ToSelectors(api.CIDR("192.168.1.0/24")),
					L4:          api.PortRules{},
				},
			},
		},
		{
			// A CNP with both Spec and Specs produces entries from both.
			name: "CNP with both Spec and Specs",
			cnp: &ciliumv2.CiliumNetworkPolicy{
				ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name, UID: uid},
				Spec: &api.Rule{
					EndpointSelector: subjectES,
					Ingress: []api.IngressRule{{
						IngressCommonRule: api.IngressCommonRule{
							FromCIDR: []api.CIDR{"10.0.0.0/8"},
						},
					}},
				},
				Specs: api.Rules{{
					EndpointSelector: subjectES,
					Egress: []api.EgressRule{{
						EgressCommonRule: api.EgressCommonRule{
							ToCIDR: []api.CIDR{"192.168.1.0/24"},
						},
					}},
				}},
			},
			want: types.PolicyEntries{
				{
					Tier:        types.Normal,
					Subject:     types.NewLabelSelector(subjectESWithNS),
					Node:        false,
					Labels:      ruleLabels,
					DefaultDeny: true,
					Ingress:     true,
					Verdict:     types.Allow,
					L3:          types.ToSelectors(api.CIDR("10.0.0.0/8")),
					L4:          api.PortRules{},
				},
				{
					Tier:        types.Normal,
					Subject:     types.NewLabelSelector(subjectESWithNS),
					Node:        false,
					Labels:      ruleLabels,
					DefaultDeny: true,
					Ingress:     false,
					Verdict:     types.Allow,
					L3:          types.ToSelectors(api.CIDR("192.168.1.0/24")),
					L4:          api.PortRules{},
				},
			},
		},
		{
			// A CCNP (no namespace) uses the CiliumClusterwideNetworkPolicy label
			// and does not inject a namespace into the subject selector.
			name: "CCNP - clusterwide policy with egress rule",
			cnp: &ciliumv2.CiliumNetworkPolicy{
				ObjectMeta: metav1.ObjectMeta{Name: name, UID: uid},
				Spec: &api.Rule{
					EndpointSelector: subjectES,
					Egress: []api.EgressRule{{
						EgressCommonRule: api.EgressCommonRule{
							ToCIDR: []api.CIDR{"10.0.0.0/8"},
						},
					}},
				},
			},
			want: types.PolicyEntries{{
				Tier:    types.Normal,
				Subject: types.NewLabelSelector(subjectES),
				Node:    false,
				// No namespace in labels for clusterwide policy
				Labels:      clusterwideLabels,
				DefaultDeny: true,
				Ingress:     false,
				Verdict:     types.Allow,
				L3:          types.ToSelectors(api.CIDR("10.0.0.0/8")),
				L4:          api.PortRules{},
			}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Use empty clusterName so cluster labels are not injected, keeping
			// assertions focused on namespace and policy-label behavior.
			entries := ParseCiliumNetworkPolicy(logger, "", tt.cnp)
			require.Equal(t, tt.want, entries)
		})
	}
}
