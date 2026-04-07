// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package utils

import (
	"encoding/json"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8sTypes "k8s.io/apimachinery/pkg/types"

	ciliumv2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
	"github.com/cilium/cilium/pkg/option"
	"github.com/cilium/cilium/pkg/policy/api"
	"github.com/cilium/hive/hivetest"
	"github.com/stretchr/testify/require"
)

// TestClusterName is the cluster name used in all benchmarks.
const TestClusterName = "test-cluster"

const (
	testNamespace  = "default"
	testPolicyName = "test-policy"
	testUID        = k8sTypes.UID("bench-uid-1234")
)

func makeCNP(name, namespace string, spec *api.Rule, specs api.Rules) *ciliumv2.CiliumNetworkPolicy {
	return &ciliumv2.CiliumNetworkPolicy{
		TypeMeta: metav1.TypeMeta{
			APIVersion: "cilium.io/v2",
			Kind:       "CiliumNetworkPolicy",
		},
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: namespace,
			UID:       testUID,
		},
		Spec:  spec,
		Specs: specs,
	}
}

func NewTestCNP() *ciliumv2.CiliumNetworkPolicy {
	return makeCNP(testPolicyName, testNamespace, &api.Rule{
		EndpointSelector: api.NewESFromMatchRequirements(
			map[string]string{"app": "backend"},
			nil,
		),
		Ingress: []api.IngressRule{
			{
				IngressCommonRule: api.IngressCommonRule{
					FromEndpoints: []api.EndpointSelector{
						api.NewESFromMatchRequirements(
							map[string]string{"app": "frontend"},
							nil,
						),
					},
				},
				ToPorts: api.PortRules{
					{
						Ports: []api.PortProtocol{
							{Port: "80", Protocol: api.ProtoTCP},
						},
					},
				},
			},
		},
	}, nil)
}

// NewBasicCNP returns a policy with ingress + egress rules using endpoint
// selectors, entities, and a CIDR deny rule.
func NewBasicCNP() *ciliumv2.CiliumNetworkPolicy {
	return makeCNP(testPolicyName, testNamespace, &api.Rule{
		EndpointSelector: api.NewESFromMatchRequirements(
			map[string]string{"app": "api-server", "tier": "backend"},
			nil,
		),
		Ingress: []api.IngressRule{
			{
				IngressCommonRule: api.IngressCommonRule{
					FromEndpoints: []api.EndpointSelector{
						api.NewESFromMatchRequirements(map[string]string{"app": "web"}, nil),
						api.NewESFromMatchRequirements(map[string]string{"app": "mobile"}, nil),
					},
				},
				ToPorts: api.PortRules{
					{Ports: []api.PortProtocol{
						{Port: "8080", Protocol: api.ProtoTCP},
						{Port: "8443", Protocol: api.ProtoTCP},
					}},
				},
			},
			{
				IngressCommonRule: api.IngressCommonRule{
					FromEntities: api.EntitySlice{api.EntityHost},
				},
				ToPorts: api.PortRules{
					{Ports: []api.PortProtocol{{Port: "9090", Protocol: api.ProtoTCP}}},
				},
			},
		},
		IngressDeny: []api.IngressDenyRule{
			{
				IngressCommonRule: api.IngressCommonRule{
					FromCIDRSet: api.CIDRRuleSlice{
						{Cidr: "10.0.0.0/8", ExceptCIDRs: []api.CIDR{"10.1.0.0/16"}},
					},
				},
			},
		},
		Egress: []api.EgressRule{
			{
				EgressCommonRule: api.EgressCommonRule{
					ToEndpoints: []api.EndpointSelector{
						api.NewESFromMatchRequirements(map[string]string{"app": "postgres"}, nil),
					},
				},
				ToPorts: api.PortRules{
					{Ports: []api.PortProtocol{{Port: "5432", Protocol: api.ProtoTCP}}},
				},
			},
			{
				EgressCommonRule: api.EgressCommonRule{
					ToEntities: api.EntitySlice{api.EntityWorld},
				},
				ToPorts: api.PortRules{
					{Ports: []api.PortProtocol{{Port: "443", Protocol: api.ProtoTCP}}},
				},
			},
		},
	}, nil)
}

// NewComplexCNP returns a policy with 3 Specs entries covering endpoint selectors,
// entities, CIDRs, FQDN rules, and node selectors across all rule directions.
func NewComplexCNP() *ciliumv2.CiliumNetworkPolicy {
	spec1 := &api.Rule{
		EndpointSelector: api.NewESFromMatchRequirements(
			map[string]string{"app": "service-a"},
			nil,
		),
		Ingress: []api.IngressRule{
			{
				IngressCommonRule: api.IngressCommonRule{
					FromEndpoints: []api.EndpointSelector{
						api.NewESFromMatchRequirements(map[string]string{"app": "client-1"}, nil),
						api.NewESFromMatchRequirements(map[string]string{"app": "client-2"}, nil),
						api.NewESFromMatchRequirements(map[string]string{"app": "client-3"}, nil),
					},
				},
				ToPorts: api.PortRules{
					{Ports: []api.PortProtocol{{Port: "80", Protocol: api.ProtoTCP}}},
				},
			},
			{
				IngressCommonRule: api.IngressCommonRule{
					FromCIDR: api.CIDRSlice{"192.168.0.0/16", "172.16.0.0/12"},
				},
				ToPorts: api.PortRules{
					{Ports: []api.PortProtocol{{Port: "443", Protocol: api.ProtoTCP}}},
				},
			},
			{
				IngressCommonRule: api.IngressCommonRule{
					FromEntities: api.EntitySlice{api.EntityCluster, api.EntityHost},
				},
			},
		},
		IngressDeny: []api.IngressDenyRule{
			{
				IngressCommonRule: api.IngressCommonRule{
					FromCIDRSet: api.CIDRRuleSlice{
						{Cidr: "0.0.0.0/0", ExceptCIDRs: []api.CIDR{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"}},
					},
				},
			},
		},
		Egress: []api.EgressRule{
			{
				EgressCommonRule: api.EgressCommonRule{
					ToEndpoints: []api.EndpointSelector{
						api.NewESFromMatchRequirements(map[string]string{"app": "db-primary"}, nil),
						api.NewESFromMatchRequirements(map[string]string{"app": "db-replica"}, nil),
					},
				},
				ToPorts: api.PortRules{
					{Ports: []api.PortProtocol{{Port: "5432", Protocol: api.ProtoTCP}}},
				},
			},
			{
				// FQDNs must be in a separate rule from ToEntities.
				ToFQDNs: []api.FQDNSelector{
					{MatchName: "api.example.com"},
					{MatchName: "cdn.example.com"},
				},
				ToPorts: api.PortRules{
					{Ports: []api.PortProtocol{{Port: "443", Protocol: api.ProtoTCP}}},
				},
			},
			{
				EgressCommonRule: api.EgressCommonRule{
					ToEntities: api.EntitySlice{api.EntityWorld},
				},
				ToPorts: api.PortRules{
					{Ports: []api.PortProtocol{{Port: "80", Protocol: api.ProtoTCP}}},
				},
			},
		},
		EgressDeny: []api.EgressDenyRule{
			{
				EgressCommonRule: api.EgressCommonRule{
					ToCIDRSet: api.CIDRRuleSlice{
						{Cidr: "169.254.0.0/16"},
					},
				},
			},
		},
	}

	spec2 := &api.Rule{
		EndpointSelector: api.NewESFromMatchRequirements(
			map[string]string{"app": "service-b", "env": "prod"},
			nil,
		),
		Ingress: []api.IngressRule{
			{
				IngressCommonRule: api.IngressCommonRule{
					FromEndpoints: []api.EndpointSelector{
						api.NewESFromMatchRequirements(map[string]string{"role": "monitoring"}, nil),
					},
				},
				ToPorts: api.PortRules{
					{Ports: []api.PortProtocol{
						{Port: "9090", Protocol: api.ProtoTCP},
						{Port: "9091", Protocol: api.ProtoTCP},
					}},
				},
			},
		},
		Egress: []api.EgressRule{
			{
				EgressCommonRule: api.EgressCommonRule{
					ToEntities: api.EntitySlice{api.EntityKubeAPIServer},
				},
				ToPorts: api.PortRules{
					{Ports: []api.PortProtocol{{Port: "6443", Protocol: api.ProtoTCP}}},
				},
			},
			{
				EgressCommonRule: api.EgressCommonRule{
					ToCIDR: api.CIDRSlice{"10.96.0.0/12"},
				},
				ToPorts: api.PortRules{
					{Ports: []api.PortProtocol{
						{Port: "53", Protocol: api.ProtoUDP},
						{Port: "53", Protocol: api.ProtoTCP},
					}},
				},
			},
		},
	}

	spec3 := &api.Rule{
		EndpointSelector: api.NewESFromMatchRequirements(
			map[string]string{"app": "service-c"},
			nil,
		),
		Ingress: []api.IngressRule{
			{
				IngressCommonRule: api.IngressCommonRule{
					FromEndpoints: []api.EndpointSelector{
						api.NewESFromMatchRequirements(map[string]string{"app": "ingress-controller"}, nil),
					},
				},
				ToPorts: api.PortRules{
					{Ports: []api.PortProtocol{{Port: "8080", Protocol: api.ProtoTCP}}},
				},
			},
			{
				// FromCIDRSet must be in a separate rule from FromEndpoints.
				IngressCommonRule: api.IngressCommonRule{
					FromCIDRSet: api.CIDRRuleSlice{
						{Cidr: "10.0.0.0/8"},
					},
				},
				ToPorts: api.PortRules{
					{Ports: []api.PortProtocol{{Port: "8080", Protocol: api.ProtoTCP}}},
				},
			},
		},
		Egress: []api.EgressRule{
			{
				EgressCommonRule: api.EgressCommonRule{
					ToEndpoints: []api.EndpointSelector{
						api.NewESFromMatchRequirements(map[string]string{"app": "redis"}, nil),
						api.NewESFromMatchRequirements(map[string]string{"app": "memcached"}, nil),
						api.NewESFromMatchRequirements(map[string]string{"app": "kafka"}, nil),
					},
				},
				ToPorts: api.PortRules{
					{Ports: []api.PortProtocol{
						{Port: "6379", Protocol: api.ProtoTCP},
						{Port: "11211", Protocol: api.ProtoTCP},
						{Port: "9092", Protocol: api.ProtoTCP},
					}},
				},
			},
		},
	}

	return makeCNP(testPolicyName, testNamespace, nil, api.Rules{spec1, spec2, spec3})
}

func BenchmarkCNPParsing(b *testing.B) {
	option.Config.EnableNonDefaultDenyPolicies = true
	option.Config.EnableNodeSelectorLabels = true

	logger := hivetest.Logger(b)
	b.ReportAllocs()

	cnps := []*ciliumv2.CiliumNetworkPolicy{
		NewTestCNP(),
		NewBasicCNP(),
		NewComplexCNP(),
	}

	b.Run("ParseAndConvert", func(b *testing.B) {
		b.ResetTimer() // Exclude setup time
		for b.Loop() {
			for _, cnp := range cnps {
				cnpCopy := cnp.DeepCopy()
				rules, _ := cnpCopy.Parse(logger, TestClusterName)
				_ = RulesToPolicyEntries(rules)
			}
		}
	})

	b.Run("ParseV2", func(b *testing.B) {
		b.ResetTimer() // Exclude setup time
		for b.Loop() {
			for _, cnp := range cnps {
				_ = cnp.Validate()
				_ = ParseCiliumNetworkPolicy(logger, TestClusterName, cnp.DeepCopy())
			}
		}
	})
}

func marshalCNP(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

func unmarshalCNP(data []byte) *ciliumv2.CiliumNetworkPolicy {
	var cnp ciliumv2.CiliumNetworkPolicy
	if err := json.Unmarshal(data, &cnp); err != nil {
		return nil
	}
	return &cnp
}

func FuzzDifferentialCNPParsing(f *testing.F) {
	logger := hivetest.Logger(f)

	f.Add(marshalCNP(NewTestCNP()))
	f.Add(marshalCNP(NewBasicCNP()))
	f.Add(marshalCNP(NewComplexCNP()))

	f.Fuzz(func(t *testing.T, cnpJSON []byte) {
		cnp := unmarshalCNP(cnpJSON)
		if cnp == nil {
			t.Skip()
			return
		}

		v1Rules, v1Err := cnp.DeepCopy().Parse(logger, TestClusterName)
		v2Err := cnp.Validate()

		require.Equal(t, v1Err == nil, v2Err == nil)
		if v1Err != nil {
			t.Skip()
			return
		}

		v1Entries := RulesToPolicyEntries(v1Rules)
		v2Entries := ParseCiliumNetworkPolicy(logger, TestClusterName, cnp.DeepCopy())

		require.Equal(t, v1Entries, v2Entries)
	})
}
