package config

import (
	"fmt"
	"net/netip"

	"go.yaml.in/yaml/v3"
)

// Network is a range such as 10.0.0.0/8, or a single address.
type Network netip.Prefix

// UnmarshalYAML accepts both forms.
func (n *Network) UnmarshalYAML(node *yaml.Node) error {
	var s string
	if err := node.Decode(&s); err != nil {
		return err
	}
	p, err := netip.ParsePrefix(s)
	if err != nil {
		addr, addrErr := netip.ParseAddr(s)
		if addrErr != nil || addr.Zone() != "" {
			return fmt.Errorf("line %d: %q is not an IP address or a network such as 10.0.0.0/8", node.Line, s)
		}
		addr = addr.Unmap()
		p = netip.PrefixFrom(addr, addr.BitLen())
	}
	*n = Network(p.Masked())
	return nil
}

// TrustedNetworks returns the networks of the proxies in front of the WAF.
func (c *Config) TrustedNetworks() []netip.Prefix {
	networks := make([]netip.Prefix, len(c.TrustedProxies))
	for i, n := range c.TrustedProxies {
		networks[i] = netip.Prefix(n)
	}
	return networks
}

func (c *Config) validateTrustedProxies() []error {
	var errs []error
	for _, p := range c.TrustedNetworks() {
		switch {
		case p.Bits() == 0:
			errs = append(errs, fmt.Errorf("trusted_proxies: %s trusts everyone, so any visitor could fake its address", p))
		case p.Addr().Is4In6():
			errs = append(errs, fmt.Errorf("trusted_proxies: write %s as an IPv4 network", p))
		}
	}
	return errs
}
