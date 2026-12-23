package config

// defaultVisitorLimit leaves room for an office behind one address.
const defaultVisitorLimit = 512

// Limits protect the WAF and the apps from visitors who use too much.
type Limits struct {
	// PerVisitor is how many connections, and how many requests in progress, one
	// address can have at the same time. IPv6 addresses in the same /64 count
	// as one. The default is 512, and a negative number means no limit.
	PerVisitor int `yaml:"per_visitor"`
}
