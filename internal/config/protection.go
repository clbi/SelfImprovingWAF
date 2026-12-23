package config

import "github.com/clbi/SelfImprovingWAF/internal/crs"

// Protection controls the core rules, which block known attacks. Fields that
// are left out get the defaults of crs.Config.
type Protection struct {
	// Mode is block (the default), detect, which only logs, or off.
	Mode string `yaml:"mode"`
	// ParanoiaLevel is 1 to 4. Higher levels catch more, and block more
	// legitimate traffic.
	ParanoiaLevel int `yaml:"paranoia_level"`
	// RequestBodyLimit is the largest request body in bytes.
	RequestBodyLimit int `yaml:"request_body_limit"`
	// AllowedMethods replaces the allowed HTTP methods.
	AllowedMethods []string `yaml:"allowed_methods"`
	// ExtraContentTypes are allowed for request bodies.
	ExtraContentTypes []string `yaml:"extra_content_types"`
	// InspectResponses also looks for leaks in responses, which delays them.
	InspectResponses bool `yaml:"inspect_responses"`
	// Exclusions switch rules off where they block legitimate traffic.
	Exclusions []Exclusion `yaml:"exclusions"`
}

// Exclusion switches core rules off for a part of an app.
type Exclusion struct {
	// Path covers that path and everything below it. Empty covers the app.
	Path string `yaml:"path"`
	// Rules are the rule IDs from the log. Without them, every rule is switched
	// off for Params, which are then needed.
	Rules []int `yaml:"rules"`
	// Params limits the exclusion to these request parameters.
	Params []string `yaml:"params"`
	// Bodies are content types whose bodies are not inspected, such as files.
	Bodies []string `yaml:"bodies"`
}

// CoreRules returns the settings for the core rules.
func (p Protection) CoreRules() crs.Config {
	cfg := crs.Config{
		Mode:              crs.Mode(p.Mode),
		ParanoiaLevel:     p.ParanoiaLevel,
		RequestBodyLimit:  p.RequestBodyLimit,
		AllowedMethods:    p.AllowedMethods,
		ExtraContentTypes: p.ExtraContentTypes,
		InspectResponses:  p.InspectResponses,
	}
	for _, e := range p.Exclusions {
		cfg.Exclusions = append(cfg.Exclusions, crs.Exclusion(e))
	}
	return cfg
}
