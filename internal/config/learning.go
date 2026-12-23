package config

import (
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/clbi/SelfImprovingWAF/internal/appmap"
	"github.com/clbi/SelfImprovingWAF/internal/rules"
)

// maxSources is where the map stops counting independent sources.
const maxSources = 32

// Learning controls how an app's map is learned. Fields that are left out get
// the defaults of appmap.Config.
type Learning struct {
	// MinSources is how many independent sources must show something before it
	// counts as normal.
	MinSources int `yaml:"min_sources"`
	// MinRequests is how many accepted requests an endpoint needs.
	MinRequests int `yaml:"min_requests"`
	// ExamplesPerEndpoint limits the stored examples. Negative means none.
	ExamplesPerEndpoint int `yaml:"examples_per_endpoint"`
	// Retention is how long examples and values are kept.
	Retention time.Duration `yaml:"retention"`
}

func (l Learning) validate() []error {
	var errs []error
	if l.MinSources < 0 || l.MinSources > maxSources {
		errs = append(errs, fmt.Errorf("learning.min_sources must be at most %d", maxSources))
	}
	if l.MinRequests < 0 || l.Retention < 0 {
		errs = append(errs, errors.New("learning: min_requests and retention cannot be negative"))
	}
	return errs
}

// MapConfig returns the settings for the app's map, without its directory.
func (a App) MapConfig() appmap.Config {
	return appmap.Config{
		App:                 a.Name,
		MinSources:          a.Learning.MinSources,
		MinRequests:         a.Learning.MinRequests,
		ExamplesPerEndpoint: a.Learning.ExamplesPerEndpoint,
		Retention:           a.Learning.Retention,
	}
}

// Rules controls the rules of an app. Fields that are left out get the
// defaults of rules.AppConfig.
type Rules struct {
	// Approval is approve (the default), where a person approves every rule,
	// or auto, where a rule that tightens the protection can activate itself.
	Approval string `yaml:"approval"`
	// MinObserved, MinSources and ShadowQuiet are what a rule needs before it
	// activates itself.
	MinObserved time.Duration `yaml:"min_observed"`
	MinSources  int           `yaml:"min_sources"`
	ShadowQuiet time.Duration `yaml:"shadow_quiet"`
	// RelearnPeriod is how long a changed endpoint is observed before its
	// rules come back.
	RelearnPeriod time.Duration `yaml:"relearn_period"`
	// ReminderAfter is how long rules can be paused before a reminder.
	ReminderAfter time.Duration `yaml:"reminder_after"`
	// Headroom widens learned ranges by this share. Negative means none.
	Headroom float64 `yaml:"headroom"`
	// AccessNetworks may reach pages such as /admin when an access rule is
	// approved.
	AccessNetworks []netip.Prefix `yaml:"access_networks"`
}

// Mode returns the approval mode.
func (r Rules) Mode() rules.Mode {
	if r.Approval == "" {
		return rules.ModeApprove
	}
	return rules.Mode(r.Approval)
}

func (r Rules) validate() []error {
	var errs []error
	if m := r.Mode(); m != rules.ModeApprove && m != rules.ModeAuto {
		errs = append(errs, fmt.Errorf("rules.approval: %q is not approve or auto", r.Approval))
	}
	if r.MinSources < 0 || r.MinSources > maxSources {
		errs = append(errs, fmt.Errorf("rules.min_sources must be at most %d", maxSources))
	}
	if min(r.MinObserved, r.ShadowQuiet, r.RelearnPeriod, r.ReminderAfter) < 0 {
		errs = append(errs, errors.New("rules: times cannot be negative"))
	}
	return errs
}

// RulesConfig returns the settings for the rule engine.
func (c *Config) RulesConfig() rules.Config {
	cfg := rules.Config{Interval: c.RuleInterval, Apps: map[string]rules.AppConfig{}}
	for _, app := range c.Apps {
		cfg.Apps[app.Name] = rules.AppConfig{
			Mode:           app.Rules.Mode(),
			MinObserved:    app.Rules.MinObserved,
			MinSources:     app.Rules.MinSources,
			ShadowQuiet:    app.Rules.ShadowQuiet,
			RelearnPeriod:  app.Rules.RelearnPeriod,
			ReminderAfter:  app.Rules.ReminderAfter,
			Headroom:       app.Rules.Headroom,
			AccessNetworks: app.Rules.AccessNetworks,
		}
	}
	return cfg
}
