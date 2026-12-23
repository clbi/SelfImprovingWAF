package rules

import (
	"errors"
	"fmt"
	"net/netip"
	"time"
)

// Mode is the approval mode of an app.
type Mode string

const (
	// ModeApprove enforces nothing until a person approves it.
	ModeApprove Mode = "approve"
	// ModeAuto lets a tightening learned rule activate itself once there is
	// enough evidence. Loosening still needs approval.
	ModeAuto Mode = "auto"
)

// Config configures the engine.
type Config struct {
	// Interval is how often the engine syncs with the map. The default is a minute.
	Interval time.Duration
	Apps     map[string]AppConfig
	// OnBlock is called for every request that a rule stops, if it is set. It
	// must return quickly and be safe for concurrent use.
	OnBlock func(Block)
	// OnChange is called when something has happened to a rule, with the new
	// line in its history. It has the same limits as OnBlock, and must not call
	// the engine.
	OnChange func(app, id string, entry Entry)
}

// Block is a request that was stopped. Like the log, it has no values from the
// request except its path.
type Block struct {
	ID     string // also shown to the visitor
	Time   time.Time
	App    string
	Client string // IP address
	Host   string
	Method string
	Path   string
	// UserAgent is whatever the visitor says.
	UserAgent string
	Status    int // what the visitor got
	// Rule is empty when the request could not be read, and was stopped because
	// an access rule might have applied to it.
	Rule string
	Kind Kind
}

// AppConfig configures the rules of one app. A zero value means the default.
type AppConfig struct {
	// Mode defaults to ModeApprove.
	Mode Mode

	// A rule activates itself in auto mode when its endpoint has been observed
	// for MinObserved (default 7 days) from MinSources independent sources
	// (default 20), and fewer than 3 independent sources have spoken against
	// the rule in shadow for ShadowQuiet (default 24 hours).
	MinObserved time.Duration
	MinSources  int
	ShadowQuiet time.Duration

	// An endpoint counts as relearned when it has been observed for
	// RelearnPeriod (default 24 hours) after an update, from MinSources
	// sources.
	RelearnPeriod time.Duration
	// ReminderAfter is how long a rule may stay paused before a new
	// notification. The default is 7 days.
	ReminderAfter time.Duration

	// Headroom widens learned ranges and lengths by this share, since what has
	// been observed is rarely the extreme. The default is 0.5. A negative
	// value means no headroom.
	Headroom float64

	// AccessNetworks may reach the paths of new access rules. The default is
	// loopback and private networks.
	AccessNetworks []netip.Prefix
}

var defaultAccessNetworks = []netip.Prefix{
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("fc00::/7"),
}

func (c Config) withDefaults() (Config, error) {
	if c.Interval < 0 {
		return c, errors.New("rules: negative interval")
	}
	if c.Interval == 0 {
		c.Interval = time.Minute
	}
	apps := make(map[string]AppConfig, len(c.Apps))
	for name, app := range c.Apps {
		app, err := app.withDefaults()
		if err != nil {
			return c, fmt.Errorf("rules: app %q: %w", name, err)
		}
		apps[name] = app
	}
	c.Apps = apps
	return c, nil
}

// objectors is how many independent sources it takes to keep a rule from
// activating itself. If one were enough, anyone could keep the protection off
// by sending an odd request now and then.
func (a AppConfig) objectors() int { return min(a.MinSources, maxObjectors) }

const maxObjectors = 3

func (a AppConfig) withDefaults() (AppConfig, error) {
	switch a.Mode {
	case "":
		a.Mode = ModeApprove
	case ModeApprove, ModeAuto:
	default:
		return a, fmt.Errorf("unknown approval mode %q", a.Mode)
	}
	for _, d := range []struct {
		value *time.Duration
		def   time.Duration
	}{
		{&a.MinObserved, 7 * 24 * time.Hour},
		{&a.ShadowQuiet, 24 * time.Hour},
		{&a.RelearnPeriod, 24 * time.Hour},
		{&a.ReminderAfter, 7 * 24 * time.Hour},
	} {
		if *d.value < 0 {
			return a, errors.New("negative duration")
		}
		if *d.value == 0 {
			*d.value = d.def
		}
	}
	if a.MinSources < 0 {
		return a, errors.New("negative number of sources")
	}
	if a.MinSources == 0 {
		a.MinSources = 20
	}
	if a.Headroom == 0 {
		a.Headroom = 0.5
	}
	a.Headroom = max(a.Headroom, 0)
	if len(a.AccessNetworks) == 0 {
		a.AccessNetworks = defaultAccessNetworks
	}
	networks := make([]netip.Prefix, len(a.AccessNetworks))
	for i, p := range a.AccessNetworks {
		if !p.IsValid() {
			return a, errors.New("invalid access network")
		}
		networks[i] = p.Masked()
	}
	a.AccessNetworks = networks
	return a, nil
}
