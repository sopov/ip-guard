package rules

import (
	"errors"
	"fmt"
	"go4.org/netipx"
	"gopkg.in/yaml.v3"
	"net/netip"
	"os"
	"sync/atomic"
)

type Action string

const (
	ActionAllow Action = "allow"
	ActionDeny  Action = "deny"
)

type Config struct {
	DefaultAction Action   `yaml:"default_action"` // "allow" or "deny"
	Whitelist     []string `yaml:"whitelist,omitempty"`
	Blacklist     []string `yaml:"blacklist,omitempty"`
}

type compiled struct {
	DefaultAllow bool
	AllowSet     *netipx.IPSet
	DenySet      *netipx.IPSet
}

func (c *compiled) Decide(a netip.Addr) (bool, error) {
	if !a.IsValid() {
		return false, errors.New("bad ip")
	}
	if c.AllowSet != nil && c.AllowSet.Contains(a) {
		return true, nil
	}
	if c.DenySet != nil && c.DenySet.Contains(a) {
		return false, nil
	}
	return c.DefaultAllow, nil
}

func (c *compiled) ExportAllow() []string {

	out := make([]string, 0)
	if c.AllowSet != nil {
		for _, p := range c.AllowSet.Prefixes() {
			out = append(out, p.String())
		}
	}
	return out
}

func (c *compiled) ExportDeny() []string {
	out := make([]string, 0)
	if c.DenySet != nil {
		for _, p := range c.DenySet.Prefixes() {
			out = append(out, p.String())
		}
	}
	return out
}

type Store struct {
	path    string
	current atomic.Pointer[compiled]
}

func buildSet(list []string) (*netipx.IPSet, error) {
	var b netipx.IPSetBuilder
	for _, ip := range list {
		p, err := netip.ParsePrefix(ip)
		if err != nil {
			return nil, err
		}
		b.AddPrefix(p)
	}
	set, err := b.IPSet()
	return set, err
}

func compile(c Config) (*compiled, error) {
	defAllow := c.DefaultAction == ActionAllow
	allowSet, err := buildSet(c.Whitelist)
	if err != nil {
		return nil, err
	}
	denySet, err := buildSet(c.Blacklist)
	if err != nil {
		return nil, err
	}
	return &compiled{
		DefaultAllow: defAllow,
		AllowSet:     allowSet,
		DenySet:      denySet,
	}, nil
}
func NewStore(path string) (*Store, error) {
	s := &Store{path: path}
	if err := s.Reload(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store) Decide(a netip.Addr) (bool, error) {
	c := s.current.Load()
	if c == nil {
		return false, fmt.Errorf("no compiled rules loaded")
	}

	return c.Decide(a)

}
func (s *Store) Reload() error {
	raw, err := os.ReadFile(s.path)
	if err != nil {
		return err
	}
	var cfg Config
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		return err
	}

	if err := cfg.Validate(); err != nil {
		return fmt.Errorf("config validation failed: %w", err)
	}

	comp, err := compile(cfg)
	if err != nil {
		return err
	}
	s.current.Store(comp)
	return nil
}

func (c *Config) Validate() error {
	switch c.DefaultAction {
	case ActionAllow, ActionDeny:
		return nil
	default:
		return fmt.Errorf("invalid default_action: %s", c.DefaultAction)
	}
}

func (s *Store) Current() *compiled {
	return s.current.Load()
}
