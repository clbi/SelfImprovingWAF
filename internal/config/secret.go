package config

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Secret refers to a value that is kept outside the configuration file, so that
// the file can be shown and stored without giving the value away. It is written
// as {file: /run/secrets/token} or {env: WAF_TOKEN}.
type Secret struct {
	File string `yaml:"file,omitempty"`
	Env  string `yaml:"env,omitempty"`
}

// UnmarshalYAML accepts only references, and never repeats what was written.
func (s *Secret) UnmarshalYAML(node *yaml.Node) error {
	problem := fmt.Errorf("line %d: a secret must be written as {file: PATH} or {env: NAME}, not as the value itself", node.Line)
	if node.Kind != yaml.MappingNode || len(node.Content) != 2 {
		return problem
	}
	key, value := node.Content[0].Value, node.Content[1]
	if value.Kind != yaml.ScalarNode || value.Value == "" {
		return problem
	}
	switch key {
	case "file":
		*s = Secret{File: value.Value}
	case "env":
		*s = Secret{Env: value.Value}
	default:
		return problem
	}
	return nil
}

// IsZero reports whether no secret is configured.
func (s Secret) IsZero() bool { return s == Secret{} }

// Resolve reads the value. Trailing line breaks in a file are dropped. A secret
// that is missing or empty is an error.
func (s Secret) Resolve() (string, error) {
	switch {
	case s.File != "":
		data, err := os.ReadFile(s.File)
		if err != nil {
			return "", fmt.Errorf("read secret: %w", err)
		}
		value := strings.TrimRight(string(data), "\r\n")
		if value == "" {
			return "", fmt.Errorf("the secret file %s is empty", s.File)
		}
		return value, nil
	case s.Env != "":
		value := os.Getenv(s.Env)
		if value == "" {
			return "", fmt.Errorf("the environment variable %s is not set or empty", s.Env)
		}
		return value, nil
	}
	return "", errors.New("no secret is configured")
}
