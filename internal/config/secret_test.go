package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

func TestSecretResolves(t *testing.T) {
	file := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(file, []byte("from-file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("WAF_TEST_TOKEN", "from-env")
	for in, want := range map[string]string{
		"{file: " + file + "}":  "from-file",
		"{env: WAF_TEST_TOKEN}": "from-env",
	} {
		var s Secret
		if err := yaml.Unmarshal([]byte(in), &s); err != nil {
			t.Fatal(err)
		}
		if got, err := s.Resolve(); err != nil || got != want {
			t.Errorf("%s resolved to %q, %v; want %q", in, got, err, want)
		}
	}
}

func TestSecretMissingIsAnError(t *testing.T) {
	for _, s := range []Secret{{}, {Env: "WAF_TEST_UNSET"}, {File: filepath.Join(t.TempDir(), "none")}} {
		if _, err := s.Resolve(); err == nil {
			t.Errorf("%+v resolved without an error", s)
		}
	}
}

func TestSecretRejectsPlainValueWithoutRepeatingIt(t *testing.T) {
	for _, in := range []string{"hunter2", "{value: hunter2}", "[hunter2]", "{file: a, env: hunter2}"} {
		var s Secret
		err := yaml.Unmarshal([]byte(in), &s)
		if err == nil {
			t.Errorf("%s was accepted", in)
		} else if strings.Contains(err.Error(), "hunter2") {
			t.Errorf("the error repeats the secret: %v", err)
		}
	}
}
