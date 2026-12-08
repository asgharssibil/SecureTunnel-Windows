package service

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
)

// These cases are platform-independent: they cover the strict JSON contract
// the installer relies on, not Windows path rules. They run on every OS.

func TestDecodeRejectsUnknownField(t *testing.T) {
	b, e := json.Marshal(map[string]any{
		"version":     1,
		"tunnelDns":   "1.1.1.1",
		"allowBypass": true,
	})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = decodeStrict(b); e == nil {
		t.Fatal("an unknown field was silently accepted")
	}
}

func TestDecodeRejectsOversize(t *testing.T) {
	b := make([]byte, 64*1024+1)
	for i := range b {
		b[i] = ' '
	}
	if _, e := decodeStrict(b); e == nil {
		t.Fatal("an oversized configuration was accepted")
	}
}

func TestDecodeRejectsEmptyAndTrailingData(t *testing.T) {
	for name, doc := range map[string]string{
		"empty":         "",
		"whitespace":    "   \n\t ",
		"trailing":      `{"version":1} {"version":1}`,
		"not an object": `[]`,
	} {
		if _, e := decodeStrict([]byte(doc)); e == nil {
			t.Fatalf("%s document was accepted", name)
		}
	}
}

func TestDecodeAcceptsExactDocument(t *testing.T) {
	c, e := decodeStrict([]byte(`{"version":1,"tunnelDns":"1.1.1.1"}`))
	if e != nil {
		t.Fatalf("a well-formed document was rejected: %v", e)
	}
	if c.Version != 1 || c.TunnelDNS != "1.1.1.1" {
		t.Fatalf("values were not decoded: %+v", c)
	}
}

func TestDecodeRejectsDuplicateKeys(t *testing.T) {
	// encoding/json keeps the last value for a duplicate key. A document with
	// two different tunnelDns values is ambiguous and must not be trusted.
	doc := `{"version":1,"tunnelDns":"1.1.1.1","tunnelDns":"8.8.8.8"}`
	if _, e := decodeStrict([]byte(doc)); e == nil {
		t.Fatal("a document with a duplicate key was accepted")
	}
}

// The installer is C# and the service is Go, so nothing else checks that the
// two sides agree on names. This reads the anonymous object the installer
// serializes and compares it with the service's json tags. Renaming either
// side fails here instead of producing a service that refuses to start.
func TestInstallerConfigFieldParity(t *testing.T) {
	source, e := os.ReadFile(filepath.Join("..", "..", "installer", "setup", "Installer.cs"))
	if e != nil {
		t.Fatalf("cannot read the installer source: %v", e)
	}
	installer := installerConfigNames(t, string(source))
	if len(installer) < 10 {
		t.Fatalf("parsed only %d installer fields; the parser is out of date", len(installer))
	}
	tags := map[string]bool{}
	typ := reflect.TypeOf(Config{})
	for i := 0; i < typ.NumField(); i++ {
		name := strings.Split(typ.Field(i).Tag.Get("json"), ",")[0]
		if name == "" || name == "-" {
			t.Fatalf("field %s has no json tag", typ.Field(i).Name)
		}
		tags[name] = true
	}
	for _, name := range installer {
		if !tags[name] {
			t.Fatalf("the installer writes %q, which the service does not accept", name)
		}
	}
	// Optional fields the installer may omit are listed explicitly, so a new
	// service field cannot appear without a decision about who writes it.
	written := map[string]bool{}
	for _, name := range installer {
		written[name] = true
	}
	optional := map[string]bool{"guardTarget": true}
	for name := range tags {
		if !written[name] && !optional[name] {
			t.Fatalf("the service expects %q, which the installer never writes", name)
		}
	}
}

// installerConfigNames extracts the property names of the `new { ... }` object
// assigned to `config` in Installer.cs, in either `name = value,` or `name,`
// form.
func installerConfigNames(t *testing.T, source string) []string {
	t.Helper()
	start := strings.Index(source, "var config = new")
	if start < 0 {
		t.Fatal("the installer config object was not found")
	}
	body := source[start:]
	open := strings.Index(body, "{")
	close := strings.Index(body, "};")
	if open < 0 || close < 0 || close < open {
		t.Fatal("the installer config object is not a simple anonymous type")
	}
	var names []string
	for _, line := range strings.Split(body[open+1:close], "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "//") {
			continue
		}
		line = strings.TrimSuffix(line, ",")
		name := line
		if i := strings.Index(line, "="); i >= 0 {
			name = strings.TrimSpace(line[:i])
		}
		if name == "" || strings.ContainsAny(name, " 	(\"") {
			t.Fatalf("unexpected installer config line: %q", line)
		}
		names = append(names, name)
	}
	return names
}

func keysOf(m map[string]bool) string {
	names := make([]string, 0, len(m))
	for k := range m {
		names = append(names, k)
	}
	sort.Strings(names)
	return strings.Join(names, ",")
}
