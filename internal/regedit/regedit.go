// Package regedit changes what a rotation changes in a registry file (which
// fingerprint is current, and with it the date and the provider's id) and
// leaves every other byte alone: comments, order and quoting stay.
package regedit

import (
	"bytes"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/jfryman/molt/internal/registry"
)

// Change is the new content of one credential's bookkeeping. Empty fields and
// a zero time are left as they are in the file.
type Change struct {
	Current, Previous string
	ProviderID        string
	LastRotated       time.Time
}

// Apply returns the file with the change made. It refuses when the result
// would differ from the old registry in anything else.
func Apply(src []byte, id string, ch Change) ([]byte, error) {
	before, err := registry.Parse(src)
	if err != nil {
		return nil, err
	}
	want, ok := before.Credentials[id]
	if !ok {
		return nil, fmt.Errorf("no credential %q in this registry", id)
	}
	out := src
	set := func(path []string, v string, quote bool) {
		if err != nil || v == "" {
			return
		}
		out, err = setScalar(out, append([]string{"credentials", id}, path...), v, quote)
	}
	if !ch.LastRotated.IsZero() {
		set([]string{"last_rotated"}, ch.LastRotated.UTC().Format(time.RFC3339), false)
	}
	set([]string{"provider_id"}, ch.ProviderID, true)
	set([]string{"fingerprint", "current"}, ch.Current, true)
	set([]string{"fingerprint", "previous"}, ch.Previous, true)
	if err != nil {
		return nil, err
	}

	after, err := registry.Parse(out)
	if err != nil {
		return nil, fmt.Errorf("the changed file would not be valid: %w", err)
	}
	if ch.Current != "" {
		want.Fingerprint.Current = ch.Current
	}
	if ch.Previous != "" {
		want.Fingerprint.Previous = ch.Previous
	}
	if ch.ProviderID != "" {
		want.ProviderID = ch.ProviderID
	}
	if !ch.LastRotated.IsZero() {
		t := ch.LastRotated.UTC().Truncate(time.Second)
		want.LastRotated = &t
	}
	norm := func(r *registry.Registry) {
		for _, c := range r.Credentials {
			if c.LastRotated != nil {
				t := c.LastRotated.UTC()
				c.LastRotated = &t
			}
		}
	}
	norm(before)
	norm(after)
	if !reflect.DeepEqual(before, after) {
		return nil, errors.New("this file cannot be changed safely (an anchor, or an unusual layout?): edit it by hand")
	}
	return out, nil
}

// setScalar replaces the value at a path, or adds the last key of the path to
// its mapping.
func setScalar(src []byte, path []string, value string, quote bool) ([]byte, error) {
	where := strings.Join(path, ".")
	var doc yaml.Node
	if err := yaml.Unmarshal(src, &doc); err != nil || len(doc.Content) != 1 {
		return nil, fmt.Errorf("%s: cannot read the file", where)
	}
	m := doc.Content[0]
	for _, k := range path[:len(path)-1] {
		if m = child(m, k); m == nil || m.Kind != yaml.MappingNode || len(m.Content) == 0 {
			return nil, fmt.Errorf("%s: %s is not a mapping of its own", where, k)
		}
	}
	key := path[len(path)-1]
	text := value
	if quote {
		text = `"` + value + `"` // fingerprints like 1234e5 would be read as numbers
	}
	if n := child(m, key); n != nil {
		if n.Kind != yaml.ScalarNode || n.Anchor != "" {
			return nil, fmt.Errorf("%s: not a plain value", where)
		}
		start, end, err := span(src, n)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", where, err)
		}
		if q := src[start]; quote && q == '\'' {
			text = "'" + value + "'"
		}
		return splice(src, start, end, text), nil
	}
	if m.Style&yaml.FlowStyle != 0 {
		last := m.Content[len(m.Content)-1]
		if last.Kind != yaml.ScalarNode {
			return nil, fmt.Errorf("%s: missing, and there is no place to add it", where)
		}
		_, end, err := span(src, last)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", where, err)
		}
		return splice(src, end, end, ", "+key+": "+text), nil
	}
	// A block mapping: a line of its own, before the fingerprint, or after the
	// first key inside it.
	at := m.Content[0]
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == "fingerprint" {
			at = m.Content[i]
		}
	}
	line := strings.Repeat(" ", at.Column-1) + key + ": " + text + "\n"
	pos := offset(src, at.Line, 1)
	return splice(src, pos, pos, line), nil
}

func child(m *yaml.Node, key string) *yaml.Node {
	if m.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}

func splice(src []byte, start, end int, text string) []byte {
	return bytes.Join([][]byte{src[:start], []byte(text), src[end:]}, nil)
}

// offset turns a line and column (from 1) into a byte offset.
func offset(src []byte, line, col int) int {
	pos := 0
	for ; line > 1; line-- {
		i := bytes.IndexByte(src[pos:], '\n')
		if i < 0 {
			return len(src)
		}
		pos += i + 1
	}
	return min(pos+col-1, len(src))
}

// span is where a one-line scalar stands in the file, with its quotes.
func span(src []byte, n *yaml.Node) (start, end int, err error) {
	start = offset(src, n.Line, n.Column)
	switch {
	case start >= len(src):
	case n.Style&(yaml.DoubleQuotedStyle|yaml.SingleQuotedStyle) != 0:
		q := src[start]
		i := bytes.IndexAny(src[start+1:], string(q)+"\n\\")
		if (q == '"' || q == '\'') && i >= 0 && src[start+1+i] == q {
			return start, start + i + 2, nil
		}
	case n.Style&(yaml.LiteralStyle|yaml.FoldedStyle) == 0 && bytes.HasPrefix(src[start:], []byte(n.Value)):
		return start, start + len(n.Value), nil
	}
	return 0, 0, errors.New("unusual quoting, edit it by hand")
}

// Diff is a unified diff of two versions that differ in one region.
func Diff(name string, a, b []byte) string {
	if bytes.Equal(a, b) {
		return ""
	}
	x, y := strings.SplitAfter(string(a), "\n"), strings.SplitAfter(string(b), "\n")
	head := 0
	for head < len(x) && head < len(y) && x[head] == y[head] {
		head++
	}
	tail := 0
	for tail < len(x)-head && tail < len(y)-head && x[len(x)-1-tail] == y[len(y)-1-tail] {
		tail++
	}
	from, xEnd, yEnd := max(0, head-3), len(x)-tail, len(y)-tail
	after := x[xEnd:min(len(x), xEnd+3)]
	if n := len(after); n > 0 && after[n-1] == "" { // the end of the file is not a line
		after = after[:n-1]
	}
	var s strings.Builder
	fmt.Fprintf(&s, "--- a/%s\n+++ b/%s\n@@ -%d,%d +%d,%d @@\n", name, name,
		from+1, xEnd-from+len(after), from+1, yEnd-from+len(after))
	put := func(mark string, lines []string) {
		for _, l := range lines {
			if l == "" {
				continue
			}
			s.WriteString(mark + l)
			if !strings.HasSuffix(l, "\n") {
				s.WriteString("\n\\ No newline at end of file\n")
			}
		}
	}
	put(" ", x[from:head])
	put("-", x[head:xEnd])
	put("+", y[head:yEnd])
	put(" ", after)
	return s.String()
}
