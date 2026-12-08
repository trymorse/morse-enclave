package attestation

import (
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

const (
	maxMergedMaps   = 1024
	maxAliasedBytes = 1 << 20
)

type composePair struct{ key, value *yaml.Node }

func rawPairs(m *yaml.Node) []composePair {
	pairs := make([]composePair, 0, len(m.Content)/2)
	for i := 0; i+1 < len(m.Content); i += 2 {
		pairs = append(pairs, composePair{m.Content[i], m.Content[i+1]})
	}
	return pairs
}

func isNull(n *yaml.Node) bool { return n.Kind == yaml.ScalarNode && n.Tag == "!!null" }

func absent(n *yaml.Node) bool { return n == nil || isNull(n) }

func stringKey(n *yaml.Node) (string, bool) {
	n = resolve(n)
	if n.Kind != yaml.ScalarNode {
		return "", false
	}
	switch n.Tag {
	case "!!null", "!!bool", "!!int", "!!float":
		return "", false
	}
	return n.Value, true
}

func lookup(pairs []composePair, key string) (composePair, bool) {
	i := slices.IndexFunc(pairs, func(p composePair) bool {
		k, ok := stringKey(p.key)
		return ok && k == key
	})
	if i < 0 {
		return composePair{}, false
	}
	return pairs[i], true
}

func valueAt(pairs []composePair, key string) *yaml.Node {
	p, ok := lookup(pairs, key)
	if !ok {
		return nil
	}
	return resolve(p.value)
}

type composeReader struct{ budget int }

func (r *composeReader) spend(what string) error {
	if r.budget == 0 {
		return errors.New(what)
	}
	r.budget--
	return nil
}

func (r *composeReader) merged(m *yaml.Node) ([]composePair, error) {
	var pairs []composePair
	var merge *yaml.Node
	for _, p := range rawPairs(m) {
		if k, ok := stringKey(p.key); ok && k == "<<" {
			merge = resolve(p.value)
			continue
		}
		pairs = append(pairs, p)
	}
	if merge == nil {
		return pairs, nil
	}
	set := map[string]bool{}
	for _, p := range pairs {
		if k, ok := stringKey(p.key); ok {
			set[k] = true
		}
	}
	sources := []*yaml.Node{merge}
	if merge.Kind == yaml.SequenceNode {
		sources = merge.Content
	}
	for _, source := range sources {
		if source = resolve(source); source.Kind != yaml.MappingNode {
			return nil, errors.New(notMergeable)
		}
		if err := r.spend("merge keys pull in too many maps"); err != nil {
			return nil, err
		}
		inner, err := r.merged(source)
		if err != nil {
			return nil, err
		}
		for _, p := range inner {
			if k, ok := stringKey(p.key); ok {
				if set[k] {
					continue
				}
				set[k] = true
			}
			pairs = append(pairs, p)
		}
	}
	return pairs, nil
}

// why: yaml.v3 reads the non-specific tag `!` and then forgets it, so only the source shows it.
func taggedInSource(lines [][]rune, n *yaml.Node) bool {
	if n.Line < 1 || n.Line > len(lines) {
		return false
	}
	line := lines[n.Line-1]
	if n.Column < 1 || n.Column > len(line) {
		return false
	}
	at := n.Column - 1
	if line[at] == '&' {
		for at < len(line) && line[at] != ' ' && line[at] != '\t' {
			at++
		}
		for at < len(line) && (line[at] == ' ' || line[at] == '\t') {
			at++
		}
	}
	return at < len(line) && line[at] == '!'
}

var (
	coreInt   = regexp.MustCompile(`^(?:[-+]?[0-9]+|0o[0-7]+|0x[0-9a-fA-F]+)$`)
	coreFloat = regexp.MustCompile(`^[-+]?(?:\.[0-9]+|[0-9]+(?:\.[0-9]*)?)(?:[eE][-+]?[0-9]+)?$|^[-+]?\.(?:inf|Inf|INF)$`)
)

// why: npm `yaml` compares keys by their YAML 1.2 core schema values, so `16` and `0x10` are one key to the website.
func keyValue(n *yaml.Node) any {
	if n.Style != 0 {
		return n.Value
	}
	switch text := n.Value; {
	case text == "" || text == "~" || text == "null" || text == "Null" || text == "NULL":
		return nil
	case text == "true" || text == "True" || text == "TRUE":
		return true
	case text == "false" || text == "False" || text == "FALSE":
		return false
	case coreInt.MatchString(text):
		base := 10
		if strings.HasPrefix(text, "0o") || strings.HasPrefix(text, "0x") {
			base = 0
		}
		whole, _ := new(big.Int).SetString(text, base)
		number, _ := whole.Float64()
		return number
	case coreFloat.MatchString(text):
		number, _ := strconv.ParseFloat(strings.Replace(strings.ToLower(text), ".inf", "inf", 1), 64)
		return number
	case text == ".nan" || text == ".NaN" || text == ".NAN":
		return math.NaN()
	default:
		return text
	}
}

func mergeable(n *yaml.Node) bool {
	n = resolve(n)
	sources := []*yaml.Node{n}
	if n.Kind == yaml.SequenceNode {
		sources = n.Content
	}
	return !slices.ContainsFunc(sources, func(s *yaml.Node) bool { return resolve(s).Kind != yaml.MappingNode })
}

const notMergeable = "a merge key's value is not a map or a list of maps"

func requirePlain(lines [][]rune, holding map[*yaml.Node]bool, n *yaml.Node) error {
	if n.Kind == yaml.AliasNode && holding[n.Alias] {
		return fmt.Errorf("an alias of a node that holds it at line %d", n.Line)
	}
	if n.Kind != yaml.DocumentNode && n.Kind != yaml.AliasNode && (n.Style&yaml.TaggedStyle != 0 || taggedInSource(lines, n)) {
		return fmt.Errorf("a tag at line %d", n.Line)
	}
	if n.Kind == yaml.MappingNode {
		written := map[any]bool{}
		for _, p := range rawPairs(n) {
			if p.key.Kind == yaml.ScalarNode {
				key := keyValue(p.key)
				if written[key] {
					return fmt.Errorf("a %q key written twice at line %d", p.key.Value, p.key.Line)
				}
				written[key] = true
			}
			if resolve(p.key).Kind != yaml.ScalarNode {
				return fmt.Errorf("a key that is not a scalar at line %d", p.key.Line)
			}
			if p.key.Kind == yaml.AliasNode || p.key.Anchor != "" {
				return fmt.Errorf("an anchored or aliased key at line %d", p.key.Line)
			}
			if p.key.Kind != yaml.ScalarNode {
				continue
			}
			switch p.key.Value {
			case "<<":
				if p.key.Style&(yaml.DoubleQuotedStyle|yaml.SingleQuotedStyle|yaml.LiteralStyle|yaml.FoldedStyle) != 0 {
					return fmt.Errorf("a quoted \"<<\" key at line %d", p.key.Line)
				}
				if !mergeable(p.value) {
					return fmt.Errorf("%s at line %d", notMergeable, p.key.Line)
				}
			case "extends", "include":
				return fmt.Errorf("a %s key at line %d, which pulls in a service this reader does not read", p.key.Value, p.key.Line)
			}
		}
	}
	holding[n] = true
	defer delete(holding, n)
	for _, child := range n.Content {
		if err := requirePlain(lines, holding, child); err != nil {
			return err
		}
	}
	return nil
}

// why: yaml.v3 bounds what aliases repeat only when it decodes. These readers walk its nodes and follow each alias
// again, so a small file could make them read or copy one anchored node without end.
func boundAliases(doc *yaml.Node) error {
	sizes := map[*yaml.Node]int{}
	repeated := 0
	var size func(*yaml.Node) int
	size = func(n *yaml.Node) int {
		if n.Kind == yaml.AliasNode {
			repeated += sizes[n.Alias]
			return sizes[n.Alias]
		}
		total := 1 + len(n.Value)
		for i := 0; i < len(n.Content) && repeated <= maxAliasedBytes; i++ {
			total += size(n.Content[i])
		}
		if n.Anchor != "" {
			sizes[n] = total
		}
		return total
	}
	if size(doc); repeated > maxAliasedBytes {
		return fmt.Errorf("aliases repeat more than %d bytes of it", maxAliasedBytes)
	}
	return nil
}

var errNotYAML = errors.New("docker_compose_file is not YAML")

type composeService struct {
	fields      []composePair
	image       string
	environment map[string]string
	writtenHere bool
}

type plainCompose struct {
	reader   *composeReader
	top      []composePair
	services map[string]composeService
	// why: the apps' deployer pass starts a budget of its own and merges no environment until it judges one.
	environmentMerges int
}

func (c plainCompose) read() map[string]Service {
	read := make(map[string]Service, len(c.services))
	for name, s := range c.services {
		read[name] = Service{Image: s.image, Environment: s.environment}
	}
	return read
}

func (r *composeReader) environment(n *yaml.Node) (map[string]string, error) {
	set := map[string]string{}
	add := func(key, value string) error {
		if _, twice := set[key]; twice {
			return fmt.Errorf("environment sets %s twice", key)
		}
		set[key] = value
		return nil
	}
	switch {
	case absent(n):
	case n.Kind == yaml.MappingNode:
		pairs, err := r.merged(n)
		if err != nil {
			return nil, err
		}
		for _, p := range pairs {
			key, value := resolve(p.key), resolve(p.value)
			if key.Kind != yaml.ScalarNode || value.Kind != yaml.ScalarNode {
				return nil, errors.New("environment maps an entry that is not a scalar")
			}
			if err := add(key.Value, value.Value); err != nil {
				return nil, err
			}
		}
	case n.Kind == yaml.SequenceNode:
		for _, item := range n.Content {
			if item = resolve(item); item.Kind != yaml.ScalarNode {
				return nil, errors.New("environment lists an entry that is not a string")
			}
			key, value, _ := strings.Cut(item.Value, "=")
			if err := add(key, value); err != nil {
				return nil, err
			}
		}
	default:
		return nil, errors.New("environment is neither a list nor a map")
	}
	return set, nil
}

func literal(n *yaml.Node) bool {
	if n.Kind == yaml.AliasNode {
		return false
	}
	if n.Kind == yaml.MappingNode {
		for _, p := range rawPairs(n) {
			if p.key.Kind == yaml.ScalarNode && p.key.Value == "<<" || !literal(p.value) {
				return false
			}
		}
		return true
	}
	return !slices.ContainsFunc(n.Content, func(c *yaml.Node) bool { return !literal(c) })
}

func writtenHere(entry *yaml.Node, fields []composePair) bool {
	if entry.Kind == yaml.AliasNode {
		return false
	}
	own := rawPairs(entry)
	for _, key := range []string{"image", "environment"} {
		if p, ok := lookup(own, key); ok {
			if !literal(p.value) {
				return false
			}
		} else if _, merged := lookup(fields, key); merged {
			return false
		}
	}
	return true
}

func readPlainCompose(text string) (plainCompose, error) {
	c := plainCompose{reader: &composeReader{budget: maxMergedMaps}, services: map[string]composeService{}}
	split := strings.Split(strings.NewReplacer("\r\n", "\n", "\r", "\n").Replace(strings.TrimPrefix(text, "\uFEFF")), "\n")
	// why: a `%YAML` directive changes what `<<` parses to, and the node tree does not carry it.
	if slices.ContainsFunc(split, func(l string) bool { return strings.HasPrefix(l, "%YAML") }) {
		return c, errors.New("a %YAML directive")
	}
	decoder := yaml.NewDecoder(strings.NewReader(text))
	var doc, rest yaml.Node
	if err := decoder.Decode(&doc); err == io.EOF {
		return c, nil
	} else if err != nil {
		return c, fmt.Errorf("%w: %w", errNotYAML, err)
	}
	if err := decoder.Decode(&rest); err != io.EOF {
		return c, errors.New("holds more than one YAML document")
	}
	if len(doc.Content) == 0 {
		return c, nil
	}
	if err := boundAliases(&doc); err != nil {
		return c, err
	}
	lines := make([][]rune, len(split))
	for i, line := range split {
		lines[i] = []rune(line)
	}
	if err := requirePlain(lines, map[*yaml.Node]bool{}, &doc); err != nil {
		return c, err
	}
	if err := requireIndented(lines, &doc); err != nil {
		return c, err
	}
	var err error
	if root := resolve(doc.Content[0]); root.Kind == yaml.MappingNode {
		if c.top, err = c.reader.merged(root); err != nil {
			return c, err
		}
	}
	list := valueAt(c.top, "services")
	if absent(list) {
		return c, nil
	}
	if list.Kind != yaml.MappingNode {
		return c, errors.New("services is not a map")
	}
	named, err := c.reader.merged(list)
	if err != nil {
		return c, err
	}
	for _, p := range named {
		key, service := resolve(p.key), resolve(p.value)
		if key.Kind != yaml.ScalarNode {
			return c, errors.New("a service name is not a string")
		}
		name := key.Value
		if service.Kind != yaml.MappingNode {
			return c, fmt.Errorf("service %s is not a map", name)
		}
		if _, dup := c.services[name]; dup {
			return c, fmt.Errorf("service %s is defined more than once", name)
		}
		fields, err := c.reader.merged(service)
		if err != nil {
			return c, err
		}
		read := composeService{fields: fields, writtenHere: writtenHere(p.value, fields)}
		if image := valueAt(fields, "image"); !absent(image) {
			if read.image, err = scalarText(image, "service "+name+" names an image that is not a string"); err != nil {
				return c, err
			}
		}
		if labels := valueAt(fields, "labels"); labels != nil {
			if _, err := keyed(labels, "labels"); err != nil {
				return c, fmt.Errorf("service %s's %w", name, err)
			}
		}
		if volumes := valueAt(fields, "volumes"); volumes != nil {
			if _, err := mounts(volumes); err != nil {
				return c, fmt.Errorf("service %s's %w", name, err)
			}
		}
		before := c.reader.budget
		if read.environment, err = c.reader.environment(valueAt(fields, "environment")); err != nil {
			return c, fmt.Errorf("service %s's %w", name, err)
		}
		c.environmentMerges += before - c.reader.budget
		c.services[name] = read
	}
	return c, nil
}
