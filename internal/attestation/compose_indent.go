package attestation

import (
	"fmt"
	"sort"
	"strings"

	"go.yaml.in/yaml/v3"
)

// why: npm `yaml`, the website's reader, and the core's port of its lexer refuse a flow collection or quoted string
// that goes on at a line indented less than the block holding it, where yaml.v3, a libyaml port, reads on. indentScan
// follows that lexer from where yaml.v3 placed the node, with need as the lexer's indentNext.
type indentScan struct {
	text   []rune
	starts []int
	at     int
	need   int
}

func requireIndented(lines [][]rune, doc *yaml.Node) error {
	s := indentScan{starts: make([]int, len(lines))}
	for i, line := range lines {
		s.starts[i] = len(s.text)
		s.text = append(append(s.text, line...), '\n')
	}
	return s.walk(doc, 0)
}

func (s *indentScan) walk(n *yaml.Node, need int) error {
	switch {
	case n.Kind == yaml.ScalarNode && n.Style&(yaml.DoubleQuotedStyle|yaml.SingleQuotedStyle) != 0,
		(n.Kind == yaml.MappingNode || n.Kind == yaml.SequenceNode) && n.Style&yaml.FlowStyle != 0:
		return s.node(n, need)
	case n.Kind == yaml.MappingNode:
		// why: npm `yaml` takes indentNext at the `:` as one past the indent of its line, which is the key's column
		// once requirePlain has refused anchored and tagged keys. Under an explicit `? key` the `:` starts a line of
		// its own, so the key's column asks for more indent than the website does: the safe side.
		for _, p := range rawPairs(n) {
			if err := s.walk(p.value, p.key.Column); err != nil {
				return err
			}
		}
	case n.Kind == yaml.SequenceNode:
		need, err := s.dash(n)
		if err != nil {
			return err
		}
		for _, item := range n.Content {
			if err := s.walk(item, need); err != nil {
				return err
			}
		}
	case n.Kind == yaml.DocumentNode:
		for _, child := range n.Content {
			if err := s.walk(child, 0); err != nil {
				return err
			}
		}
	}
	return nil
}

// why: yaml.v3 places an anchored block list at its anchor, which can sit on the line above its first dash.
func (s *indentScan) dash(n *yaml.Node) (int, error) {
	s.at = s.offset(n)
	s.anchor()
	for {
		s.spaces(true)
		switch s.char(0) {
		case '#':
			s.comment()
		case '\n':
			s.at++
		case '-':
			return s.at - s.starts[s.line()-1] + 1, nil
		default:
			return 0, fmt.Errorf("no dash where yaml.v3 placed the list at line %d", n.Line)
		}
	}
}

func (s *indentScan) node(n *yaml.Node, need int) error {
	s.at, s.need = s.offset(n), need
	s.anchor()
	switch s.char(0) {
	case '"', '\'':
		return s.quoted()
	case '[', '{':
		s.at++
		return s.flow()
	}
	return fmt.Errorf("no flow collection or quoted string where yaml.v3 placed one at line %d", n.Line)
}

func (s *indentScan) offset(n *yaml.Node) int {
	if n.Line < 1 || n.Line > len(s.starts) {
		return len(s.text)
	}
	return min(s.starts[n.Line-1]+n.Column-1, len(s.text))
}

func (s *indentScan) line() int {
	return sort.Search(len(s.starts), func(i int) bool { return s.starts[i] > s.at })
}

func (s *indentScan) refuse() error {
	return fmt.Errorf("%w: line %d has fewer than the %d spaces of indent that its flow collection or quoted string needs", errNotYAML, s.line(), s.need)
}

func (s *indentScan) char(ahead int) rune {
	if i := s.at + ahead; i < len(s.text) {
		return s.text[i]
	}
	return 0
}

func emptyChar(c rune) bool { return c == 0 || c == ' ' || c == '\t' || c == '\n' }

func flowIndicator(c rune) bool { return c != 0 && strings.ContainsRune(",[]{}", c) }

func (s *indentScan) spaces(tabs bool) int {
	n := 0
	for c := s.char(0); c == ' ' || tabs && c == '\t'; c = s.char(0) {
		s.at++
		n++
	}
	return n
}

func (s *indentScan) name() {
	for c := s.char(0); !emptyChar(c) && !flowIndicator(c); c = s.char(0) {
		s.at++
	}
}

func (s *indentScan) anchor() {
	if s.char(0) == '&' {
		s.name()
		s.spaces(true)
	}
}

func (s *indentScan) comment() {
	for s.at < len(s.text) && s.text[s.at] != '\n' {
		s.at++
	}
}

func (s *indentScan) marker(i int) bool {
	if i+3 > len(s.text) {
		return false
	}
	three := string(s.text[i : i+3])
	return (three == "---" || three == "...") && (i+3 == len(s.text) || emptyChar(s.text[i+3]))
}

// why: npm `yaml`'s continueScalar: where a scalar goes on in the line starting at i, or -1 where it ends.
func (s *indentScan) continueAt(i int) int {
	if s.need == 0 {
		if s.marker(i) {
			return -1
		}
		return i
	}
	j := i
	for j < len(s.text) && s.text[j] == ' ' {
		j++
	}
	if j < len(s.text) && s.text[j] == '\n' || j-i >= s.need {
		return j
	}
	return -1
}

func (s *indentScan) quoted() error {
	quote := s.char(0)
	end := s.at + 1
	for ; end < len(s.text); end++ {
		c := s.text[end]
		if quote == '"' && c == '\\' {
			end++
		} else if quote == '\'' && c == '\'' && end+1 < len(s.text) && s.text[end+1] == '\'' {
			end++
		} else if c == quote {
			break
		}
	}
	for i := s.at + 1; i < end && i < len(s.text); i++ {
		if s.text[i] == '\n' && s.continueAt(i+1) < 0 {
			s.at = i + 1
			return s.refuse()
		}
	}
	s.at = end + 1
	return nil
}

func (s *indentScan) flow() error {
	level, key := 1, false
	for level > 0 {
		indent := -1
		for {
			moved := 0
			if s.char(0) == '\n' {
				s.at++
				indent = s.spaces(false)
				moved++
			}
			if moved += s.spaces(true); moved == 0 {
				break
			}
		}
		if s.at >= len(s.text) {
			return nil
		}
		c := s.char(0)
		if indent >= 0 && indent < s.need && c != '#' || indent == 0 && s.marker(s.at) {
			// why: npm `yaml` lets the outermost flow close one space back, level with its key or dash.
			if !(indent == s.need-1 && level == 1 && (c == ']' || c == '}')) {
				return s.refuse()
			}
		}
		for s.char(0) == ',' {
			s.at++
			s.spaces(true)
			key = false
		}
		key = s.indicators(key)
		switch c := s.char(0); {
		case c == 0, c == '\n':
		case c == '#':
			s.comment()
		case c == '[', c == '{':
			s.at++
			level++
			key = false
		case c == ']', c == '}':
			s.at++
			level--
			key = true
		case c == '*':
			s.name()
		case c == '"', c == '\'':
			key = true
			if err := s.quoted(); err != nil {
				return err
			}
		case c == ':' && (key || emptyChar(s.char(1)) || s.char(1) == ','):
			s.at++
			s.spaces(true)
			key = false
		default:
			key = false
			s.plain()
		}
	}
	return nil
}

// why: requirePlain has refused every tag before this runs, so a `!` never starts one here.
func (s *indentScan) indicators(key bool) bool {
	for {
		switch c, next := s.char(0), s.char(1); {
		case c == '&':
			s.name()
		case (c == '-' || c == '?' || c == ':') && (emptyChar(next) || flowIndicator(next)):
			s.at++
			key = false
		default:
			return key
		}
		s.spaces(true)
	}
}

func (s *indentScan) plain() {
	end := s.at - 1
	for i := s.at; i < len(s.text); i++ {
		c, next := s.text[i], rune(0)
		if i+1 < len(s.text) {
			next = s.text[i+1]
		}
		if c == ':' {
			if emptyChar(next) || flowIndicator(next) {
				break
			}
			end = i
		} else if emptyChar(c) {
			if next == '#' || flowIndicator(next) {
				break
			}
			if c == '\n' {
				at := s.continueAt(i + 1)
				if at < 0 {
					break
				}
				i = max(i, at-2)
			}
		} else if flowIndicator(c) {
			break
		} else {
			end = i
		}
	}
	s.at = max(end+1, s.at+1)
}
