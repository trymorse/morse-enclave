package attestation

import (
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"go.yaml.in/yaml/v3"
)

// why: these lists and rules match core/crates/morse-trust's compose reader, which the agreement run holds this reader to.
var (
	codeSettings = []string{
		"PATH", "BASH_ENV", "GCONV_PATH", "NODE_OPTIONS", "NODE_PATH", "PYTHONPATH", "PYTHONHOME", "PYTHONSTARTUP",
		"PYTHONUSERBASE", "PERL5OPT", "PERL5LIB", "PERLLIB", "RUBYOPT", "RUBYLIB", "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS",
		"JDK_JAVA_OPTIONS", "CLASSPATH", "DOTNET_STARTUP_HOOKS", "PYTHONWARNINGS", "PERL5DB", "GEM_PATH", "GEM_HOME",
		"GOFLAGS", "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER", "RUSTFLAGS", "CC", "CXX", "LUA_INIT",
	}
	codeSettingPrefixes = []string{"LD_", "GIT_", "CARGO_", "ERL_", "LUA_INIT_"}
	runsArguments       = []string{
		"sh", "bash", "ash", "dash", "zsh", "ksh", "mksh", "busybox", "python", "pypy", "node", "deno", "bun", "perl",
		"ruby", "php", "java", "env", "exec", "nohup", "timeout", "xargs", "tini", "dumb-init", "gosu", "su-exec", "su",
		"sudo", "runuser", "setpriv", "chroot", "nsenter", "unshare", "nice", "ionice", "taskset", "stdbuf", "flock",
	}
	searchedKeys = []string{
		"build", "working_dir", "volumes", "env_file", "healthcheck", "post_start", "pre_stop", "configs", "secrets",
		"privileged", "pid", "network_mode", "devices", "cap_add", "security_opt",
	}
	fileKinds = []string{"configs", "secrets"}

	interpolation = regexp.MustCompile(`\$\$|\$\{?([A-Za-z_][A-Za-z0-9_]*)`)
	versionSuffix = regexp.MustCompile(`^[0-9.]*$`)
	octalMode     = regexp.MustCompile(`^0o?[0-7]+$`)
	decimalMode   = regexp.MustCompile(`^[1-9][0-9]*$`)
	commandBreaks = regexp.MustCompile("[;&|\n()`]")
)

func interpolated(text string) []string {
	var names []string
	for _, m := range interpolation.FindAllStringSubmatch(text, -1) {
		if m[1] != "" {
			names = append(names, m[1])
		}
	}
	return names
}

func runsCode(name string) bool {
	return slices.Contains(codeSettings, name) ||
		slices.ContainsFunc(codeSettingPrefixes, func(p string) bool { return strings.HasPrefix(name, p) }) ||
		len(name) >= 11 && strings.EqualFold(name[:11], "npm_config_")
}

func runsItsArguments(word string) bool {
	program := word[strings.LastIndex(word, "/")+1:]
	return slices.ContainsFunc(runsArguments, func(p string) bool {
		rest, ok := strings.CutPrefix(program, p)
		return ok && versionSuffix.MatchString(rest)
	})
}

// why: JavaScript's `\s` without U+FEFF, which unicode.IsSpace differs from by U+0085.
func shellSpace(c rune) bool { return c != 0x85 && unicode.IsSpace(c) }

func shellFirst(line string) (raw, word string, ok bool) {
	rest := strings.TrimLeftFunc(line, shellSpace)
	if rest == "" {
		return "", "", false
	}
	var b strings.Builder
	var quote rune
	escaped := false
	for at, c := range rest {
		switch {
		case escaped:
			b.WriteRune(c)
			escaped = false
		case quote == c && (c == '\'' || c == '"'):
			quote = 0
		case quote == '\'':
			b.WriteRune(c)
		case c == '\\':
			escaped = true
		case quote != 0:
			b.WriteRune(c)
		case c == '\'' || c == '"':
			quote = c
		case shellSpace(c) || strings.ContainsRune(";&|<>", c):
			return rest[:at], b.String(), true
		default:
			b.WriteRune(c)
		}
	}
	return rest, b.String(), true
}

type composeRun struct {
	shell bool
	words []string
}

func scalarText(n *yaml.Node, orElse string) (string, error) {
	if n = resolve(n); n.Kind != yaml.ScalarNode {
		return "", errors.New(orElse)
	}
	return n.Value, nil
}

func runOf(n *yaml.Node, what string) (*composeRun, error) {
	if absent(n) {
		return nil, nil
	}
	if n.Kind != yaml.SequenceNode {
		line, err := scalarText(n, what+" is neither a string nor a list")
		return &composeRun{shell: true, words: []string{line}}, err
	}
	run := &composeRun{}
	for _, item := range n.Content {
		word, err := scalarText(item, what+" lists a word that is not a scalar")
		if err != nil {
			return nil, err
		}
		run.words = append(run.words, word)
	}
	return run, nil
}

func (r *composeRun) first() (raw, word string, ok bool) {
	if r.shell {
		return shellFirst(r.words[0])
	}
	if len(r.words) == 0 {
		return "", "", false
	}
	return r.words[0], r.words[0], true
}

func (r *composeRun) texts() []string {
	if r == nil {
		return nil
	}
	return r.words
}

func (r *composeRun) namesAProgram() bool {
	_, word, ok := r.first()
	return ok && word != ""
}

func (r *composeRun) runsItsArguments() bool {
	raw, word, ok := r.first()
	return ok && (len(interpolated(raw)) > 0 || runsItsArguments(word))
}

type deployer struct {
	reader  *composeReader
	allowed []string
	judged  map[*yaml.Node]judgedFile
}

type judgedFile struct {
	from string
	cost int
}

func (d deployer) set(text string) string {
	for _, name := range interpolated(text) {
		if slices.Contains(d.allowed, name) {
			return name
		}
	}
	return ""
}

func (d deployer) setIn(texts []string) string {
	for _, text := range texts {
		if v := d.set(text); v != "" {
			return v
		}
	}
	return ""
}

func (d deployer) setWithin(n *yaml.Node) (string, error) {
	n = resolve(n)
	if n.Kind == yaml.ScalarNode {
		return d.set(n.Value), nil
	}
	if err := d.reader.spend("a build nests too many maps and lists"); err != nil {
		return "", err
	}
	for _, inner := range n.Content {
		if v, err := d.setWithin(inner); v != "" || err != nil {
			return v, err
		}
	}
	return "", nil
}

func (d deployer) filesAt(top []composePair, kind string) (map[string]*yaml.Node, error) {
	files := map[string]*yaml.Node{}
	n := valueAt(top, kind)
	if absent(n) {
		return files, nil
	}
	if n.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("%s is not a map", kind)
	}
	pairs, err := d.reader.merged(n)
	if err != nil {
		return nil, err
	}
	for _, p := range pairs {
		name, err := scalarText(p.key, "a name in "+kind+" is not a string")
		if err != nil {
			return nil, err
		}
		files[name] = resolve(p.value)
	}
	return files, nil
}

// why: services may mount one definition any number of times. A repeat spends what its first reading spent, and one
// the budget no longer covers is read again, so it is refused where and as it always was.
func (d deployer) setFile(file *yaml.Node) (string, error) {
	if seen, ok := d.judged[file]; ok && seen.cost <= d.reader.budget {
		d.reader.budget -= seen.cost
		return seen.from, nil
	}
	before := d.reader.budget
	from, err := d.readFile(file)
	if err == nil {
		d.judged[file] = judgedFile{from, before - d.reader.budget}
	}
	return from, err
}

func (d deployer) readFile(file *yaml.Node) (string, error) {
	if absent(file) {
		return "", nil
	}
	v, err := d.setWithin(file)
	if v != "" || err != nil || file.Kind != yaml.MappingNode {
		return v, err
	}
	pairs, err := d.reader.merged(file)
	if err != nil {
		return "", err
	}
	env := valueAt(pairs, "environment")
	if absent(env) {
		return "", nil
	}
	from, err := scalarText(env, "a file's environment is not a string")
	if err != nil || !slices.Contains(d.allowed, from) {
		return "", err
	}
	return from, nil
}

func executableMode(text string) bool {
	var mode uint64
	var err error
	switch {
	case octalMode.MatchString(text):
		mode, err = strconv.ParseUint(strings.TrimPrefix(strings.TrimPrefix(text, "0"), "o"), 8, 64)
	case decimalMode.MatchString(text):
		mode, err = strconv.ParseUint(text, 10, 64)
	default:
		return true
	}
	return err != nil || mode&0o111 != 0
}

type composeMount struct {
	kind, source, target string
	executable           bool
}

func (d deployer) mountsOf(service []composePair, name string) ([]composeMount, error) {
	var mounts []composeMount
	for _, kind := range fileKinds {
		n := valueAt(service, kind)
		if absent(n) {
			continue
		}
		what := "service " + name + "'s " + kind
		if n.Kind != yaml.SequenceNode {
			return nil, fmt.Errorf("%s is not a list", what)
		}
		dir := "/"
		if kind == "secrets" {
			dir = "/run/secrets/"
		}
		for _, item := range n.Content {
			if item = resolve(item); item.Kind != yaml.MappingNode {
				source, err := scalarText(item, what+" lists an entry that is not a scalar")
				if err != nil {
					return nil, err
				}
				mounts = append(mounts, composeMount{kind: kind, source: source, target: dir + source})
				continue
			}
			pairs, err := d.reader.merged(item)
			if err != nil {
				return nil, err
			}
			fields := map[string]string{}
			for _, key := range []string{"source", "target", "mode"} {
				if v := valueAt(pairs, key); !absent(v) {
					if fields[key], err = scalarText(v, what+" has a "+key+" that is not a scalar"); err != nil {
						return nil, err
					}
				}
			}
			source, named := fields["source"]
			if !named {
				return nil, fmt.Errorf("%s lists an entry with no source", what)
			}
			target, ok := fields["target"]
			if !ok {
				target = source
			}
			if !strings.HasPrefix(target, "/") {
				target = dir + target
			}
			mode, ok := fields["mode"]
			mounts = append(mounts, composeMount{kind: kind, source: source, target: target, executable: ok && executableMode(mode)})
		}
	}
	return mounts, nil
}

func (d deployer) hookRuns(service []composePair, name string) ([]*composeRun, error) {
	var runs []*composeRun
	if check := valueAt(service, "healthcheck"); !absent(check) {
		if check.Kind != yaml.MappingNode {
			return nil, fmt.Errorf("service %s's healthcheck is not a map", name)
		}
		pairs, err := d.reader.merged(check)
		if err != nil {
			return nil, err
		}
		test, err := runOf(valueAt(pairs, "test"), "service "+name+"'s healthcheck test")
		if err != nil {
			return nil, err
		}
		form := ""
		if test != nil && !test.shell && len(test.words) > 0 {
			form = test.words[0]
		}
		switch {
		case form == "CMD":
			runs = append(runs, &composeRun{words: test.words[1:]})
		case form == "CMD-SHELL":
			runs = append(runs, &composeRun{shell: true, words: []string{strings.Join(test.words[1:], " ")}})
		case test != nil && form != "NONE":
			runs = append(runs, test)
		}
	}
	for _, key := range []string{"post_start", "pre_stop"} {
		hooks := valueAt(service, key)
		if absent(hooks) {
			continue
		}
		if hooks.Kind != yaml.SequenceNode {
			return nil, fmt.Errorf("service %s's %s is not a list", name, key)
		}
		for _, hook := range hooks.Content {
			if hook = resolve(hook); hook.Kind != yaml.MappingNode {
				return nil, fmt.Errorf("service %s's %s has a hook that is not a map", name, key)
			}
			pairs, err := d.reader.merged(hook)
			if err != nil {
				return nil, err
			}
			run, err := runOf(valueAt(pairs, "command"), "service "+name+"'s "+key+" command")
			if err != nil {
				return nil, err
			}
			if run != nil {
				runs = append(runs, run)
			}
		}
	}
	return runs, nil
}

func runPaths(runs []*composeRun) map[string]bool {
	paths := map[string]bool{}
	for _, run := range runs {
		for _, segment := range commandBreaks.Split(strings.Join(run.words, " "), -1) {
			words := strings.FieldsFunc(strings.NewReplacer(`"`, "", `'`, "").Replace(segment), shellSpace)
			if len(words) == 0 {
				continue
			}
			if !runsItsArguments(words[0]) {
				words = words[:1]
			}
			for _, word := range words {
				paths[word] = true
			}
		}
	}
	return paths
}

func namesSetting(text, key string) bool {
	if key == "" {
		return false
	}
	for from := 0; ; {
		at := strings.Index(text[from:], key)
		if at < 0 {
			return false
		}
		at += from
		end := at + len(key)
		if (at == 0 || !isNameChar(text[at-1])) && (end == len(text) || !isNameChar(text[end])) {
			return true
		}
		from = end
	}
}

type composeSetting struct {
	key   string
	value *string
}

func (d deployer) settings(n *yaml.Node, name string) ([]composeSetting, error) {
	if absent(n) {
		return nil, nil
	}
	notScalar := "service " + name + "'s environment has an entry that is not a scalar"
	var settings []composeSetting
	switch n.Kind {
	case yaml.SequenceNode:
		for _, item := range n.Content {
			entry, err := scalarText(item, notScalar)
			if err != nil {
				return nil, err
			}
			key, value, set := strings.Cut(entry, "=")
			s := composeSetting{key: key}
			if set {
				s.value = &value
			}
			settings = append(settings, s)
		}
	case yaml.MappingNode:
		pairs, err := d.reader.merged(n)
		if err != nil {
			return nil, err
		}
		for _, p := range pairs {
			var s composeSetting
			if v := resolve(p.value); !absent(v) {
				value, err := scalarText(v, notScalar)
				if err != nil {
					return nil, err
				}
				s.value = &value
			}
			if s.key, err = scalarText(p.key, notScalar); err != nil {
				return nil, err
			}
			settings = append(settings, s)
		}
	default:
		return nil, fmt.Errorf("service %s's environment is neither a list nor a map", name)
	}
	return settings, nil
}

func (d deployer) override(service []composePair, files map[string]map[string]*yaml.Node, name string) error {
	if n := valueAt(service, "image"); !absent(n) {
		image, err := scalarText(n, "service "+name+" names an image that is not a string")
		if err != nil {
			return err
		}
		if v := d.set(image); v != "" {
			return fmt.Errorf("service %s runs image %q, which interpolates %s", name, image, v)
		}
	}
	entrypoint, err := runOf(valueAt(service, "entrypoint"), "service "+name+"'s entrypoint")
	if err != nil {
		return err
	}
	command, err := runOf(valueAt(service, "command"), "service "+name+"'s command")
	if err != nil {
		return err
	}
	if v := d.setIn(entrypoint.texts()); v != "" {
		return fmt.Errorf("service %s's entrypoint interpolates %s", name, v)
	}
	for _, key := range searchedKeys {
		n := valueAt(service, key)
		if n == nil {
			continue
		}
		v, err := d.setWithin(n)
		if err != nil {
			return err
		}
		if v != "" {
			return fmt.Errorf("service %s's %s interpolates %s", name, key, v)
		}
	}
	var named *composeRun
	if entrypoint != nil && entrypoint.namesAProgram() {
		named = entrypoint
	}
	var code, judged []string
	switch {
	case named != nil:
		if named.runsItsArguments() {
			code = slices.Concat(named.texts(), command.texts())
			judged = command.texts()
		}
	case command != nil && command.runsItsArguments():
		code, judged = command.texts(), command.texts()
	case command != nil:
		if raw, _, ok := command.first(); ok {
			judged = []string{raw}
		}
	}
	if v := d.setIn(judged); v != "" {
		return fmt.Errorf("service %s's command runs code that interpolates %s", name, v)
	}
	var runs []*composeRun
	if entrypoint != nil {
		runs = append(runs, &composeRun{shell: true, words: []string{strings.Join(slices.Concat(entrypoint.texts(), command.texts()), " ")}})
	} else if command != nil {
		runs = append(runs, command)
	}
	hooks, err := d.hookRuns(service, name)
	if err != nil {
		return err
	}
	runs = append(runs, hooks...)
	mounts, err := d.mountsOf(service, name)
	if err != nil {
		return err
	}
	var ran map[string]bool
	for _, m := range mounts {
		v, err := d.setFile(files[m.kind][m.source])
		if err != nil {
			return err
		}
		if v == "" {
			continue
		}
		if ran == nil {
			ran = runPaths(runs)
		}
		if m.executable || ran[m.target] {
			return fmt.Errorf("service %s runs %s %s at %s, whose content interpolates %s", name, m.kind, m.source, m.target, v)
		}
	}
	environment, err := d.settings(valueAt(service, "environment"), name)
	if err != nil {
		return err
	}
	for _, s := range environment {
		if v := d.set(s.key); v != "" {
			return fmt.Errorf("service %s's environment names a setting that interpolates %s", name, v)
		}
		var from string
		if s.value != nil {
			from = d.set(*s.value)
		} else if slices.Contains(d.allowed, s.key) {
			from = s.key
		}
		if from == "" {
			continue
		}
		if runsCode(s.key) {
			return fmt.Errorf("service %s's environment sets %s, which changes what runs, from %s", name, s.key, from)
		}
		if slices.ContainsFunc(code, func(text string) bool { return namesSetting(text, s.key) }) {
			return fmt.Errorf("service %s runs code that reads %s, which its environment sets from %s", name, s.key, from)
		}
	}
	return nil
}

func checkDeployerOverrides(c plainCompose, allowed []string) error {
	d := deployer{reader: &composeReader{budget: c.reader.budget + c.environmentMerges}, allowed: allowed, judged: map[*yaml.Node]judgedFile{}}
	files := map[string]map[string]*yaml.Node{}
	for _, kind := range fileKinds {
		named, err := d.filesAt(c.top, kind)
		if err != nil {
			return err
		}
		files[kind] = named
	}
	for _, name := range slices.Sorted(maps.Keys(c.services)) {
		if err := d.override(c.services[name].fields, files, name); err != nil {
			return fmt.Errorf("%w, and allowed_envs lets the deployer set it", err)
		}
	}
	return nil
}
