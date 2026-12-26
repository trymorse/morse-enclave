package attestation

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

const (
	composeRepoURLKey    = "PRIVATE_AI_GATEWAY_REPO_URL"
	composeRepoCommitKey = "PRIVATE_AI_GATEWAY_REPO_COMMIT"
	repoURLScheme        = "https://"
	sourceCommitSep      = "@"
)

var ErrSourceOverride = errors.New("allowed_envs lets the deployer set " + composeRepoURLKey + " or " + composeRepoCommitKey)

var (
	repoCommitForm    = regexp.MustCompile(`^[0-9a-f]{40}$`)
	digestPinnedImage = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/:-]*@sha256:[0-9a-f]{64}$`)
)

// AppCompose is the measured app_compose: dstack's manifest and the docker compose file it runs.
type AppCompose struct {
	PreLaunchScript string
	AllowedEnvs     []string
	// Manifest holds the manifest's other settings, as JSON decodes them, and Settings the compose file's other
	// top-level settings, but its x- extensions.
	Manifest map[string]any
	Settings map[string]any
	Services map[string]Service
	file     string
}

func ParseAppCompose(raw string) (AppCompose, error) {
	c, err := parseManifest(raw)
	if err != nil {
		return AppCompose{}, err
	}
	if c.Settings, c.Services, err = parseComposeFile(c.file); err != nil {
		return AppCompose{}, err
	}
	return c, nil
}

func parseManifest(raw string) (AppCompose, error) {
	fields, err := manifestFields(raw)
	if err != nil {
		return AppCompose{}, fmt.Errorf("app_compose is not JSON: %w", err)
	}
	var manifest struct {
		DockerComposeFile string
		PreLaunchScript   string
		AllowedEnvs       []string
	}
	for key, into := range map[string]any{
		"docker_compose_file": &manifest.DockerComposeFile,
		"pre_launch_script":   &manifest.PreLaunchScript,
		"allowed_envs":        &manifest.AllowedEnvs,
	} {
		if value, ok := fields[key]; ok {
			if err := json.Unmarshal(value, into); err != nil {
				return AppCompose{}, fmt.Errorf("app_compose %s: %w", key, err)
			}
		}
	}
	c := AppCompose{PreLaunchScript: manifest.PreLaunchScript, AllowedEnvs: manifest.AllowedEnvs, Manifest: map[string]any{}}
	for key, value := range fields {
		switch key {
		case "docker_compose_file", "pre_launch_script", "allowed_envs":
		default:
			var v any
			if err := json.Unmarshal(value, &v); err != nil {
				return AppCompose{}, fmt.Errorf("app_compose %s: %w", key, err)
			}
			c.Manifest[key] = v
		}
	}
	c.file = manifest.DockerComposeFile
	return c, nil
}

// manifestFields reads the manifest's top-level keys by their exact names, as dstack does. encoding/json would match
// a struct field case-insensitively and take the last of several spellings, so the checks could read a compose
// other than the one dstack runs.
func manifestFields(raw string) (map[string]json.RawMessage, error) {
	dec := json.NewDecoder(strings.NewReader(raw))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, errors.New("not an object")
	}
	fields := map[string]json.RawMessage{}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		key, _ := tok.(string)
		if _, seen := fields[key]; seen {
			return nil, fmt.Errorf("repeats %q", key)
		}
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return nil, err
		}
		fields[key] = value
	}
	if _, err := dec.Token(); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("holds more than one value")
	}
	return fields, nil
}

type launcher struct {
	service string
	image   string
	repoURL string
	commit  string
}

// launcher is the one service whose measured environment names the gateway source it builds. Its image
// is what runs that build, so it must be a digest the pins can compare.
func (c AppCompose) launcher() (launcher, error) {
	l, err := c.namedLauncher()
	if err == nil {
		err = c.sourceOverride()
	}
	if err != nil {
		return launcher{}, err
	}
	return l, nil
}

func (c AppCompose) sourceOverride() error {
	if slices.Contains(c.AllowedEnvs, composeRepoURLKey) || slices.Contains(c.AllowedEnvs, composeRepoCommitKey) {
		return ErrSourceOverride
	}
	return nil
}

// why: what the compose writes, without judging whether the proxy may serve it, so a refused file can still be proposed.
func (c AppCompose) namedLauncher() (launcher, error) {
	var setting []string
	for _, name := range slices.Sorted(maps.Keys(c.Services)) {
		env := c.Services[name].Environment
		_, hasURL := env[composeRepoURLKey]
		_, hasCommit := env[composeRepoCommitKey]
		if hasURL || hasCommit {
			setting = append(setting, name)
		}
	}
	if len(setting) != 1 {
		return launcher{}, fmt.Errorf("%d services set %s or %s in their environment, want 1: %s", len(setting), composeRepoURLKey, composeRepoCommitKey, strings.Join(setting, ", "))
	}
	name := setting[0]
	s := c.Services[name]
	l := launcher{service: name, image: s.Image, repoURL: s.Environment[composeRepoURLKey], commit: s.Environment[composeRepoCommitKey]}
	switch {
	case strings.ContainsRune(l.repoURL+l.commit, '$'):
		return launcher{}, fmt.Errorf("service %s interpolates %s=%q or %s=%q, want literals", name, composeRepoURLKey, l.repoURL, composeRepoCommitKey, l.commit)
	case !strings.HasPrefix(l.repoURL, repoURLScheme):
		return launcher{}, fmt.Errorf("service %s sets %s=%q, not an %s URL", name, composeRepoURLKey, l.repoURL, repoURLScheme)
	case !repoCommitForm.MatchString(l.commit):
		return launcher{}, fmt.Errorf("service %s sets %s=%q, not 40 lowercase hex", name, composeRepoCommitKey, l.commit)
	case !digestPinnedImage.MatchString(l.image):
		return launcher{}, fmt.Errorf("service %s runs image %q, not one pinned by sha256 digest", name, l.image)
	}
	return l, nil
}

type deployerVariables struct {
	listed   []string
	reviewed map[string]any
}

var nearReviewedInterpolations = map[string]any{
	"services.certbot-init.command":          "certonly --dns-cloudflare --dns-cloudflare-credentials /etc/cloudflare/credentials.ini --dns-cloudflare-propagation-seconds 30 --email ${CERTBOT_EMAIL} --agree-tos --no-eff-email --non-interactive --key-type ecdsa --elliptic-curve secp256r1 --cert-name completions.near.ai -d \"*.completions.near.ai\" -d \"completions.near.ai\" -d \"$HOSTNAME.hosts.near.ai\"\n",
	"configs.cloudflare_credentials.content": "dns_cloudflare_api_token = ${CLOUDFLARE_API_TOKEN}\n",
}

// why: compose hands each item of a list command to the program as one argument, never split, so a deployer value there
// cannot add an argument.
var nearGatewayReviewedInterpolations = map[string]any{
	"services.usage-signing-helper.command":        []string{"serve", "--certificate", "/run/usage-signing/cert.pem", "--private-key", "/run/usage-signing/key.pem", "--trust-anchor-arn", "${USAGE_SIGNING_TRUST_ANCHOR_ARN:?}", "--profile-arn", "${USAGE_SIGNING_PROFILE_ARN:?}", "--role-arn", "${USAGE_SIGNING_ROLE_ARN:?}", "--region", "${USAGE_SQS_REGION:?}", "--port", "9912"},
	"services.usage-events-signing-helper.command": []string{"serve", "--certificate", "/run/usage-signing/cert.pem", "--private-key", "/run/usage-signing/key.pem", "--trust-anchor-arn", "${USAGE_EVENTS_SIGNING_TRUST_ANCHOR_ARN:?}", "--profile-arn", "${USAGE_EVENTS_SIGNING_PROFILE_ARN:?}", "--role-arn", "${USAGE_EVENTS_SIGNING_ROLE_ARN:?}", "--region", "${USAGE_EVENTS_REGION:?}", "--port", "9913"},
}

func checkDeployerVariables(raw string, reviewed map[string]any) error {
	fields, err := manifestFields(raw)
	if err != nil {
		return fmt.Errorf("app_compose is not JSON: %w", err)
	}
	var composeFile string
	var allowedEnvs []string
	for key, into := range map[string]any{"docker_compose_file": &composeFile, "allowed_envs": &allowedEnvs} {
		if value, ok := fields[key]; ok {
			if err := json.Unmarshal(value, into); err != nil {
				return fmt.Errorf("app_compose %s: %w", key, err)
			}
		}
	}
	d := deployerVariables{listed: allowedEnvs, reviewed: reviewed}
	for documents := yaml.NewDecoder(strings.NewReader(composeFile)); ; {
		var doc yaml.Node
		var expanded any
		err := documents.Decode(&doc)
		if err == io.EOF {
			return nil
		}
		if err == nil {
			err = doc.Decode(&expanded)
		}
		if err != nil {
			return fmt.Errorf("docker_compose_file is not YAML: %w", err)
		}
		if err := d.check(&doc, nil); err != nil {
			return err
		}
	}
}

func holdsDeployerData(path []string) bool {
	return len(path) == 3 && path[0] == "services" && (path[2] == "environment" || path[2] == "labels")
}

func (d deployerVariables) check(n *yaml.Node, path []string) error {
	n = resolve(n)
	data := holdsDeployerData(path)
	switch n.Kind {
	case yaml.DocumentNode:
		for _, child := range n.Content {
			if err := d.check(child, path); err != nil {
				return err
			}
		}
	case yaml.SequenceNode:
		if d.reviewedList(path, n) {
			return nil
		}
		for i, item := range n.Content {
			item = resolve(item)
			at := slices.Concat(path, []string{strconv.Itoa(i)})
			if data && item.Kind == yaml.ScalarNode {
				if err := d.checkListed(at, item.Value); err != nil {
					return err
				}
				continue
			}
			if err := d.check(item, at); err != nil {
				return err
			}
		}
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			k, v := resolve(n.Content[i]), resolve(n.Content[i+1])
			if k.Tag == "!!merge" {
				merged := []*yaml.Node{v}
				if v.Kind == yaml.SequenceNode {
					merged = v.Content
				}
				for _, m := range merged {
					if err := d.check(m, path); err != nil {
						return err
					}
				}
				continue
			}
			if len(path) == 0 && strings.HasPrefix(k.Value, "x-") {
				continue
			}
			at := slices.Concat(path, []string{k.Value})
			if err := d.check(k, at); err != nil {
				return err
			}
			if data && v.Kind == yaml.ScalarNode && !setsCode(path, k.Value) {
				continue
			}
			if setsCode(path, k.Value) && v.Tag == "!!null" {
				if err := d.checkPassedThrough(at, k.Value); err != nil {
					return err
				}
			}
			if err := d.check(v, at); err != nil {
				return err
			}
		}
	case yaml.ScalarNode:
		return d.checkScalar(path, n.Value, len(n.Value))
	}
	return nil
}

// why: the program or its loader takes code from these variables, so a deployer value there runs what no pin measured.
func setsCode(path []string, name string) bool {
	return holdsDeployerData(path) && path[2] == "environment" && runsCode(name)
}

func (d deployerVariables) checkListed(at []string, entry string) error {
	name, _, assigned := strings.Cut(entry, "=")
	switch code := setsCode(at[:len(at)-1], name); {
	case !assigned && code:
		if err := d.checkScalar(at, entry, len(entry)); err != nil {
			return err
		}
		return d.checkPassedThrough(at, name)
	case !assigned || code:
		return d.checkScalar(at, entry, len(entry))
	}
	return d.checkScalar(at, entry, len(name))
}

// why: compose gives a variable named without a value the deployer's own value for it.
func (d deployerVariables) checkPassedThrough(at []string, name string) error {
	if slices.Contains(d.listed, name) {
		return fmt.Errorf("%s passes %s through, and allowed_envs lets the deployer set it", strings.Join(at, "."), name)
	}
	return nil
}

func (d deployerVariables) reviewedList(path []string, n *yaml.Node) bool {
	reviewed, ok := d.reviewed[strings.Join(path, ".")].([]string)
	if !ok || len(reviewed) != len(n.Content) {
		return false
	}
	for i, item := range n.Content {
		if item = resolve(item); item.Kind != yaml.ScalarNode || item.Value != reviewed[i] {
			return false
		}
	}
	return true
}

func (d deployerVariables) checkScalar(path []string, text string, literal int) error {
	at := strings.Join(path, ".")
	if reviewed, ok := d.reviewed[at].(string); ok && reviewed == text {
		return nil
	}
	for _, name := range Names(text[:literal]) {
		if slices.Contains(d.listed, name) {
			return fmt.Errorf("%s is %.200q, which interpolates %s, and allowed_envs lets the deployer set it", at, text, name)
		}
	}
	return nil
}
