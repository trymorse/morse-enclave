package morsetee

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"

	"morse/backend/internal/attestation"
	"morse/backend/internal/baseurl"
	"morse/backend/internal/strictjson"
)

const hostListVersion = 1

//go:embed hosts.json
var hostList []byte

type listedHost struct {
	Environment   string `json:"environment"`
	ID            string `json:"id"`
	BaseURL       string `json:"base_url"`
	IngressKeyEnv string `json:"ingress_key_env"`
	LaunchFile    string `json:"launch_file"`
}

func ListedHosts(environment string, getenv func(string) string) ([]HostConfig, error) {
	return hostsListedIn(hostList, environment, getenv)
}

func hostsListedIn(file []byte, environment string, getenv func(string) string) ([]HostConfig, error) {
	if err := strictjson.UniqueKeys(file); err != nil {
		return nil, fmt.Errorf("morsetee: hosts.json: %w", err)
	}
	var list struct {
		SchemaVersion int          `json:"schema_version"`
		Hosts         []listedHost `json:"hosts"`
	}
	decoder := json.NewDecoder(bytes.NewReader(file))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&list); err != nil {
		return nil, fmt.Errorf("morsetee: hosts.json: %w", err)
	}
	if list.SchemaVersion != hostListVersion {
		return nil, fmt.Errorf("morsetee: hosts.json has schema version %d, want %d", list.SchemaVersion, hostListVersion)
	}
	byEnvironment := map[string][]HostConfig{}
	for _, listed := range list.Hosts {
		host, err := listed.config(getenv)
		// why: only the worker's own environment holds its hosts' keys.
		if err == nil && listed.Environment == environment && host.APIKey == "" {
			err = fmt.Errorf("ingress_key_env %s is unset", listed.IngressKeyEnv)
		}
		if err != nil {
			return nil, fmt.Errorf("morsetee: hosts.json host %q: %w", listed.ID, err)
		}
		byEnvironment[listed.Environment] = append(byEnvironment[listed.Environment], host)
	}
	for _, hosts := range byEnvironment {
		if err := validatePoolHosts(hosts); err != nil {
			return nil, err
		}
	}
	return byEnvironment[environment], nil
}

func (l listedHost) config(getenv func(string) string) (HostConfig, error) {
	if l.Environment != "dev" && l.Environment != "prod" {
		return HostConfig{}, fmt.Errorf("environment must be dev or prod, not %q", l.Environment)
	}
	if _, err := baseurl.Parse("base_url", "https://gpu-host.example.com", l.BaseURL); err != nil {
		return HostConfig{}, err
	}
	if l.IngressKeyEnv == "" {
		return HostConfig{}, errors.New("ingress_key_env is missing")
	}
	return HostConfig{
		ID: l.ID, BaseURL: l.BaseURL, APIKey: getenv(l.IngressKeyEnv), Tier: HostTierAttestedTEE,
		Identity: attestation.ConfOSHost{LaunchFile: []byte(l.LaunchFile)},
	}, nil
}
