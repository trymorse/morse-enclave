package attestation

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
)

// why: compiled in apart from tinfoil_pins.json: a released enclave refuses a signed tinfoil_pins.json
// that carries a key it does not know.
//
//go:embed tinfoil_projects.json
var tinfoilProjectsJSON []byte

var tinfoilProjects = sync.OnceValue(func() map[string]string {
	projects, err := ParseTinfoilProjects(tinfoilProjectsJSON)
	if err != nil {
		panic("attestation: embedded tinfoil_projects.json: " + err.Error())
	}
	return projects
})

func TinfoilProjects() map[string]string { return tinfoilProjects() }

func ParseTinfoilProjects(raw []byte) (map[string]string, error) {
	var file struct {
		Models map[string]string `json:"models"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&file); err != nil {
		return nil, err
	}
	if len(file.Models) == 0 {
		return nil, errors.New("names no model")
	}
	for model, project := range file.Models {
		owner, name, ok := strings.Cut(project, "/")
		if model == "" || !ok || owner == "" || name == "" || strings.Contains(name, "/") {
			return nil, fmt.Errorf("model %q names project %q, want owner/name", model, project)
		}
	}
	return file.Models, nil
}
