package routes

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"morse/backend/internal/catalog"
)

const (
	MaxPicks = 40
	MaxBlurb = 80
)

type MenuPick struct {
	Model catalog.ModelID `json:"model"`
	Blurb *string         `json:"blurb"`
}

// why: Starts names routes, not models, as two hosts of one model can sit apart in a mode's start order (the
// TEE's qwen3.8-27b routes did when the order moved here from the apps).
type Menu struct {
	Picks  []MenuPick `json:"picks"`
	Starts []string   `json:"starts"`
}

type Menus map[catalog.Tier]Menu

func BlurbFits(b string) bool {
	return b != "" && len([]rune(b)) <= MaxBlurb && !strings.ContainsAny(b, "\r\n")
}

func (m Menu) Models() []catalog.ModelID {
	var ids []catalog.ModelID
	for _, p := range m.Picks {
		ids = append(ids, p.Model)
	}
	return ids
}

func (m Menu) check() error {
	if len(m.Picks) > MaxPicks {
		return fmt.Errorf("picks may list at most %d models", MaxPicks)
	}
	ids := m.Models()
	for i, p := range m.Picks {
		if slices.Contains(ids[:i], p.Model) {
			return fmt.Errorf("%s is picked twice", p.Model)
		}
		if p.Blurb != nil && !BlurbFits(*p.Blurb) {
			return fmt.Errorf("%s's blurb must be 1 to %d characters on one line, or left out", p.Model, MaxBlurb)
		}
	}
	for i, name := range m.Starts {
		if slices.Contains(m.Starts[:i], name) {
			return fmt.Errorf("%s starts twice", name)
		}
	}
	return nil
}

func menusOf(raw json.RawMessage, rts []Route) (Menus, error) {
	out := Menus{}
	if raw == nil {
		return out, nil
	}
	var byName map[string]Menu
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&byName); err != nil {
		return nil, fmt.Errorf("routes file menus: %w", err)
	}
	for name, m := range byName {
		tier, err := catalog.ParseTier(name)
		if err != nil {
			return nil, fmt.Errorf("routes file menus: %w", err)
		}
		if err := m.check(); err != nil {
			return nil, fmt.Errorf("routes file menus %s: %w", tier, err)
		}
		if err := servesMenu(tier, m, rts); err != nil {
			return nil, fmt.Errorf("routes file menus %s: %w", tier, err)
		}
		out[tier] = m
	}
	return out, nil
}

func servesMenu(tier catalog.Tier, m Menu, rts []Route) error {
	chats := func(rt Route) bool {
		_, ok := ChatOf(rt.Serves)
		return ok && rt.Tier == tier && !rt.Adult
	}
	for _, id := range m.Models() {
		if !slices.ContainsFunc(rts, func(rt Route) bool { return rt.ID == id && chats(rt) }) {
			return fmt.Errorf("%s is no chat model this file serves at %s to everyone", id, tier)
		}
	}
	for _, name := range m.Starts {
		if !slices.ContainsFunc(rts, func(rt Route) bool { return rt.Model == name && chats(rt) }) {
			return fmt.Errorf("starts names %s, which is no chat this file serves at %s to everyone", name, tier)
		}
	}
	return nil
}
