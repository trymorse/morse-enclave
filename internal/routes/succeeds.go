package routes

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"morse/backend/internal/catalog"
)

// why: the apps carry a person's Settings > Models edits across each succession once, by At.
type Succession struct {
	Model catalog.ModelID `json:"model"`
	At    time.Time       `json:"at"`
}

// why: only lifecycleroutes' family check reads a kept_beside line; serving ignores it, so a stale line never stops a
// model's removal or the server's start.
type KeptBeside struct {
	Models []catalog.ModelID `json:"models"`
	Reason string            `json:"reason"`
}

func (k KeptBeside) Names(a, b catalog.ModelID) bool {
	return len(k.Models) == 2 && (k.Models[0] == a && k.Models[1] == b || k.Models[0] == b && k.Models[1] == a)
}

type succeedsAt struct {
	older catalog.ModelID
	tier  catalog.Tier
}

func checkSuccessions(rts []Route) error {
	named := map[catalog.ModelID][]Route{}
	var ids []catalog.ModelID
	for _, rt := range rts {
		if _, seen := named[rt.ID]; !seen {
			ids = append(ids, rt.ID)
		}
		named[rt.ID] = append(named[rt.ID], rt)
	}
	claimed := map[succeedsAt]catalog.ModelID{}
	next := map[catalog.ModelID]catalog.ModelID{}
	for _, id := range ids {
		s := named[id][0].Succeeds
		if s == nil {
			continue
		}
		if err := checkSuccession(id, *s, named, claimed); err != nil {
			return err
		}
		next[id] = s.Model
	}
	return successionLoop(ids, next)
}

func checkSuccession(id catalog.ModelID, s Succession, named map[catalog.ModelID][]Route, claimed map[succeedsAt]catalog.ModelID) error {
	older, served := named[s.Model]
	switch {
	case s.At.IsZero():
		return fmt.Errorf("model %q succeeds %s with no at; at is the RFC 3339 time it replaced it, by which the apps carry Settings > Models edits to it once", id, s.Model)
	case s.Model == id:
		return fmt.Errorf("model %q succeeds itself", id)
	case !served:
		return fmt.Errorf("model %q succeeds %s, which this file does not serve; a model that is gone is retired to its successor instead", id, s.Model)
	case named[id][0].Flag != "" && named[id][0].Flag != older[0].Flag:
		return fmt.Errorf("model %q succeeds %s and sets flag %s, which %s does not; the older model would leave the menu of everyone the flag leaves out", id, s.Model, named[id][0].Flag, s.Model)
	}
	shared, err := claimShared(id, s.Model, named, claimed)
	if err != nil {
		return err
	}
	if !shared {
		return fmt.Errorf("model %q succeeds %s, but they share no named tier; a successor replaces the older model only where both are listed", id, s.Model)
	}
	return nil
}

func claimShared(id, older catalog.ModelID, named map[catalog.ModelID][]Route, claimed map[succeedsAt]catalog.ModelID) (bool, error) {
	shared := false
	for _, n := range named[id] {
		for _, o := range named[older] {
			if n.Tier != o.Tier {
				continue
			}
			shared = true
			if err := compatible(n, o); err != nil {
				return true, err
			}
			k := succeedsAt{older, o.Tier}
			if other, taken := claimed[k]; taken && other != id {
				return true, fmt.Errorf("models %q and %q both succeed %s at tier %s; a model has one successor at each tier", other, id, older, o.Tier)
			}
			claimed[k] = id
		}
	}
	return shared, nil
}

// why: the apps move a saved pick and new chats to the successor, so it must serve the same kind of request, keep an
// adult model apart from a menu the Picker shows, and keep what the provider retains no longer than the older model did.
func compatible(n, o Route) error {
	switch {
	case n.Serves.Kind() != o.Serves.Kind():
		return fmt.Errorf("model %q succeeds %s at tier %s but serves %s, not %s", n.ID, o.ID, o.Tier, n.Serves.Kind(), o.Serves.Kind())
	case n.Adult != o.Adult:
		return fmt.Errorf("model %q succeeds %s at tier %s, and only one of them is adult", n.ID, o.ID, o.Tier)
	case n.Retention < o.Retention:
		return fmt.Errorf("model %q succeeds %s at tier %s with retention %s, weaker than %s", n.ID, o.ID, o.Tier, n.Retention, o.Retention)
	case !o.RequiresPlan.AtLeast(n.RequiresPlan):
		return fmt.Errorf("model %q succeeds %s at tier %s but requires plan %s, which the older model does not", n.ID, o.ID, o.Tier, n.RequiresPlan)
	}
	return nil
}

func successionLoop(ids []catalog.ModelID, next map[catalog.ModelID]catalog.ModelID) error {
	for _, id := range ids {
		chain := []catalog.ModelID{id}
		for at, ok := next[id]; ok; at, ok = next[at] {
			if slices.Contains(chain, at) {
				names := make([]string, 0, len(chain)+1)
				for _, c := range append(chain, at) {
					names = append(names, string(c))
				}
				return fmt.Errorf("the successions %s loop", strings.Join(names, " succeeds "))
			}
			chain = append(chain, at)
		}
	}
	return nil
}
