package worker

import (
	"cmp"
	"errors"
	"slices"
	"strings"

	"morse/backend/internal/apierr"
)

//sumtype:decl
type narrowing interface{ isNarrowing() }

type strictNarrowing struct {
	name     string
	excludes PodExclusion
	keep     func([]chatRoute) ([]chatRoute, error)
}

type relaxableNarrowing struct {
	name     string
	excludes PodExclusion
	options  func(meeting []chatRoute) ([]relaxableOption, error)
}

func (strictNarrowing) isNarrowing()    {}
func (relaxableNarrowing) isNarrowing() {}

type relaxableOption struct {
	field   string
	meets   func(chatRoute) bool
	relaxes relaxRule
}

type relaxRule int

const (
	relaxAlways relaxRule = iota + 1
	relaxBehindUltraGPUHosts
)

var errUndeclaredNarrowing = errors.New("worker: a chat narrowing declares neither strict nor relaxable")

type ranking struct {
	routes   []chatRoute
	rules    map[string]relaxRule
	gpuMet   map[string]bool
	excluded PodExclusion
	unmetErr error
}

func ranked(routes []chatRoute, steps []narrowing) ([]chatRoute, PodExclusion, error) {
	r := ranking{routes: slices.Clone(routes), rules: map[string]relaxRule{}, gpuMet: map[string]bool{}}
	for _, step := range steps {
		if err := r.apply(step); err != nil {
			return nil, r.excluded, err
		}
	}
	return r.result()
}

func (r *ranking) apply(step narrowing) error {
	switch s := step.(type) {
	case strictNarrowing:
		return r.strict(s)
	case relaxableNarrowing:
		return r.relaxable(s)
	case nil:
		return errUndeclaredNarrowing
	}
	panic("worker: unknown narrowing")
}

func meetingOf(routes []chatRoute) []chatRoute {
	return slices.DeleteFunc(slices.Clone(routes), chatRoute.lastResort)
}

// why: once a strict narrowing leaves no route meeting every option, unmetErr is what it refuses those routes with,
// the refusal the chat got before relaxable options existed; it answers when the relaxed routes cannot serve either.
func (r *ranking) strict(s strictNarrowing) error {
	meeting := meetingOf(r.routes)
	kept, err := s.keep(r.routes)
	if err != nil {
		return cmp.Or(r.unmetErr, err)
	}
	if r.unmetErr == nil && len(meeting) > 0 && len(meetingOf(kept)) == 0 {
		_, r.unmetErr = s.keep(meeting)
	}
	r.note(s.excludes, meeting, kept)
	r.routes = kept
	return nil
}

func (r *ranking) relaxable(s relaxableNarrowing) error {
	meeting := meetingOf(r.routes)
	options, err := s.options(meeting)
	if err != nil {
		return cmp.Or(r.unmetErr, err)
	}
	for _, o := range options {
		r.rules[o.field] = o.relaxes
		r.gpuMet[o.field] = slices.ContainsFunc(meeting, func(m chatRoute) bool { return m.UltraPod && o.meets(m) })
		for i, route := range r.routes {
			if !o.meets(route) {
				r.routes[i].sentWithout = append(slices.Clip(route.sentWithout), o.field)
			}
		}
	}
	// why: a later strict narrowing may read the list's first route, as one_tier does, so it must meet every option.
	slices.SortStableFunc(r.routes, func(a, b chatRoute) int { return cmp.Compare(len(a.sentWithout), len(b.sentWithout)) })
	r.note(s.excludes, meeting, r.routes)
	return nil
}

func (r *ranking) note(excludes PodExclusion, before, after []chatRoute) {
	if r.excluded != PodNotExcluded || !hasUltraPod(before) {
		return
	}
	if !hasUltraPod(meetingOf(after)) {
		r.excluded = excludes
	}
}

func (r *ranking) result() ([]chatRoute, PodExclusion, error) {
	kept := slices.DeleteFunc(slices.Clone(r.routes), func(route chatRoute) bool {
		return slices.ContainsFunc(route.sentWithout, func(field string) bool { return !r.mayGoWithout(field) })
	})
	if len(kept) == 0 {
		return nil, r.excluded, cmp.Or[error](r.unmetErr, apierr.ErrModelNotFound)
	}
	for i := range kept {
		kept[i].sentWithout = bodyFieldsFirst(kept[i].sentWithout)
	}
	return kept, r.excluded, nil
}

// why: an option relaxed behind Ultra GPU hosts follows only an Ultra GPU host that met it, and only while no vendor
// meets every option: such a vendor serves the chat as asked.
func (r *ranking) mayGoWithout(field string) bool {
	switch r.rules[field] {
	case relaxAlways:
		return true
	case relaxBehindUltraGPUHosts:
		return r.gpuMet[field] && !slices.ContainsFunc(r.routes, func(route chatRoute) bool { return !route.UltraPod && !route.lastResort() })
	}
	panic("worker: unknown relax rule for " + field)
}

func bodyFieldsFirst(fields []string) []string {
	ordered := slices.Clone(fields)
	provider := func(field string) int {
		if strings.HasPrefix(field, "provider.") {
			return 1
		}
		return 0
	}
	slices.SortStableFunc(ordered, func(a, b string) int { return cmp.Compare(provider(a), provider(b)) })
	return ordered
}
