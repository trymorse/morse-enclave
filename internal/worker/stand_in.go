package worker

import (
	"cmp"
	"slices"

	"morse/backend/internal/catalog"
	"morse/backend/internal/chat"
)

// why: what answers for a paused model keeps the privacy the caller chose: no route below the lowest tier the name they
// sent reaches in the clear, or below the request's or its key's own floor. A request sealed to the paused model's own
// enclave, or one that had to be, can be read by no other host, so it stays and is told the model is paused.
func (w *InProcess) standIn(paused chatName, c candidateOpenCtx) (chatName, bool) {
	to, moved := c.o.Replacements[string(paused.model)]
	asked := paused.inTheClear(c.ask)
	if !moved || c.p.scheme != nil || len(asked) == 0 {
		return chatName{}, false
	}
	live, known := w.chatFor(to, c.o.KeyCaller)
	if _, err := paused.reach(c.p, c.ask, c.compaction, c.want, c.o.KeyFloor); !known || err != nil {
		return chatName{}, false
	}
	lowest := slices.MinFunc(asked, func(a, b chatRoute) int { return cmp.Compare(a.tier, b.tier) }).tier
	floor := max(lowest, c.want.floor, c.o.KeyFloor)
	next := chatName{model: live.model, plaintext: fromTier(live.plaintext, floor)}
	if c.ask == askOnBehalf {
		next.onBehalf = fromTier(live.onBehalf, floor)
	}
	next.named = next.inTheClear(c.ask)
	return next, len(next.named) > 0
}

func (n chatName) inTheClear(ask chatAsk) []chatRoute {
	if ask != askOnBehalf {
		return n.plaintext
	}
	return slices.Concat(n.plaintext, n.onBehalf)
}

func fromTier(routes []chatRoute, floor catalog.Tier) []chatRoute {
	return slices.DeleteFunc(slices.Clone(routes), func(r chatRoute) bool { return r.tier < floor })
}

type nonChat struct {
	model catalog.ModelID
	tier  catalog.Tier
}

func answering[V any](w *InProcess, o Opening, kind map[string]V, name string) (live, successor string) {
	asked := w.nonChats[name]
	to, moved := o.Replacements[string(asked.model)]
	next := w.nonChats[to]
	if _, sameKind := kind[to]; !moved || !sameKind || next.tier < max(asked.tier, o.KeyFloor) {
		return name, w.retired[name]
	}
	return to, string(next.model)
}

func successorHeaders(successor string) []chat.Header {
	if successor == "" {
		return nil
	}
	return []chat.Header{{Name: HeaderModelSuccessor, Value: successor}}
}
