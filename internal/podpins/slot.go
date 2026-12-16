package podpins

import (
	"context"
	"fmt"
	"sync"

	"morse/backend/internal/catalog"
	"morse/backend/internal/chat"
	"morse/backend/internal/podstate"
	"morse/backend/internal/upstream"
)

// why: a call keeps the pod it started on, so a stream on a pod the list then drains or forgets finishes where it
// began.
type SlotChat struct {
	endpoint catalog.EndpointID
	pods     *Table
	build    func(base string, key []byte) chat.Provider

	mu    sync.Mutex
	built map[slotPod]chat.Provider
}

type slotPod struct{ base, key string }

func NewSlotChat(endpoint catalog.EndpointID, pods *Table, build func(base string, key []byte) chat.Provider) *SlotChat {
	return &SlotChat{endpoint: endpoint, pods: pods, build: build}
}

func (s *SlotChat) ForwardsSettings() {}

func (s *SlotChat) current(ctx context.Context, granted string) (chat.Provider, error) {
	list, authErr := s.pods.authorized(ctx)
	pod, ok := list.Pods[s.endpoint]
	if !ok {
		return nil, fmt.Errorf("%w: %w: %w: pod slot %s holds no pod", upstream.ErrNotSent, upstream.ErrUnreachable, podstate.ErrSlotRefused, s.endpoint)
	}
	if pod.State != Serving || pod.ID() != granted {
		return nil, fmt.Errorf("%w: %w: %w: pod slot %s holds pod %s (%s), not the granted %q", upstream.ErrNotSent, upstream.ErrUnreachable, podstate.ErrSlotRefused, s.endpoint, pod.ID(), pod.State, granted)
	}
	if authErr != nil {
		return nil, fmt.Errorf("%w: %w: %w: pod slot %s holds pod %s, no longer shown authorized: %w", upstream.ErrNotSent, upstream.ErrUnreachable, podstate.ErrSlotRefused, s.endpoint, pod.ID(), authErr)
	}
	at := slotPod{base: pod.BaseURL, key: string(pod.EHBPKey)}
	s.mu.Lock()
	defer s.mu.Unlock()
	if p, ok := s.built[at]; ok {
		return p, nil
	}
	p := s.build(pod.BaseURL, pod.EHBPKey)
	// why: a slot holds one pod at a time; dropping the senders of pods it no longer holds keeps their connections
	// from piling up as pods are replaced, while a call already running keeps the provider it took.
	s.built = map[slotPod]chat.Provider{at: p}
	return p, nil
}

func (s *SlotChat) Stream(ctx context.Context, c chat.Call, emit func(chat.Chunk) error) (chat.Usage, error) {
	p, err := s.current(ctx, c.Pod)
	if err != nil {
		return chat.Usage{}, err
	}
	return p.Stream(ctx, c, emit)
}

func (s *SlotChat) Complete(ctx context.Context, c chat.Call) (chat.Chunk, chat.Usage, error) {
	p, err := s.current(ctx, c.Pod)
	if err != nil {
		return chat.Chunk{}, chat.Usage{}, err
	}
	return p.Complete(ctx, c)
}

// why: a slot whose own ingress key is not kept holds no key a pod would take, so it refuses every call unsent and
// the call goes to another carrier.
type UnkeyedSlot struct {
	Endpoint catalog.EndpointID
	KeyEnv   string
}

func (u UnkeyedSlot) ForwardsSettings() {}

func (u UnkeyedSlot) refusal() error {
	return fmt.Errorf("%w: %w: %w: pod slot %s has no ingress key: %s is unset", upstream.ErrNotSent, upstream.ErrUnreachable, podstate.ErrSlotRefused, u.Endpoint, u.KeyEnv)
}

func (u UnkeyedSlot) Stream(context.Context, chat.Call, func(chat.Chunk) error) (chat.Usage, error) {
	return chat.Usage{}, u.refusal()
}

func (u UnkeyedSlot) Complete(context.Context, chat.Call) (chat.Chunk, chat.Usage, error) {
	return chat.Chunk{}, chat.Usage{}, u.refusal()
}
