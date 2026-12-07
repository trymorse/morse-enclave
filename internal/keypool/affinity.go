package keypool

import (
	"context"
	"crypto/sha256"
	"sync/atomic"

	"morse/backend/internal/affinity"
)

const seedDomain = "morse/key-affinity/v1\x00"

type Affinity struct {
	Seed    [32]byte
	HasSeed bool
	UsePool bool
}

type affinityCtxKey struct{}

func WithAffinity(ctx context.Context, a Affinity) context.Context {
	return context.WithValue(ctx, affinityCtxKey{}, a)
}

func AffinityOf(ctx context.Context) Affinity {
	a, _ := ctx.Value(affinityCtxKey{}).(Affinity)
	return a
}

func SeedFromDigest(model string, digest affinity.Digest) [32]byte {
	sum := digest.Sum()
	h := sha256.New()
	h.Write([]byte(seedDomain))
	h.Write([]byte(model))
	h.Write([]byte{0})
	h.Write(sum[:])
	var out [32]byte
	h.Sum(out[:0])
	return out
}

func SeedFromPartition(model, veilPartition string) [32]byte {
	h := sha256.New()
	h.Write([]byte(seedDomain))
	h.Write([]byte(model))
	h.Write([]byte{0})
	h.Write([]byte(veilPartition))
	var out [32]byte
	h.Sum(out[:0])
	return out
}

type keyEnvTracker struct {
	last atomic.Pointer[string]
}

type keyEnvCtxKey struct{}

func TrackKeyEnv(ctx context.Context) (context.Context, func() string) {
	t := &keyEnvTracker{}
	return context.WithValue(ctx, keyEnvCtxKey{}, t), func() string {
		if p := t.last.Load(); p != nil {
			return *p
		}
		return ""
	}
}

func recordKeyEnv(ctx context.Context, envName string) {
	if t, ok := ctx.Value(keyEnvCtxKey{}).(*keyEnvTracker); ok && t != nil {
		s := envName
		t.last.Store(&s)
	}
}
