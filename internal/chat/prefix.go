package chat

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"hash"
	"maps"
	"slices"
)

type Prefix [sha256.Size]byte

// why: an output limit changes nothing a host has read of the prompt, and an agent's next call often asks for another.
var fieldsAfterPrompt = append([]string{"messages", "stream", "stream_options"}, completionLimitFields...)

// why: a host's prompt cache matches a prompt only from its first byte, so each name covers every message before it.
func (r *Request) Prefixes(key []byte) ([]Prefix, bool) {
	msgs, err := r.Messages()
	if err != nil {
		return nil, false
	}
	settings := maps.Clone(r.fields)
	for _, name := range fieldsAfterPrompt {
		delete(settings, name)
	}
	mac := hmac.New(sha256.New, key)
	writeFields(mac, settings)
	last := Prefix(mac.Sum(nil))
	named := make([]Prefix, 0, len(msgs))
	for _, m := range msgs {
		mac.Reset()
		mac.Write(last[:])
		writeFields(mac, m.raw)
		last = Prefix(mac.Sum(nil))
		named = append(named, last)
	}
	return named, true
}

func writeFields(h hash.Hash, fields map[string]json.RawMessage) {
	for _, name := range slices.Sorted(maps.Keys(fields)) {
		writeSized(h, []byte(name))
		writeSized(h, fields[name])
	}
}

// why: each length comes first, so no two different sets of fields write the same bytes.
func writeSized(h hash.Hash, b []byte) {
	h.Write(binary.BigEndian.AppendUint64(nil, uint64(len(b))))
	h.Write(b)
}
