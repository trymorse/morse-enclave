package health

import "morse/backend/internal/enum"

type MidstreamReason uint8

const (
	MidstreamOther MidstreamReason = iota
	MidstreamVendorError
	MidstreamEndedEarly
	MidstreamConnectionReset
	MidstreamUnreadableChunk
	MidstreamEmptyReply
)

var midstreamReasonNames = enum.Names[MidstreamReason]{
	MidstreamOther:           "other",
	MidstreamVendorError:     "vendor_error_event",
	MidstreamEndedEarly:      "stream_ended_early",
	MidstreamConnectionReset: "connection_reset",
	MidstreamUnreadableChunk: "unreadable_chunk",
	MidstreamEmptyReply:      "empty_reply",
}

func (r MidstreamReason) String() string { return midstreamReasonNames.String(r) }

func MidstreamReasons() []MidstreamReason { return midstreamReasonNames.Values() }
