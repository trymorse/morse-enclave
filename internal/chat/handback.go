package chat

type ValueHandBack struct {
	PromptMicrosPerMTok     int64 `json:"prompt_micros_per_mtok"`
	CachedMicrosPerMTok     int64 `json:"cached_micros_per_mtok"`
	CompletionMicrosPerMTok int64 `json:"completion_micros_per_mtok"`
	VendorWarm              bool  `json:"vendor_warm,omitempty"`
}
