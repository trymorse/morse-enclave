package media

import "time"

const RefReadTTL = 30 * time.Minute

type RefSlot struct {
	PutURL    string `json:"put_url"`
	GetURL    string `json:"get_url"`
	DeleteURL string `json:"delete_url"`
}

type SealedRef struct {
	Body        []byte
	ContentType string
	URL         string
}

type RefSealer func(slot RefSlot, mediaType string, plain []byte) (SealedRef, error)
