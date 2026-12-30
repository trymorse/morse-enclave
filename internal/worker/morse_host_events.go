package worker

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"morse/backend/internal/morsetee"
)

const (
	MorseHostEventsPath      = "/morse-tee/events"
	MorseHostEventsPollEvery = 30 * time.Second
)

type MorseHostEventsRequest struct {
	Epoch string `json:"epoch,omitempty"`
	Ack   uint64 `json:"ack,omitempty"`
}

func (c *Client) TakeMorseHostEvents(ctx context.Context, req MorseHostEventsRequest) (morsetee.EventBatch, error) {
	resp, err := c.send(ctx, MorseHostEventsPath, req)
	if err != nil {
		return morsetee.EventBatch{}, err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusNotFound, http.StatusNoContent:
		return morsetee.EventBatch{}, nil
	case http.StatusOK:
		var batch morsetee.EventBatch
		err := json.NewDecoder(io.LimitReader(resp.Body, maxWireBody)).Decode(&batch)
		return batch, err
	}
	return morsetee.EventBatch{}, fmt.Errorf("worker: %s answered %d", MorseHostEventsPath, resp.StatusCode)
}
