package worker

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

const DoorRefusalsPath = "/door/refusals"

const DoorRefusalPollEvery = time.Minute

type DoorRefusalCount struct {
	Hour   time.Time `json:"hour"`
	Host   string    `json:"host"`
	Status int       `json:"status"`
	Code   string    `json:"code"`
	Count  int64     `json:"count"`
}

func (c *Client) TakeDoorRefusals(ctx context.Context, enabled bool) ([]DoorRefusalCount, error) {
	resp, err := c.send(ctx, DoorRefusalsPath, enabled)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusNotFound, http.StatusNoContent:
		return nil, nil
	case http.StatusOK:
		var counts []DoorRefusalCount
		err := json.NewDecoder(io.LimitReader(resp.Body, maxWireBody)).Decode(&counts)
		return counts, err
	}
	return nil, fmt.Errorf("worker: %s answered %d", DoorRefusalsPath, resp.StatusCode)
}
