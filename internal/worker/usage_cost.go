package worker

import (
	"cmp"
	"net/http"

	"morse/backend/internal/billing/measure"
	"morse/backend/internal/billing/money"
	"morse/backend/internal/chat"
)

const HeaderCost = "X-Morse-Cost"

type keyBill struct {
	price money.Price
	veil  money.Micros
}

// why: the Veil's scan has run by the time an attempt starts, and the ledger charges it inside the chat's cost, so usage.cost
// carries it too.
func (o *openedChat) usageCost(g ChatGrant) *keyBill {
	if o.protocol.scheme != nil || g.KeyPrice == nil {
		return nil
	}
	bill := &keyBill{price: *g.KeyPrice}
	if v := o.veilMeasure; v != nil && v.Failed != VeilSelfCheck {
		bill.veil = g.VeilPrice.Of(v.Calls, v.Tokens)
	}
	return bill
}

func (b *keyBill) amount(reported chat.Usage, unanswered bool) *money.Micros {
	if b == nil {
		return nil
	}
	cost := b.price.Bill(measure.Measurement{Tokens: reported.Normalized(), Unanswered: unanswered}).Cost + b.veil
	return &cost
}

func costed(c chat.Chunk, bill *keyBill, reported chat.Usage, unanswered bool) chat.Chunk {
	cost := bill.amount(reported, unanswered)
	if cost == nil {
		return c
	}
	return c.AddToUsage("cost", []byte(cost.DollarFigure()))
}

func applyWholeCost(w http.ResponseWriter, body chat.Chunk, price *keyBill, tokens chat.Usage, isUnanswered bool) (chat.Chunk, *money.Micros) {
	cost := price.amount(tokens, isUnanswered)
	if cost != nil {
		w.Header().Set(HeaderCost, cost.DollarFigure())
		body = body.AddToUsage("cost", []byte(cost.DollarFigure()))
	}
	return body, cost
}

func (s *sseWriter) emitHoldingUsage(c chat.Chunk) error {
	if s.holdUsage && s.price != nil && c.CarriesUsage() {
		s.heldUsage = &c
		return nil
	}
	return s.emit(c)
}

func (s *sseWriter) releaseUsage(reported chat.Usage, err error) error {
	if s.heldUsage == nil {
		return err
	}
	if err == nil {
		err = s.flushPending()
	}
	finish, sent := s.finishAndSent()
	c := costed(*s.heldUsage, s.price, reported, unanswered(finish, sent))
	s.heldUsage = nil
	return cmp.Or(err, s.emit(c))
}
