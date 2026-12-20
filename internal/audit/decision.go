package audit

import (
	"context"
	"time"
)

type Decision struct {
	ID         int64     `json:"-"`
	Time       time.Time `json:"-"`
	Event      string    `json:"event"`
	Result     string    `json:"result"`
	HTTPStatus int       `json:"httpStatus"`
	Code       *string   `json:"code"`
	AppID      *string   `json:"appId"`
	Audience   *string   `json:"audience"`
}

type DecisionFilter struct {
	From, To                             time.Time
	Event, Result, AppID, Audience, Code string
	Limit                                int
	BeforeID                             int64
}

type DecisionStore interface {
	AppendDecision(context.Context, Decision) error
	Decisions(context.Context, DecisionFilter) ([]Decision, error)
	DecisionCounts(context.Context, DecisionFilter) (map[string]map[string]int64, error)
	PruneDecisions(context.Context, time.Time) error
}

var DecisionEvents = [...]string{"provider.verify", "token.issue", "token.verify", "forwardauth.denied", "token.introspect"}
var DecisionResults = [...]string{"success", "denied", "error"}
