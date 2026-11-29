package main

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/vraxter/core/pkg/kernel"
)

// SensorSource is an external EventSource injected into Vraxter core without
// modifying any core code.
type SensorSource struct {
	tenantID   string
	verticalID string
	events     []kernel.Event
	interval   time.Duration
}

// NewSensorSource builds a synthetic Cloud/Infra Sentinel EventSource.
func NewSensorSource(tenantID, verticalID string, interval time.Duration, events []kernel.Event) *SensorSource {
	return &SensorSource{
		tenantID:   tenantID,
		verticalID: verticalID,
		interval:   interval,
		events:     events,
	}
}

func (s *SensorSource) Name() string       { return "cloud-sentinel-sensor" }
func (s *SensorSource) TenantID() string   { return s.tenantID }
func (s *SensorSource) VerticalID() string { return s.verticalID }

func (s *SensorSource) Start(ctx context.Context, emit func(kernel.Event) error) error {
	for i, ev := range s.events {
		select {
		case <-ctx.Done():
			return nil
		default:
		}
		if ev.ID == "" {
			ev.ID = fmt.Sprintf("sentinel-ev-%04d", i+1)
		}
		if ev.Timestamp.IsZero() {
			ev.Timestamp = time.Now().UTC()
		}
		if err := emit(ev); err != nil {
			return err
		}
		if s.interval > 0 {
			timer := time.NewTimer(s.interval)
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil
			case <-timer.C:
			}
		}
	}
	<-ctx.Done()
	return nil
}

// IsolateWorkloadActuator is a native vertical Actuator strictly governed by
// PolicyGate and AuditLedger.
type IsolateWorkloadActuator struct {
	OnIsolate func(host string)
}

func (a *IsolateWorkloadActuator) Name() string { return "isolate-workload" }

func (a *IsolateWorkloadActuator) Execute(_ context.Context, decision kernel.PolicyDecision, params json.RawMessage) (json.RawMessage, error) {
	if !decision.Allowed || decision.DecisionID == "" {
		return nil, kernel.WrapError(kernel.ErrDenied, "IsolateWorkloadActuator.Execute", "missing valid PolicyDecision")
	}
	var p struct {
		Host string `json:"host"`
	}
	if err := json.Unmarshal(params, &p); err != nil || p.Host == "" {
		return nil, kernel.WrapError(kernel.ErrInvalidInput, "IsolateWorkloadActuator.Execute", "host parameter is required")
	}
	if a.OnIsolate != nil {
		a.OnIsolate(p.Host)
	}
	return json.Marshal(map[string]any{
		"isolated":    true,
		"host":        p.Host,
		"decision_id": decision.DecisionID,
	})
}
