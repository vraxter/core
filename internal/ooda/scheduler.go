package ooda

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"

	"github.com/vraxter/core/pkg/config"
	"github.com/vraxter/core/pkg/kernel"
)

// ScheduleEventKind is the canonical Event.Kind emitted on every schedule tick.
const ScheduleEventKind = "schedule.tick"

// ScheduledEventSource implements kernel.EventSource in pure Go (stdlib tickers
// + daily UTC matching + CSPRNG jitter + atomic overlap protection) so Vraxter
// can drive proactive audits and daily briefings with zero external cron deps.
type ScheduledEventSource struct {
	tenantID   string
	verticalID string
	schedules  []config.ScheduleConfig
	telemetry  kernel.TelemetrySink
	clock      func() time.Time
	overlapRun func(ctx context.Context, sched config.ScheduleConfig, ev kernel.Event, emit func(kernel.Event) error) error
}

// NewScheduledEventSource constructs a pure-Go ScheduledEventSource for enabled
// schedules in VerticalConfig.Schedules.
func NewScheduledEventSource(
	tenantID, verticalID string,
	schedules []config.ScheduleConfig,
	telemetry kernel.TelemetrySink,
	clock func() time.Time,
) *ScheduledEventSource {
	if clock == nil {
		clock = time.Now
	}
	enabled := make([]config.ScheduleConfig, 0, len(schedules))
	for _, s := range schedules {
		if s.Enabled {
			enabled = append(enabled, s)
		}
	}
	return &ScheduledEventSource{
		tenantID:   kernel.NormalizeTenantID(tenantID),
		verticalID: strings.TrimSpace(verticalID),
		schedules:  enabled,
		telemetry:  telemetry,
		clock:      clock,
	}
}

// SetTickHandler overrides how each tick executes (useful for deterministic
// overlap-protection testing or direct session briefing orchestration).
func (s *ScheduledEventSource) SetTickHandler(fn func(ctx context.Context, sched config.ScheduleConfig, ev kernel.Event, emit func(kernel.Event) error) error) {
	s.overlapRun = fn
}

func (s *ScheduledEventSource) Name() string       { return "vraxter-scheduler" }
func (s *ScheduledEventSource) TenantID() string   { return s.tenantID }
func (s *ScheduledEventSource) VerticalID() string { return s.verticalID }

// Start runs one lightweight goroutine per enabled schedule and exits cleanly
// when ctx is canceled during Kernel.Stop(ctx).
func (s *ScheduledEventSource) Start(ctx context.Context, emit func(kernel.Event) error) error {
	if len(s.schedules) == 0 {
		<-ctx.Done()
		return nil
	}
	var wg sync.WaitGroup
	for _, sched := range s.schedules {
		wg.Add(1)
		go func(sc config.ScheduleConfig) {
			defer wg.Done()
			s.runSchedule(ctx, sc, emit)
		}(sched)
	}
	wg.Wait()
	return nil
}

func (s *ScheduledEventSource) runSchedule(ctx context.Context, sched config.ScheduleConfig, emit func(kernel.Event) error) {
	var inFlight atomic.Bool
	var runWG sync.WaitGroup
	defer runWG.Wait()

	trigger := func(tickAt time.Time) {
		if !inFlight.CompareAndSwap(false, true) {
			s.publishSkipTelemetry(ctx, sched, "previous run still in progress")
			return
		}
		runWG.Add(1)
		go func() {
			defer runWG.Done()
			defer inFlight.Store(false)

			if sched.Jitter > 0 {
				delay := randomDuration(sched.Jitter)
				if delay > 0 {
					timer := time.NewTimer(delay)
					select {
					case <-ctx.Done():
						timer.Stop()
						return
					case <-timer.C:
					}
				}
			}
			ev, err := s.buildTickEvent(sched, tickAt)
			if err != nil {
				return
			}
			if s.overlapRun != nil {
				_ = s.overlapRun(ctx, sched, ev, emit)
				return
			}
			_ = emit(ev)
		}()
	}

	if sched.Interval > 0 {
		ticker := time.NewTicker(sched.Interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case t := <-ticker.C:
				trigger(t.UTC())
			}
		}
	}

	// Daily UTC schedule (e.g. "08:00"): wakes precisely at next scheduled UTC minute.
	targetMin, err := parseScheduleDailyMinutes(sched.DailyUTC)
	if err != nil {
		return
	}
	for {
		now := s.clock().UTC()
		wait := durationUntilNextDailyUTC(now, targetMin)
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case t := <-timer.C:
			trigger(t.UTC())
		}
	}
}

func (s *ScheduledEventSource) buildTickEvent(sched config.ScheduleConfig, tickAt time.Time) (kernel.Event, error) {
	id, err := uuid.NewV7()
	if err != nil {
		return kernel.Event{}, err
	}
	payload := mustMarshalJSON(map[string]any{
		"schedule_id":         sched.ID,
		"target_session_id":   strings.TrimSpace(sched.TargetSessionID),
		"prompt_or_rule_hint": strings.TrimSpace(sched.PromptOrRuleHint),
		"tick_at":             tickAt.UTC().Format(time.RFC3339Nano),
	})
	return kernel.Event{
		ID:         id.String(),
		TenantID:   s.tenantID,
		VerticalID: s.verticalID,
		SessionID:  strings.TrimSpace(sched.TargetSessionID),
		Source:     "scheduler:" + sched.ID,
		Kind:       ScheduleEventKind,
		Timestamp:  tickAt.UTC(),
		Payload:    payload,
		Metadata: map[string]string{
			"schedule_id": sched.ID,
		},
	}, nil
}

func (s *ScheduledEventSource) publishSkipTelemetry(ctx context.Context, sched config.ScheduleConfig, reason string) {
	if s.telemetry == nil {
		return
	}
	id, _ := uuid.NewV7()
	s.telemetry.Publish(ctx, kernel.TelemetryEvent{
		ID:         id.String(),
		TenantID:   s.tenantID,
		VerticalID: s.verticalID,
		Kind:       kernel.TelemetryScheduleSkipped,
		Timestamp:  s.clock().UTC(),
		Details: mustMarshalJSON(map[string]any{
			"schedule_id": sched.ID,
			"skipped":     "overlap",
			"reason":      reason,
		}),
	})
}

func randomDuration(max time.Duration) time.Duration {
	if max <= 0 {
		return 0
	}
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return 0
	}
	return time.Duration(binary.LittleEndian.Uint64(b[:]) % uint64(max))
}

func parseScheduleDailyMinutes(spec string) (int, error) {
	var h, m int
	if _, err := fmt.Sscanf(strings.TrimSpace(spec), "%02d:%02d", &h, &m); err != nil || h < 0 || h > 23 || m < 0 || m > 59 {
		return 0, fmt.Errorf("invalid daily_utc %q", spec)
	}
	return h*60 + m, nil
}

func durationUntilNextDailyUTC(now time.Time, targetMinutes int) time.Duration {
	y, m, d := now.UTC().Date()
	next := time.Date(y, m, d, targetMinutes/60, targetMinutes%60, 0, 0, time.UTC)
	if !next.After(now.UTC()) {
		next = next.Add(24 * time.Hour)
	}
	return next.Sub(now.UTC())
}
