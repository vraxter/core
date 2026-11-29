package config

import (
	"fmt"
	"strings"

	"github.com/vraxter/core/pkg/kernel"
)

func validateSchedules(schedules []ScheduleConfig) error {
	seen := make(map[string]struct{}, len(schedules))
	for i, s := range schedules {
		id := strings.TrimSpace(s.ID)
		if id == "" {
			return kernel.WrapError(kernel.ErrInvalidConfig, "validateSchedules", fmt.Sprintf("schedule[%d] id is required", i))
		}
		if _, dup := seen[id]; dup {
			return kernel.WrapError(kernel.ErrInvalidConfig, "validateSchedules", "duplicate schedule id: "+id)
		}
		seen[id] = struct{}{}
		if !s.Enabled {
			continue
		}
		hasInterval := s.Interval > 0
		hasDaily := strings.TrimSpace(s.DailyUTC) != ""
		if !hasInterval && !hasDaily {
			return kernel.WrapError(kernel.ErrInvalidConfig, "validateSchedules", "enabled schedule requires positive interval or daily_utc: "+id)
		}
		if s.Interval < 0 || s.Jitter < 0 {
			return kernel.WrapError(kernel.ErrInvalidConfig, "validateSchedules", "schedule interval and jitter cannot be negative: "+id)
		}
		if hasInterval && s.Jitter >= s.Interval {
			return kernel.WrapError(kernel.ErrInvalidConfig, "validateSchedules", "schedule jitter must be less than interval: "+id)
		}
		if hasDaily {
			if _, err := parseDailyUTC(s.DailyUTC); err != nil {
				return kernel.WrapError(kernel.ErrInvalidConfig, "validateSchedules", "invalid daily_utc on schedule "+id+": "+err.Error())
			}
		}
	}
	return nil
}

func parseDailyUTC(spec string) (int, error) {
	parts := strings.Split(strings.TrimSpace(spec), ":")
	if len(parts) != 2 || len(parts[0]) != 2 || len(parts[1]) != 2 {
		return 0, fmt.Errorf("expected HH:MM UTC")
	}
	var h, m int
	if _, err := fmt.Sscanf(strings.TrimSpace(spec), "%02d:%02d", &h, &m); err != nil || h < 0 || h > 23 || m < 0 || m > 59 {
		return 0, fmt.Errorf("expected HH:MM in 00:00..23:59")
	}
	return h*60 + m, nil
}
