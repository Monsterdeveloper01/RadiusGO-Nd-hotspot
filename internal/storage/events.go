package storage

import (
	"sync"
	"sync/atomic"
	"time"
)

const maxEventBuffer = 150

// EventBuffer stores recent AAA telemetry events in a thread-safe ring buffer
type EventBuffer struct {
	mu       sync.RWMutex
	events   []*RadiusLog
	seq      atomic.Int64
	fraudTTL map[string]time.Time
}

func NewEventBuffer() *EventBuffer {
	return &EventBuffer{
		events:   make([]*RadiusLog, 0, maxEventBuffer),
		fraudTTL: make(map[string]time.Time),
	}
}

func (eb *EventBuffer) Add(eventType, status, username, clientIP, message string) {
	id := eb.seq.Add(1)
	entry := &RadiusLog{
		ID:        id,
		Type:      eventType,
		Status:    status,
		Username:  username,
		ClientIP:  clientIP,
		Message:   message,
		CreatedAt: time.Now(),
	}

	eb.mu.Lock()
	defer eb.mu.Unlock()

	if len(eb.events) >= maxEventBuffer {
		// Drop oldest
		copy(eb.events, eb.events[1:])
		eb.events[len(eb.events)-1] = entry
	} else {
		eb.events = append(eb.events, entry)
	}
}

func (eb *EventBuffer) Recent(limit int) []*RadiusLog {
	eb.mu.RLock()
	defer eb.mu.RUnlock()

	if limit <= 0 || limit > len(eb.events) {
		limit = len(eb.events)
	}

	// Return newest first
	result := make([]*RadiusLog, 0, limit)
	for i := len(eb.events) - 1; i >= len(eb.events)-limit; i-- {
		result = append(result, eb.events[i])
	}
	return result
}

// ShouldRecordFraud checks and updates the 5-minute deduplication window for a fraud key
func (eb *EventBuffer) ShouldRecordFraud(key string) bool {
	eb.mu.Lock()
	defer eb.mu.Unlock()

	now := time.Now()
	if last, exists := eb.fraudTTL[key]; exists && now.Sub(last) < 5*time.Minute {
		return false
	}
	eb.fraudTTL[key] = now

	// Prune old entries occasionally
	if len(eb.fraudTTL) > 500 {
		for k, t := range eb.fraudTTL {
			if now.Sub(t) >= 5*time.Minute {
				delete(eb.fraudTTL, k)
			}
		}
	}
	return true
}
