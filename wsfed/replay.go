// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package wsfed

import (
	"fmt"
	"sync"
	"time"
)

// MemoryReplayCache remembers accepted assertion ids so a bearer assertion is
// one-time. It is keyed by an HMAC of the assertion id under a random key
// made with the cache, never by the id itself.
type MemoryReplayCache struct {
	mu      sync.Mutex
	entries map[string]int64
	max     int
	seal    *recordSealer
}

func NewMemoryReplayCache(maxEntries int) *MemoryReplayCache {
	if maxEntries <= 0 {
		maxEntries = 10000
	}
	seal, err := newRecordSealer("wsfed-replay")
	if err != nil {
		// crypto/rand does not fail on any platform Go supports.
		panic("wsfed: no random replay key: " + err.Error())
	}
	return &MemoryReplayCache{entries: map[string]int64{}, max: maxEntries, seal: seal}
}

// CheckAndRecord reports whether assertionID is still live. A new id is recorded until expiresAt.
func (c *MemoryReplayCache) CheckAndRecord(assertionID string, expiresAt time.Time) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now().UTC().UnixMilli()
	if c.seal == nil {
		seal, err := newRecordSealer("wsfed-replay")
		if err != nil {
			return false, fmt.Errorf("the replay cache could not be keyed")
		}
		c.seal = seal
		if c.entries == nil {
			c.entries = map[string]int64{}
		}
	}
	key := c.seal.slot(assertionID)
	if until, ok := c.entries[key]; ok && until > now {
		return true, nil
	}
	if len(c.entries) >= c.max {
		for key, value := range c.entries {
			if value <= now {
				delete(c.entries, key)
			}
		}
		if len(c.entries) >= c.max {
			return false, fmt.Errorf("the replay cache holds %d live assertions and cannot record another", c.max)
		}
	}
	c.entries[key] = expiresAt.UTC().UnixMilli()
	return false, nil
}
