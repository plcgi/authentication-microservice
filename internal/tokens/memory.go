package tokens

import (
	"sync"
	"time"
)

// struct that houses the code and the time it expires
type entry struct {
	token     string
	expiresAt time.Time
}

type MemoryStore struct {
	mu      sync.RWMutex
	entries map[string]entry
}

// constructor
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		entries: make(map[string]entry),
	}
}

// add new entry to token store
func (ms *MemoryStore) Set(key string, value string, expiresAt time.Duration) {
	//lock write
	ms.mu.Lock()
	defer ms.mu.Unlock()

	ms.entries[key] = entry{value, time.Now().Add(expiresAt)}
}

// get specific entry from the token store
func (ms *MemoryStore) Get(key string) (string, bool) {
	//lock read
	ms.mu.RLock()
	defer ms.mu.RUnlock()

	e, ok := ms.entries[key]
	if !ok {
		return "", false // no token exists
	}
	if time.Now().After(e.expiresAt) {
		return "", false // token expired
	}
	return e.token, true
}

// delete entry
func (ms *MemoryStore) Delete(key string) {
	ms.mu.Lock()
	defer ms.mu.Unlock()
	delete(ms.entries, key)
}
