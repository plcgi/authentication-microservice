package tokens

import "time"

type Storer interface {
	Set(key, value string, expiresAt time.Duration)
	Get(key string) (string, bool)
	Delete(key string)
}

var _ Storer = (*MemoryStore)(nil)
