// Package registry is a concurrency-safe set of named entries with a default,
// shared by the auth, hash and mail Managers.
package registry

import (
	"fmt"
	"sync"
)

// Registry maps names to entries. The first entry added becomes the default.
type Registry[K comparable, V any] struct {
	mu              sync.RWMutex
	entries         map[K]V
	defaultName     K
	missingEntryErr error
}

// New creates an empty Registry. Lookups of missing names return missingEntryErr wrapped with the name.
func New[K comparable, V any](missingEntryErr error) *Registry[K, V] {
	return &Registry[K, V]{entries: make(map[K]V), missingEntryErr: missingEntryErr}
}

// Get returns the entry for name.
func (r *Registry[K, V]) Get(name K) (V, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.getLocked(name)
}

// MustGet returns the entry for name and panics if there is none.
func (r *Registry[K, V]) MustGet(name K) V {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.mustGetLocked(name)
}

// Default returns the default entry. It panics if the registry is empty.
func (r *Registry[K, V]) Default() V {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.mustGetLocked(r.defaultName)
}

// Add stores entry under name unless the name is taken, and reports whether it did.
func (r *Registry[K, V]) Add(name K, entry V) bool {
	r.mu.Lock()
	defer r.mu.Unlock()

	if _, exists := r.entries[name]; exists {
		return false
	}
	r.storeEntryLocked(name, entry)
	return true
}

// Set stores entry under name, replacing any existing entry.
func (r *Registry[K, V]) Set(name K, entry V) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.storeEntryLocked(name, entry)
}

// SetDefault makes name the default. The name must already be registered.
func (r *Registry[K, V]) SetDefault(name K) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	if _, exists := r.entries[name]; !exists {
		return r.missingNameError(name)
	}
	r.defaultName = name
	return nil
}

func (r *Registry[K, V]) getLocked(name K) (V, error) {
	entry, exists := r.entries[name]
	if !exists {
		return entry, r.missingNameError(name)
	}
	return entry, nil
}

func (r *Registry[K, V]) missingNameError(name K) error {
	return fmt.Errorf("%w: %v", r.missingEntryErr, name)
}

func (r *Registry[K, V]) mustGetLocked(name K) V {
	entry, err := r.getLocked(name)
	if err != nil {
		panic(err)
	}
	return entry
}

func (r *Registry[K, V]) storeEntryLocked(name K, entry V) {
	if len(r.entries) == 0 {
		r.defaultName = name
	}
	r.entries[name] = entry
}
