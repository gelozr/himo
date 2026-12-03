package registry

import (
	"errors"
	"testing"
)

var errNotFound = errors.New("not found")

func TestRegistry_AddAndSetDefault(t *testing.T) {
	const (
		firstName   = "a"
		secondName  = "b"
		missingName = "missing"
	)
	r := New[string, int](errNotFound)

	if !r.Add(firstName, 1) {
		t.Fatalf("Add(%s) failed", firstName)
	}
	if !r.Add(secondName, 2) {
		t.Fatalf("Add(%s) failed", secondName)
	}
	if r.Add(firstName, 10) {
		t.Errorf("Add(%s) succeeded twice", firstName)
	}
	if got := r.Default(); got != 1 {
		t.Errorf("Default after Add(%s) and Add(%s) = %d, want 1", firstName, secondName, got)
	}

	if err := r.SetDefault(missingName); !errors.Is(err, errNotFound) {
		t.Errorf("SetDefault(%s) = %v, want errNotFound", missingName, err)
	}
	if err := r.SetDefault(secondName); err != nil {
		t.Fatalf("SetDefault(%s) = %v, want nil", secondName, err)
	}
	if got := r.Default(); got != 2 {
		t.Errorf("Default after SetDefault(%s) = %d, want 2", secondName, got)
	}
}

func TestRegistry_SetReplacesEntry(t *testing.T) {
	const name = "a"
	r := New[string, int](errNotFound)
	r.Set(name, 1)
	r.Set(name, 11)
	if got := r.MustGet(name); got != 11 {
		t.Errorf("MustGet(%s) after Set = %d, want 11", name, got)
	}
}

func TestRegistry_MissingLookup(t *testing.T) {
	const missingName = "missing"
	r := New[string, int](errNotFound)
	r.Set("a", 1)

	if _, err := r.Get(missingName); !errors.Is(err, errNotFound) {
		t.Errorf("Get(%s) = %v, want errNotFound", missingName, err)
	}
	assertPanics(t, "MustGet("+missingName+")", func() {
		r.MustGet(missingName)
	})
}

func TestRegistry_EmptyDefaultPanics(t *testing.T) {
	r := New[string, int](errNotFound)
	assertPanics(t, "Default on an empty registry", func() {
		r.Default()
	})
}

func assertPanics(t *testing.T, operation string, run func()) {
	t.Helper()
	defer func() {
		t.Helper()
		if recover() == nil {
			t.Errorf("%s did not panic", operation)
		}
	}()
	run()
}

// Run with -race.
func TestRegistry_Concurrent(_ *testing.T) {
	const (
		iterations  = 200
		updatedName = "a"
		readName    = "b"
	)
	r := New[string, int](errNotFound)
	r.Set(updatedName, 1)
	r.Set(readName, 2)

	writerDone := make(chan struct{})
	go func() {
		defer close(writerDone)
		for i := range iterations {
			r.Set(updatedName, i)
			_ = r.SetDefault(readName)
			_ = r.SetDefault(updatedName)
		}
	}()
	for range iterations {
		_ = r.Default()
		_, _ = r.Get(readName)
	}
	<-writerDone
}
