package registry

import (
	"errors"
	"testing"
)

var errNotFound = errors.New("not found")

func TestRegistry_AddAndSetDefault(t *testing.T) {
	r := New[string, int](errNotFound)

	if !r.Add("a", 1) {
		t.Fatal("Add(a) failed")
	}
	if !r.Add("b", 2) {
		t.Fatal("Add(b) failed")
	}
	if r.Add("a", 10) {
		t.Error("Add(a) succeeded twice")
	}
	if got := r.Default(); got != 1 {
		t.Errorf("Default after Add(a) and Add(b) = %d, want 1", got)
	}

	if err := r.SetDefault("missing"); !errors.Is(err, errNotFound) {
		t.Errorf("SetDefault(missing) = %v, want errNotFound", err)
	}
	if err := r.SetDefault("b"); err != nil {
		t.Fatalf("SetDefault(b) = %v, want nil", err)
	}
	if got := r.Default(); got != 2 {
		t.Errorf("Default after SetDefault(b) = %d, want 2", got)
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
	r := New[string, int](errNotFound)
	r.Set("a", 1)

	if _, err := r.Get("missing"); !errors.Is(err, errNotFound) {
		t.Errorf("Get(missing) = %v, want errNotFound", err)
	}
	assertPanics(t, "MustGet(missing)", func() {
		r.MustGet("missing")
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
