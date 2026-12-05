package event

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"testing"
	"testing/synctest"
	"time"
)

const reentrantPublishTimeout = time.Second

type userCreated struct{ ID string }

type namer interface{ Name() string }

func TestBroker_ZeroValue(t *testing.T) {
	var broker Broker
	broker.RegisterBus(NewBus[userCreated]())
	if err := broker.Publish(t.Context(), userCreated{}); err != nil {
		t.Fatal(err)
	}
}

func TestBroker_RoutesByType(t *testing.T) {
	const userID = "1"
	ctx := t.Context()
	broker := NewBroker()
	bus := NewBus[userCreated]()
	broker.RegisterBus(bus)

	var got []string
	bus.Subscribe(func(_ context.Context, e userCreated) error {
		got = append(got, e.ID)
		return nil
	})
	handlerErr := errors.New("boom")
	bus.Subscribe(func(context.Context, userCreated) error { return handlerErr })

	created := userCreated{ID: userID}
	if err := broker.Publish(ctx, created); !errors.Is(err, handlerErr) {
		t.Errorf("Publish error = %v, want %v", err, handlerErr)
	}
	if want := []string{userID}; !slices.Equal(got, want) {
		t.Errorf("handler got %v, want %v", got, want)
	}

	if err := broker.Publish(ctx, &created); err == nil {
		t.Error("expected error for unregistered pointer type")
	}
	if err := broker.Publish(ctx, nil); err == nil {
		t.Error("expected error for nil event")
	}
	if err := bus.Publish(ctx, "wrong"); err == nil {
		t.Error("expected error for wrong event type")
	}
}

type publisherWithTypeHook struct {
	Publisher
	beforeType func()
}

func (p publisherWithTypeHook) Type() reflect.Type {
	p.beforeType()
	return p.Publisher.Type()
}

func TestBroker_RegisterBusTypeCanPublish(t *testing.T) {
	ctx := t.Context()
	broker := NewBroker()
	broker.RegisterBus(NewBus[string]())

	result := make(chan error, 1)
	go func() {
		var publishErr error
		broker.RegisterBus(publisherWithTypeHook{
			Publisher: NewBus[userCreated](),
			beforeType: func() {
				publishErr = broker.Publish(ctx, "ready")
			},
		})
		result <- publishErr
	}()

	select {
	case err := <-result:
		if err != nil {
			t.Fatalf("Publish in Publisher.Type returned %v", err)
		}
	case <-time.After(reentrantPublishTimeout):
		t.Fatal("RegisterBus blocked when Publisher.Type called Publish")
	}
	if err := broker.Publish(ctx, userCreated{}); err != nil {
		t.Errorf("Publish after registration returned %v", err)
	}
}

func TestBus_TypeReturnsInterfaceType(t *testing.T) {
	if got, want := NewBus[namer]().Type(), reflect.TypeFor[namer](); got != want {
		t.Errorf("Type() = %v, want %v", got, want)
	}
}

func TestBus_PublishNilInterface(t *testing.T) {
	ctx := t.Context()
	bus := NewBus[namer]()
	handlerErr := errors.New("handler called")
	bus.Subscribe(func(_ context.Context, event namer) error {
		if event != nil {
			t.Errorf("handler got %v, want nil", event)
		}
		return handlerErr
	})

	if err := bus.Publish(ctx, nil); !errors.Is(err, handlerErr) {
		t.Errorf("Publish returned %v, want %v", err, handlerErr)
	}
	if err := NewBus[userCreated]().Publish(ctx, nil); err == nil {
		t.Error("expected error for nil event on a concrete bus")
	}
}

func TestBus_ZeroValueRunsAsyncHandlers(t *testing.T) {
	const userID = "1"
	var bus Bus[userCreated]
	var got string
	bus.SubscribeAsync(func(_ context.Context, e userCreated) error {
		got = e.ID
		return nil
	})

	if err := bus.Publish(t.Context(), userCreated{ID: userID}); err != nil {
		t.Fatal(err)
	}
	bus.Wait()
	if got != userID {
		t.Errorf("async handler got ID %q, want %q", got, userID)
	}
}

func TestBus_AsyncSurvivesCancelledContext(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		bus := NewBus[userCreated]()
		var handlerRan bool
		bus.SubscribeAsync(func(ctx context.Context, _ userCreated) error {
			if err := ctx.Err(); err != nil {
				t.Errorf("async handler saw ctx error %v", err)
			}
			handlerRan = true
			return nil
		})

		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if err := bus.Publish(ctx, userCreated{}); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()

		if !handlerRan {
			t.Fatal("async handler did not run")
		}
	})
}

func TestBus_AsyncWrapperCanPublish(t *testing.T) {
	bus := NewBus[userCreated]()
	ctx := t.Context()
	var publishErr error
	if err := bus.SetAsyncHandler(func(h Handler[userCreated]) Handler[userCreated] {
		publishErr = bus.Publish(ctx, userCreated{})
		return h
	}); err != nil {
		t.Fatal(err)
	}

	handlerErr := errors.New("handler called")
	result := make(chan error, 1)
	go func() {
		bus.SubscribeAsync(func(context.Context, userCreated) error { return handlerErr })
		result <- publishErr
	}()

	select {
	case err := <-result:
		if err != nil {
			t.Fatalf("Publish in wrapper returned %v", err)
		}
	case <-time.After(reentrantPublishTimeout):
		t.Fatal("SubscribeAsync blocked when the wrapper called Publish")
	}
	if err := bus.Publish(ctx, userCreated{}); !errors.Is(err, handlerErr) {
		t.Errorf("Publish after subscription returned %v, want %v", err, handlerErr)
	}
}

func TestBus_WaitForAsyncHandlers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		bus := NewBus[userCreated]()
		var done bool
		bus.SubscribeAsync(func(context.Context, userCreated) error {
			time.Sleep(50 * time.Millisecond)
			done = true
			return nil
		})

		if err := bus.Publish(t.Context(), userCreated{}); err != nil {
			t.Fatal(err)
		}
		bus.Wait()
		if !done {
			t.Error("Wait returned before the async handler finished")
		}
	})
}
