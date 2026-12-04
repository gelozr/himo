// Package event provides typed in-process event buses and a Broker that routes events by type.
package event

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"sync"
)

// Handler handles one event of type T.
type Handler[T any] func(context.Context, T) error

// Bus delivers events of type T to its subscribers. It is safe for concurrent use.
// Its zero value is an empty Bus ready for use.
type Bus[T any] struct {
	mu                   sync.RWMutex
	handlers             []Handler[T]
	asyncWrapper         func(Handler[T]) Handler[T]
	runningAsyncHandlers sync.WaitGroup
}

// NewBus creates a Bus whose async handlers run in their own goroutine.
func NewBus[T any]() *Bus[T] {
	return &Bus[T]{}
}

// Subscribe adds a handler that Publish runs synchronously, joining any error it returns.
func (b *Bus[T]) Subscribe(handler Handler[T]) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.handlers = append(b.handlers, handler)
}

// SubscribeAsync subscribes a handler using the wrapper configured by SetAsyncHandler.
// The default wrapper runs the handler in a goroutine and logs errors and panics with slog's default logger.
func (b *Bus[T]) SubscribeAsync(handler Handler[T]) {
	b.mu.RLock()
	wrapper := b.asyncWrapper
	b.mu.RUnlock()

	if wrapper == nil {
		wrapper = b.wrapInGoroutine
	}
	b.Subscribe(wrapper(handler))
}

// SetAsyncHandler replaces how SubscribeAsync wraps handlers (e.g. a worker pool,
// or a synchronous wrapper in tests). It only affects later subscriptions.
// The wrapper runs during subscription and must be safe for concurrent calls.
func (b *Bus[T]) SetAsyncHandler(wrapper func(Handler[T]) Handler[T]) error {
	if wrapper == nil {
		return errors.New("nil async handler")
	}

	b.mu.Lock()
	defer b.mu.Unlock()
	b.asyncWrapper = wrapper

	return nil
}

// Publish runs every handler in subscription order and joins their errors.
func (b *Bus[T]) Publish(ctx context.Context, event any) error {
	typedEvent, matchesType := event.(T)
	validType := matchesType || (event == nil && b.Type().Kind() == reflect.Interface)
	if !validType {
		return fmt.Errorf("invalid event type: %T", event)
	}

	// No copy needed: handlers are only ever appended, which never writes inside this slice's length.
	b.mu.RLock()
	handlerSnapshot := b.handlers
	b.mu.RUnlock()

	var handlerErrors []error
	for _, handler := range handlerSnapshot {
		if err := handler(ctx, typedEvent); err != nil {
			handlerErrors = append(handlerErrors, err)
		}
	}
	return errors.Join(handlerErrors...)
}

// Wait blocks until the async handlers started so far have returned. Call it on shutdown.
// It doesn't track handlers wrapped by a custom SetAsyncHandler.
func (b *Bus[T]) Wait() {
	b.runningAsyncHandlers.Wait()
}

// Type is the event type the bus accepts; Broker routes on it.
func (b *Bus[T]) Type() reflect.Type {
	return reflect.TypeFor[T]()
}

func (b *Bus[T]) wrapInGoroutine(handler Handler[T]) Handler[T] {
	return func(ctx context.Context, event T) error {
		// The publisher's ctx is often a request that ends before the handler does.
		handlerCtx := context.WithoutCancel(ctx)
		b.runningAsyncHandlers.Go(func() {
			defer func() {
				if panicValue := recover(); panicValue != nil {
					slog.ErrorContext(handlerCtx, "async event handler panicked", "event", fmt.Sprintf("%T", event), "panic", panicValue)
				}
			}()
			if err := handler(handlerCtx, event); err != nil {
				slog.ErrorContext(handlerCtx, "async event handler failed", "event", fmt.Sprintf("%T", event), "err", err)
			}
		})
		return nil
	}
}
