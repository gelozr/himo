package event

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"sync"
)

// Publisher is a bus the Broker can route events to.
type Publisher interface {
	Publish(ctx context.Context, event any) error
	Type() reflect.Type
}

// Broker routes each event to the bus registered for its concrete type.
// Its zero value is an empty Broker ready for use.
// Buses for interface types never match, since events are routed by their dynamic type.
type Broker struct {
	mu    sync.RWMutex
	buses map[reflect.Type]Publisher
}

// NewBroker creates an empty Broker.
func NewBroker() *Broker {
	return &Broker{}
}

// RegisterBus routes events of bus.Type() to bus, replacing any bus already registered for it.
func (broker *Broker) RegisterBus(bus Publisher) {
	// Publisher.Type can call back into the broker.
	eventType := bus.Type()

	broker.mu.Lock()
	defer broker.mu.Unlock()
	if broker.buses == nil {
		broker.buses = make(map[reflect.Type]Publisher)
	}
	broker.buses[eventType] = bus
}

// Publish sends event to the bus registered for its dynamic type.
func (broker *Broker) Publish(ctx context.Context, event any) error {
	eventType := reflect.TypeOf(event)
	if eventType == nil {
		return errors.New("event is nil")
	}

	broker.mu.RLock()
	bus, registered := broker.buses[eventType]
	broker.mu.RUnlock()

	if !registered {
		return fmt.Errorf("event bus [%s] not found", eventType)
	}

	return bus.Publish(ctx, event)
}
