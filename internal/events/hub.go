package events

import (
	"sync"

	"nettrace-ai/internal/model"
)

type Hub struct {
	mu          sync.Mutex
	subscribers map[chan model.Event]struct{}
}

func NewHub() *Hub {
	return &Hub{subscribers: make(map[chan model.Event]struct{})}
}

func (h *Hub) Subscribe() (<-chan model.Event, func()) {
	channel := make(chan model.Event, 32)
	h.mu.Lock()
	h.subscribers[channel] = struct{}{}
	h.mu.Unlock()

	var once sync.Once
	cancel := func() {
		once.Do(func() {
			h.mu.Lock()
			if _, exists := h.subscribers[channel]; exists {
				delete(h.subscribers, channel)
				close(channel)
			}
			h.mu.Unlock()
		})
	}
	return channel, cancel
}

func (h *Hub) Publish(event model.Event) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for channel := range h.subscribers {
		select {
		case channel <- event:
		default:
			delete(h.subscribers, channel)
			close(channel)
		}
	}
}
