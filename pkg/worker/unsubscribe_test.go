package worker

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/middleware-labs/synthetics-agent/pkg/ws"
)

// Every reconnect must subscribe under the same name. ws-mq-bridge keeps a durable
// queue per subscription name, so a new name per reconnect leaked a queue each time
// that kept collecting every message on the topic.
func TestUnsubscribeUpdatesKeepsItsSubscriptionNameAcrossReconnects(t *testing.T) {
	var mu sync.Mutex
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path)
		mu.Unlock()
		// Refuse the websocket upgrade, so every attempt fails and is retried.
		rw.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	w := &Worker{
		cfg:          &Config{Hostname: "check-agent-cluster-us-east-1-0"},
		pulsarClient: ws.New("ws://" + strings.TrimPrefix(srv.URL, "http://")),

		unsubscribeRetryDelay: 10 * time.Millisecond,
	}
	go w.UnsubscribeUpdates("location-us-east-1", "token")

	deadline := time.Now().Add(5 * time.Second)
	for {
		mu.Lock()
		n := len(paths)
		mu.Unlock()
		if n >= 3 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("expected at least 3 subscribe attempts, got %d", n)
		}
		time.Sleep(10 * time.Millisecond)
	}

	mu.Lock()
	defer mu.Unlock()
	for _, p := range paths[1:] {
		if p != paths[0] {
			t.Fatalf("reconnect subscribed as %q, first attempt as %q", p, paths[0])
		}
	}
	if !strings.Contains(paths[0], "location-us-east-1-unsubscribe/unsubscribe-check-agent-cluster-us-east-1-0-") {
		t.Fatalf("unexpected subscription path %q", paths[0])
	}
}
