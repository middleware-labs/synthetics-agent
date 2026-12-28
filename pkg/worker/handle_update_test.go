package worker

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/middleware-labs/synthetics-agent/pkg/ws"
)

type recordingConsumer struct {
	mu    sync.Mutex
	acked []string
}

func (c *recordingConsumer) Receive(context.Context) (*ws.Msg, error) { return nil, nil }
func (c *recordingConsumer) Nack(context.Context, *ws.Msg) error      { return nil }
func (c *recordingConsumer) Close() error                             { return nil }
func (c *recordingConsumer) Ack(_ context.Context, m *ws.Msg) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.acked = append(c.acked, m.MsgId)
	return nil
}

func (c *recordingConsumer) ackedIDs() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.acked...)
}

// An update with no interval used to reach CheckState.update, divide by zero and crash the agent;
// redelivered on every restart, it kept the location down.
func TestHandleUpdateDropsAnUpdateWithNoInterval(t *testing.T) {
	consumer := &recordingConsumer{}
	w := &Worker{cfg: &Config{Hostname: "check-agent-test"}, consumer: consumer}

	msg := &ws.Msg{
		MsgId:   "m1",
		Key:     "check-1",
		Payload: []byte(`{"id":1,"action":"update","account_uid":"acc","interval_seconds":0}`),
	}
	w.handleUpdate("location-test", msg)

	if got := consumer.ackedIDs(); len(got) != 1 || got[0] != "m1" {
		t.Fatalf("acked %v, want [m1]", got)
	}
	if _, held := w.GetMessage(msg.Key); held {
		t.Fatal("a check with no interval was kept")
	}
}

func TestCheckStateUpdateDoesNotPanicWithNoInterval(t *testing.T) {
	cs := &CheckState{check: SyntheticCheck{SyntheticsModel: SyntheticsModel{Id: 1, CreatedAt: time.Now()}}}
	cs.update()
}

func TestRecoverMessagePanicAcksTheMessage(t *testing.T) {
	consumer := &recordingConsumer{}
	w := &Worker{cfg: &Config{Hostname: "check-agent-test"}, consumer: consumer}
	msg := &ws.Msg{MsgId: "m2", Key: "k"}

	func() {
		defer w.recoverMessagePanic(msg)
		var zero int
		_ = 1 / zero
	}()

	if got := consumer.ackedIDs(); len(got) != 1 || got[0] != "m2" {
		t.Fatalf("acked %v, want [m2]", got)
	}
}
