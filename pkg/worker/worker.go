package worker

import (
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"

	"log/slog"

	"github.com/middleware-labs/synthetics-agent/pkg/worker/k8s"
	"github.com/middleware-labs/synthetics-agent/pkg/ws"
)

var (
	errInvalidMode      = errors.New("invalid mode passed")
	errEmptyMCPLocation = errors.New("MCP mode requires a location (cluster name): " +
		"it is hashed into the request topic, so an empty value would collide with " +
		"every other deployment sharing this token")
)

// mcpExecSem bounds how many remote kubectl commands run at once. Requests are
// dispatched off the receive loop so a slow command cannot block the ones behind
// it, but an unbounded fan-out would let a burst spawn a process per message.
var mcpExecSem = make(chan struct{}, 8)

type Mode uint16

var (
	ModeLocation Mode = 0
	ModeAgent    Mode = 1
	ModeMCP      Mode = 2
)

func (m Mode) String() string {
	switch m {
	case ModeLocation:
		return "location"
	case ModeAgent:
		return "agent"
	case ModeMCP:
		return "mcp"
	}

	return "unknown"
}

type Config struct {
	Mode                Mode
	Location            string
	Hostname            string
	PulsarHost          string
	UnsubscribeEndpoint string
	NCAPassword         string
	Token               string
	CaptureEndpoint     string
}

// Worker is the main worker struct
type Worker struct {
	cfg          *Config
	pulsarClient *ws.Client
	// unsubscribeRetryDelay is the pause before UnsubscribeUpdates reconnects; zero
	// means 5s.
	unsubscribeRetryDelay time.Duration
	topic                 string
	_checks               map[string]*CheckState
	consumer              ws.Consumer
	messages              map[string]*ws.Msg
	messagesLock          sync.Mutex
}

// New creates a new worker
func New(cfg *Config) (*Worker, error) {
	var topic string
	switch cfg.Mode {
	case ModeLocation:
		topic = fmt.Sprintf("%s-%s", ModeLocation, strings.ToLower(cfg.Location))
	case ModeAgent:
		if cfg.Location == "" {
			topic = fmt.Sprintf("%s-%s", ModeAgent, strings.ToLower(cfg.Token))
		} else {
			topic = fmt.Sprintf("%s-%s-%x", ModeAgent, strings.ToLower(cfg.Token),
				sha1.Sum([]byte(strings.ToLower(cfg.Location))))
		}
	case ModeMCP:
		// Location is the cluster name and must match the MW_KUBE_CLUSTER_NAME
		// the requesting side uses, since both hash it into this topic. Empty
		// hashes to the sha1 of "", a constant, so the agent would silently
		// share a topic with every other deployment using the same token.
		if strings.TrimSpace(cfg.Location) == "" {
			return &Worker{}, errEmptyMCPLocation
		}
		topic = fmt.Sprintf("%s-%s-%x", ModeMCP, strings.ToLower(cfg.Token),
			sha1.Sum([]byte(strings.ToLower(cfg.Location))))
	default:
		return &Worker{}, errInvalidMode
	}

	return &Worker{
		cfg:          cfg,
		pulsarClient: ws.New(cfg.PulsarHost),
		topic:        topic,
		messages:     make(map[string]*ws.Msg),
		_checks:      make(map[string]*CheckState),
	}, nil
}

func (w *Worker) Run() {
	if w.cfg.Mode == ModeMCP {
		w.SubscribeUpdates(w.topic, w.cfg.Token)
		return
	}
	go w.UnsubscribeUpdates(w.topic, w.cfg.Token)
	w.SubscribeUpdates(w.topic, w.cfg.Token)
}

// UnsubscribeUpdates listens on the location's -unsubscribe topic, where agents tell
// each other which checks they have taken, and reconnects after any error.
//
// The subscription name is chosen once per process. ws-mq-bridge keeps a durable queue
// per subscription name, bound to every message on the topic, so taking a new name on
// each reconnect left a queue behind every time that nothing read again and that kept
// collecting a copy of every message.
func (w *Worker) UnsubscribeUpdates(topic string, token string) {
	consumerName := unsubscribeConsumerName(w.cfg.Hostname, time.Now())
	for {
		w.consumeUnsubscribes(topic, token, consumerName)
		delay := w.unsubscribeRetryDelay
		if delay == 0 {
			delay = 5 * time.Second
		}
		time.Sleep(delay)
	}
}

// unsubscribeConsumerName names the -unsubscribe subscription of one process: the
// start time keeps two processes on the same host apart.
func unsubscribeConsumerName(hostname string, start time.Time) string {
	return "unsubscribe-" + hostname + "-" + strconv.FormatInt(start.UTC().Unix(), 10)
}

// consumeUnsubscribes subscribes as consumerName and handles messages until the
// subscription fails.
func (w *Worker) consumeUnsubscribes(topic, token, consumerName string) {
	consumer, err := w.pulsarClient.Consumer("persistent/public/default/"+topic+"-unsubscribe", consumerName, ws.Params{
		"subscriptionType": "Exclusive",
		"consumerName":     consumerName,
		"token":            token,
	})
	if err != nil {
		slog.Error("failed to subscribe", slog.String("error", err.Error()))
		return
	}

	ctx := context.Background()

	for {
		msg, err := consumer.Receive(ctx)
		if err != nil {
			slog.Error("failed to consume", slog.String("error", err.Error()))
			consumer.Close()
			return
		}

		v := unsubscribePayload{}
		err = json.Unmarshal(msg.Payload, &v)
		if err != nil {
			slog.Error("failed to decode json", slog.String("error", err.Error()))
		}

		err = consumer.Ack(context.Background(), msg)
		if err != nil {
			slog.Error("failed to ack message", slog.String("error", err.Error()))
		}

		if v.Not != w.cfg.Hostname {
			omsg, ok := w.GetMessage(msg.Key)
			if ok {
				slog.Info("unsubscribed", slog.String("key", msg.Key))
				w.DeleteMessage(msg.Key)
				w.consumer.Ack(context.Background(), omsg)
			}
			w.removeCheckState(&SyntheticCheck{
				SyntheticsModel: SyntheticsModel{
					AccountUID: v.AccountUID,
					Action:     v.Action,
					Id:         v.Id,
				},
			})
		}
	}
}
func (w *Worker) GetMessage(key string) (*ws.Msg, bool) {
	w.messagesLock.Lock()
	defer w.messagesLock.Unlock()
	msg, ok := w.messages[key]
	return msg, ok
}
func (w *Worker) DeleteMessage(key string) {
	w.messagesLock.Lock()
	defer w.messagesLock.Unlock()
	delete(w.messages, key)
}
func (w *Worker) SetMessage(key string, msg *ws.Msg) {
	w.messagesLock.Lock()
	defer w.messagesLock.Unlock()
	w.messages[key] = msg
}
func (w *Worker) DirectRun(v SyntheticCheck) (map[string]interface{}, error) {
	checkState := w.getTestState(v)
	return checkState.testFire()
}
func (w *Worker) RealDirectRun(v SyntheticCheck) (map[string]interface{}, error) {
	checkState := w.getCheckState(v)
	return checkState.liveTestFire()
}
func (w *Worker) SubscribeUpdates(topic string, token string) {
	// instanceId := strings.ToLower(os.Getenv("HOSTNAME"))

	consumerName := "subscribe-" + w.cfg.Hostname + "-" + strconv.FormatInt(time.Now().UTC().Unix(), 10)
	// The topic and token both carry the account's API key, so neither is logged.
	slog.Info("subscribing to topic", slog.String("consumer", consumerName))

	var err error
	w.consumer, err = w.pulsarClient.Consumer("persistent/public/default/"+topic,
		"subscribe", ws.Params{
			"subscriptionType":           "Shared",
			"ackTimeoutMillis":           strconv.Itoa(60 * 60 * 1000),
			"consumerName":               consumerName,
			"negativeAckRedeliveryDelay": "0",
			"pullMode":                   "false",
			"receiverQueueSize":          "500000",
			"token":                      token,
		})
	if err != nil {
		slog.Error("failed to subscribe",
			slog.String("error", err.Error()))
		timer := time.NewTimer(time.Second * 5)
		<-timer.C
		w.SubscribeUpdates(topic, token)
		return
	}

	ctx := context.Background()
	for {
		msg, err := w.consumer.Receive(ctx)
		if err != nil {
			slog.Error("failed to consume", slog.String("error", err.Error()))
			w.consumer.Close()

			timer := time.NewTimer(time.Second * 5)
			<-timer.C
			w.SubscribeUpdates(topic, token)
			return
		} else if len(msg.Payload) == 0 {
			slog.Info("null message received", slog.String("msgId", msg.MsgId))
			w.consumer.Ack(context.Background(), msg)
			continue
		}

		w.handleUpdate(topic, msg)
	}
}

// handleUpdate handles one message from the location's job topic. A panic in it is recovered and
// the message acked: unrecovered, the panic kills the agent, systemd restarts it, and the broker
// hands the same message back first, so one bad message keeps a whole location down.
func (w *Worker) handleUpdate(topic string, msg *ws.Msg) {
	defer w.recoverMessagePanic(msg)

	v := SyntheticCheck{}
	err := json.Unmarshal(msg.Payload, &v)
	if err != nil {
		slog.Error("failed to decode json", slog.String("error", err.Error()))
		w.consumer.Ack(context.Background(), msg)
		return
	}
	payload := map[string]interface{}{
		"Not":        w.cfg.Hostname,
		"Action":     "unsub",
		"Id":         v.Id,
		"AccountUID": v.AccountUID,
		"topic":      topic,
	}
	if v.Action == opsaiSessionStartAction {
		// Starting the task can take seconds; keep the receive loop free.
		go func(v SyntheticCheck, msg *ws.Msg) {
			defer w.recoverMessagePanic(msg)
			if err := startOpsAISession(context.Background(), os.Getenv("BROWSER_HUB_URL"), v.Result); err != nil {
				slog.Error("failed to start OpsAI Browser Test session", slog.String("error", err.Error()))
			}
			if err := w.consumer.Ack(context.Background(), msg); err != nil {
				slog.Error("failed to ack the msg", slog.String("error", err.Error()))
			}
		}(v, msg)
		return
	}
	if v.Action == "mcp-k8s" {
		command, ok := v.Result["command"].(string)
		if !ok {
			slog.Error("mcp-k8s request carries no command", slog.Int("id", v.Id))
			w.consumer.Ack(context.Background(), msg)
			return
		}

		// Honour the caller's deadline when it sends one, so our timeout
		// cannot outlast the window it is still listening in.
		budget := 0
		if raw, ok := v.Result["timeout_seconds"].(float64); ok {
			budget = int(raw)
		}

		// Run the command off the receive loop, the same way preview
		// requests are handled below. Executing it inline meant one slow
		// kubectl stalled every request queued behind it, so a burst of
		// callers all timed out waiting on work that had not even started.
		go func(v SyntheticCheck, msg *ws.Msg, command string, budget int, payload map[string]interface{}) {
			defer w.recoverMessagePanic(msg)
			mcpExecSem <- struct{}{}
			defer func() { <-mcpExecSem }()

			slog.Debug("executing kubectl command", slog.String("command", command))
			stdout, err := k8s.NewExecutor().ExecuteWithTimeout(command, budget)
			if err != nil {
				slog.Error("failed to execute kubectl command",
					slog.Int("id", v.Id), slog.String("error", err.Error()))
				if stdout == "" {
					stdout = err.Error()
				}
			}

			// Always reply, even when stdout is empty. Leaving "result"
			// unset made the caller's type assertion fail, which it
			// reported as an empty success rather than as the real output.
			payload["result"] = map[string]interface{}{
				"stdout": stdout,
			}

			w.produceMessage(v.AccountUID, topic+"-unsubscribe", msg.Key, payload)
			if err := w.consumer.Ack(context.Background(), msg); err != nil {
				slog.Error("failed to ack the msg", slog.String("error", err.Error()))
			}
		}(v, msg, command, budget, payload)
		return
	} else {
		if v.IsPreviewRequest {
			slog.Info("received preview request",
				slog.String("accountUID", v.AccountUID),
				slog.Int("Id", v.Id))
			// Process preview requests asynchronously
			go func(check SyntheticCheck, msg *ws.Msg) {
				defer w.recoverMessagePanic(msg)
				result, err := w.DirectRun(check)
				slog.Info("running preview test",
					slog.String("accountUID", check.AccountUID),
					slog.Int("Id", check.Id))

				if err != nil {
					slog.Error("failed to run preview test",
						slog.String("accountUID", check.AccountUID),
						slog.Int("Id", check.Id),
						slog.String("error", err.Error()))
					slog.Info("empty result will be sent")
				}

				// Ack the message
				err = w.consumer.Ack(context.Background(), msg)
				if err != nil {
					slog.Error("failed to ack the msg", slog.String("error", err.Error()))
				}

				// Send preview result
				w.sendPreview(check.AccountUID, check.Id, "preview", result)
			}(v, msg)

			// Continue processing other messages immediately
			return
		}

		if v.Action == "create" {
			v.Action = "update"
		}

		if v.Action == "update" && v.IntervalSeconds <= 0 {
			// Every scheduled check has an interval; without one the next run can't be
			// computed (CheckState.update divides by it).
			slog.Error("dropping an update with no interval", slog.Int("id", v.Id), slog.String("key", msg.Key))
			if err := w.consumer.Ack(context.Background(), msg); err != nil {
				slog.Error("failed to ack message", slog.String("error", err.Error()))
			}
			return
		}

		if v.Action != "update" && v.Action != "delete" {
			// Not the payload: a check can carry secrets (basic auth, browser variables).
			slog.Info("invalid action message", slog.String("action", v.Action), slog.String("key", msg.Key))
			err := w.consumer.Ack(context.Background(), msg)
			if err != nil {
				slog.Error("failed to ack message", slog.String("error", err.Error()))
			}
			return
		}
		oldMsg, ok := w.GetMessage(msg.Key)

		if ok && oldMsg.MsgId == msg.MsgId {
			slog.Info(fmt.Sprintf("[%d] job refresh key:%s ", v.Id, msg.Key))
		} else if ok && oldMsg.MsgId != msg.MsgId {
			slog.Info("job update", slog.String("key", msg.Key))
			err := w.consumer.Ack(context.Background(), oldMsg)
			if err != nil {
				slog.Error("failed to ack message", slog.String("error", err.Error()))
			}
		} else if !ok {
			if v.Action == "update" {
				slog.Info("job assigned update", slog.Int("id", v.Id),
					slog.String("key", msg.Key))
			} else {
				slog.Info("job assign delete", slog.Int("id", v.Id),
					slog.String("key", msg.Key))
			}
		}

		if v.Action == "update" {
			w.SetMessage(msg.Key, msg)
			if v.IsPreviewRequest {
				err := w.consumer.Ack(context.Background(), msg)
				if err != nil {
					slog.Error("ack msg failed", slog.String("error", err.Error()))
				}
			}

			//if !refresh {
			if !v.IsPreviewRequest {
				w.produceMessage(v.AccountUID, topic+"-unsubscribe", msg.Key, map[string]interface{}{
					"Not":        w.cfg.Hostname,
					"Action":     "unsub",
					"Id":         v.Id,
					"AccountUID": v.AccountUID,
				})
			}
			checkState := w.getCheckState(v)
			checkState.update()
			//}
			return
		}

		// handle delete
		w.DeleteMessage(msg.Key)
	}
	w.produceMessage(v.AccountUID, topic+"-unsubscribe", msg.Key, payload)
	err = w.consumer.Ack(context.Background(), msg)
	if err != nil {
		slog.Error("failed to ack the msg", slog.String("error", err.Error()))
	}
	slog.Info("job removed", slog.String("key", msg.Key))
	w.removeCheckState(&v)
}

// recoverMessagePanic, deferred, recovers a panic while handling msg, logs it with its stack and
// acks msg so it is not redelivered.
func (w *Worker) recoverMessagePanic(msg *ws.Msg) {
	recovered := recover()
	if recovered == nil {
		return
	}
	slog.Error("recovered a panic while handling a message; dropping the message",
		slog.String("key", msg.Key), slog.Any("panic", recovered), slog.String("stack", string(debug.Stack())))
	if err := w.consumer.Ack(context.Background(), msg); err != nil {
		slog.Error("failed to ack the msg", slog.String("error", err.Error()))
	}
}

type unsubscribePayload struct {
	Not        string
	Action     string
	Id         int
	AccountUID string
}

func (w *Worker) produceMessage(accountUid string,
	topic string, key string, payload map[string]interface{}) {

	type topicKeyPayload struct {
		Topic      string
		Key        string
		Payload    map[string]interface{}
		Expiration string `json:"expiration,omitempty"`
	}

	pay := topicKeyPayload{
		Topic:   topic,
		Key:     key,
		Payload: payload,
	}
	if w.cfg.Mode == ModeMCP {
		expirationMs := strconv.Itoa(65 * 60 * 1000)
		pay.Expiration = expirationMs
	}
	str, _ := json.Marshal(pay)

	url := strings.ReplaceAll(w.cfg.UnsubscribeEndpoint, "{ACC}", accountUid)
	req, err := http.NewRequest("POST", url, bytes.NewReader(str))
	if err != nil {
		slog.Error("failed to create request", slog.String("error", err.Error()))
		return
	}

	req.Header.Set("Content-Type", "application/json")
	if w.cfg.NCAPassword != "" {
		req.Header.Set("Authorization", w.cfg.NCAPassword)
	}

	re, err := http.DefaultClient.Do(req)
	if err != nil {
		slog.Error("failed to produce message", slog.String("error", err.Error()))
		return
	}

	if re.StatusCode != 200 {
		str, _ := io.ReadAll(re.Body)
		slog.Error("failed to produce message", slog.String("response status", re.Status),
			slog.String("url", url), slog.String("response", string(str)))
	}
}

func (w *Worker) sendPreview(accountUid string, id int, topic string, payload map[string]interface{}) {
	idString := fmt.Sprintf("%d", id)
	payloadMap := map[string]interface{}{
		"account_uid": accountUid,
		"preview_id":  idString,
		"topic":       topic,
		"result":      payload,
	}
	w.produceMessage(accountUid, topic, idString, payloadMap)
}
