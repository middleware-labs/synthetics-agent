package worker

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
)

func TestBrowserCheckerCheckReportsHubResult(t *testing.T) {
	tests := []struct {
		name       string
		hubStatus  int
		hubBody    string
		wantStatus string
		wantMsg    string
	}{
		{"started", http.StatusOK, `{"status":"ok"}`, testStatusOK, ""},
		{"already running", http.StatusOK, `{"status":"Task already running: a_1_chrome_laptop"}`, testStatusOK, ""},
		{"hub failure", http.StatusBadGateway, `{"status":"Failed to start a_1_chrome_laptop: ECS started no task: Capacity is unavailable"}`,
			testStatusError, "browser-hub returned 502: Failed to start a_1_chrome_laptop: ECS started no task: Capacity is unavailable"},
		{"non-JSON failure", http.StatusInternalServerError, "boom\n", testStatusError, "browser-hub returned 500: boom"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			hub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/start" {
					t.Errorf("path = %q, want /start", r.URL.Path)
				}
				w.WriteHeader(tc.hubStatus)
				_, _ = w.Write([]byte(tc.hubBody))
			}))
			defer hub.Close()
			t.Setenv("BROWSER_HUB_URL", hub.URL)

			checker := NewBrowserChecker(SyntheticCheck{})
			got := checker.Check(CommandArgs{Browser: "chrome", Device: "laptop", TestId: "t1"})
			if got.status != tc.wantStatus || got.msg != tc.wantMsg {
				t.Fatalf("Check() = {%q, %q}, want {%q, %q}", got.status, got.msg, tc.wantStatus, tc.wantMsg)
			}
		})
	}
}

func TestBrowserCheckerCheckWithoutHubURL(t *testing.T) {
	t.Setenv("BROWSER_HUB_URL", "")
	got := NewBrowserChecker(SyntheticCheck{}).Check(CommandArgs{})
	if got.status != testStatusError || !strings.Contains(got.msg, "BROWSER_HUB_URL") {
		t.Fatalf("Check() = {%q, %q}, want an error naming BROWSER_HUB_URL", got.status, got.msg)
	}
}

// A check with several browsers and devices starts one run for each, with
// its own arguments. They used to share the checker's arguments, so
// concurrent runs overwrote each other: one pair started twice, another
// never.
func TestFireStartsEveryBrowserAndDevice(t *testing.T) {
	var mu sync.Mutex
	started := map[string]int{}
	var proxies []string
	hub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Args map[string]interface{} `json:"args"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode: %v", err)
		}
		pair := fmt.Sprintf("%v/%v", body.Args["browser"], body.Args["device"])
		testID, _ := body.Args["testId"].(string)
		if !strings.HasSuffix(testID, fmt.Sprintf("-%v-%v", body.Args["browser"], body.Args["device"])) {
			t.Errorf("testId %q doesn't match %s", testID, pair)
		}
		mu.Lock()
		started[pair]++
		proxies = append(proxies, fmt.Sprint(body.Args["proxy-server"]))
		mu.Unlock()
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	defer hub.Close()
	t.Setenv("BROWSER_HUB_URL", hub.URL)

	check := SyntheticCheck{Uid: "acct_1"}
	check.Id = 1
	check.Proto = "browser"
	check.Request.Browsers = map[string][]string{
		"chrome": {"laptop", "mobile"},
		"edge":   {"laptop", "tablet"},
	}
	check.Request.HTTPPayload.Proxy.URL = "http://proxy.example:3128"
	cs := newCheckState(check, "us-east-1", "https://{ACC}.example/v1/metrics")
	var logs []string
	if err := cs.fire(&logs); err != nil {
		t.Fatalf("fire: %v", err)
	}

	want := map[string]int{"chrome/laptop": 1, "chrome/mobile": 1, "edge/laptop": 1, "edge/tablet": 1}
	if !reflect.DeepEqual(started, want) {
		t.Fatalf("started %v, want %v", started, want)
	}
	for _, proxy := range proxies {
		if proxy != "http://proxy.example:3128" {
			t.Fatalf("proxy-server = %q, want the test's proxy", proxy)
		}
	}
}

// The browser test options the worker reads reach browser-hub under the
// worker's names.
func TestBrowserCheckerSendsBrowserTestOptions(t *testing.T) {
	var got struct {
		Args map[string]json.RawMessage `json:"args"`
	}
	hub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			t.Errorf("decode payload: %v", err)
		}
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	defer hub.Close()
	t.Setenv("BROWSER_HUB_URL", hub.URL)

	check := SyntheticCheck{}
	check.Request.BlockedRequests = "*.doubleclick.net/*\nanalytics.example.com"
	check.Request.CapturePayloads = true
	check.Request.FastRetry = FastRetryOptions{Count: 2, IntervalMs: 500}
	check.Request.HTTPPayload.Proxy.URL = "http://proxy.example:3128"
	if res := NewBrowserChecker(check).Check(CommandArgs{Browser: "firefox", Device: "laptop", TestId: "t1"}); res.status != testStatusOK {
		t.Fatalf("Check() = {%q, %q}, want ok", res.status, res.msg)
	}

	want := map[string]string{
		"browser":         `"firefox"`,
		"blockedRequests": `"*.doubleclick.net/*\nanalytics.example.com"`,
		"capturePayloads": `true`,
		"retry":           `{"count":2,"intervalMs":500}`,
		"proxy-server":    `"http://proxy.example:3128"`,
	}
	for key, value := range want {
		if string(got.Args[key]) != value {
			t.Errorf("args[%q] = %s, want %s", key, got.Args[key], value)
		}
	}
}

// A check saved before these options sends them off: no blocked requests,
// no payloads, no retry.
func TestBrowserCheckerOptionsDefaultOff(t *testing.T) {
	var got struct {
		Args map[string]json.RawMessage `json:"args"`
	}
	hub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&got)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	defer hub.Close()
	t.Setenv("BROWSER_HUB_URL", hub.URL)

	var check SyntheticCheck
	if err := json.Unmarshal([]byte(`{"request":{"alert_conditions":{"retry_count":1,"retry_interval_seconds":300}}}`), &check); err != nil {
		t.Fatal(err)
	}
	NewBrowserChecker(check).Check(CommandArgs{Browser: "chrome", Device: "laptop", TestId: "t1"})
	if string(got.Args["retry"]) != `{"count":0,"intervalMs":0}` || string(got.Args["capturePayloads"]) != "false" || string(got.Args["blockedRequests"]) != `""` {
		t.Fatalf("args = retry %s, capturePayloads %s, blockedRequests %s; want all off", got.Args["retry"], got.Args["capturePayloads"], got.Args["blockedRequests"])
	}
}
