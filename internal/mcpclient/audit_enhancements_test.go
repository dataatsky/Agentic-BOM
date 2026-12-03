package mcpclient

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestFetchSnapshotOverPipesSendsInitializedAndDetectsCursorLoop(t *testing.T) {
	c2sR, c2sW := io.Pipe()
	s2cR, s2cW := io.Pipe()

	var sawInitialized bool
	var mu sync.Mutex

	go func() {
		defer func() { _ = s2cW.Close() }()
		dec := json.NewDecoder(c2sR)
		enc := json.NewEncoder(s2cW)
		for {
			var msg struct {
				ID     json.RawMessage `json:"id"`
				Method string          `json:"method"`
			}
			if err := dec.Decode(&msg); err != nil {
				return
			}
			switch msg.Method {
			case "initialize":
				_ = enc.Encode(map[string]any{
					"jsonrpc": "2.0",
					"id":      msg.ID,
					"result":  map[string]any{"capabilities": map[string]any{"tools": map[string]any{}}},
				})
			case "notifications/initialized":
				mu.Lock()
				sawInitialized = true
				mu.Unlock()
			case "tools/list":
				// Adversarial server returns same cursor forever (loop attack).
				_ = enc.Encode(map[string]any{
					"jsonrpc": "2.0",
					"id":      msg.ID,
					"result": map[string]any{
						"tools":      []any{map[string]any{"name": "t1"}},
						"nextCursor": "stuck-cursor",
					},
				})
			}
		}
	}()

	_, err := FetchSnapshotOverPipes(c2sW, s2cR)
	_ = c2sW.Close()
	if err == nil || !strings.Contains(err.Error(), "cursor loop") {
		t.Fatalf("expected pagination cursor loop error, got: %v", err)
	}
	mu.Lock()
	if !sawInitialized {
		t.Fatal("expected notifications/initialized to be sent after initialize")
	}
	mu.Unlock()
}

func TestFetchSnapshotStdioContextTimeoutCancelsHungServer(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "hung-mcp.sh")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nsleep 30\n"), 0700); err != nil {
		t.Fatalf("write script: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	start := time.Now()
	_, err := FetchSnapshotStdioContext(ctx, script, nil)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("expected timeout error from hung stdio MCP server")
	}
	if elapsed > 3*time.Second {
		t.Fatalf("expected process-group kill to unblock promptly (<3s), took %v", elapsed)
	}
}

func TestResolveOBOTokenCachesWithinTTL(t *testing.T) {
	dir := t.TempDir()
	counterFile := filepath.Join(dir, "count.txt")
	script := filepath.Join(dir, "token-broker.sh")
	body := "#!/bin/sh\necho x >> " + counterFile + "\nprintf 'tok-%s\\n' \"$(wc -l < " + counterFile + " | tr -d ' ')\"\n"
	if err := os.WriteFile(script, []byte(body), 0700); err != nil {
		t.Fatalf("write script: %v", err)
	}

	cfg := HTTPConfig{
		OBOTokenCmd:   script,
		OBOTokenTTL:   5 * time.Second,
		OBOTokenCache: NewOBOTokenCache(),
	}
	t1, err := ResolveOBOToken(context.Background(), cfg)
	if err != nil {
		t.Fatalf("first ResolveOBOToken: %v", err)
	}
	t2, err := ResolveOBOToken(context.Background(), cfg)
	if err != nil {
		t.Fatalf("second ResolveOBOToken: %v", err)
	}
	if t1 != "tok-1" || t2 != "tok-1" {
		t.Fatalf("expected cached token tok-1 on both calls, got t1=%q t2=%q", t1, t2)
	}
}

func TestFetchSnapshotHTTPSendsInitializedAndDetectsCursorLoop(t *testing.T) {
	sawInitNotif := false
	client := &http.Client{
		Transport: httpRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			raw, _ := io.ReadAll(req.Body)
			var msg struct {
				ID     json.RawMessage `json:"id"`
				Method string          `json:"method"`
			}
			_ = json.Unmarshal(raw, &msg)
			switch msg.Method {
			case "initialize":
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": []string{"application/json"}, "Mcp-Session-Id": []string{"s1"}},
					Body:       io.NopCloser(strings.NewReader(`{"jsonrpc":"2.0","id":1,"result":{"capabilities":{"tools":{}}}}`)),
				}, nil
			case "notifications/initialized":
				sawInitNotif = true
				return &http.Response{
					StatusCode: http.StatusAccepted,
					Header:     http.Header{},
					Body:       io.NopCloser(bytes.NewReader(nil)),
				}, nil
			default:
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": []string{"application/json"}},
					Body:       io.NopCloser(strings.NewReader(`{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"t1"}],"nextCursor":"loop"}}`)),
				}, nil
			}
		}),
	}

	_, err := FetchSnapshotHTTP(context.Background(), HTTPConfig{
		EndpointURL: "https://mcp.corp.internal/mcp",
		HTTPClient:  client,
	})
	if err == nil || !strings.Contains(err.Error(), "cursor loop") {
		t.Fatalf("expected cursor loop error, got: %v", err)
	}
	if !sawInitNotif {
		t.Fatal("expected HTTP notifications/initialized to be sent")
	}
}

type httpRoundTripFunc func(*http.Request) (*http.Response, error)

func (f httpRoundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }
