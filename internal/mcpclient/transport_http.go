package mcpclient

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// OBOTokenCache caches short-lived brokered OBO tokens returned by --obo-token-cmd
// so high-RPS proxies do not spawn a broker subprocess on every single RPC call.
type OBOTokenCache struct {
	mu      sync.Mutex
	token   string
	expires time.Time
}

// NewOBOTokenCache creates an empty thread-safe OBO token cache.
func NewOBOTokenCache() *OBOTokenCache {
	return &OBOTokenCache{}
}

// HTTPConfig configures a Streamable HTTP MCP connection with mTLS and external OBO auth.
type HTTPConfig struct {
	EndpointURL            string
	TLSCertPath            string
	TLSKeyPath             string
	TLSCAPath              string
	OBOToken               string
	OBOTokenCmd            string
	OBOTokenTTL            time.Duration  // Optional TTL for caching --obo-token-cmd output (0 = uncached)
	OBOTokenCache          *OBOTokenCache // Optional pointer to shared cache (auto-allocated by proxies when OBOTokenTTL > 0)
	AllowInsecureLocalhost bool
	Timeout                time.Duration // Per-RPC timeout (defaults to 30s; does not cap SSE stream lifetime)
	HTTPClient             *http.Client  // Optional override (primarily for tests)
}

// EffectiveRPCTimeout returns the configured per-RPC timeout or a 30s default.
func (c HTTPConfig) EffectiveRPCTimeout() time.Duration {
	if c.Timeout > 0 {
		return c.Timeout
	}
	return 30 * time.Second
}

// ValidateEndpointURL enforces HTTPS unless AllowInsecureLocalhost is set for loopback hosts.
func ValidateEndpointURL(rawURL string, allowInsecureLocalhost bool) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return fmt.Errorf("invalid upstream MCP URL %q", rawURL)
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return nil
	case "http":
		host := strings.ToLower(u.Hostname())
		if allowInsecureLocalhost && (host == "localhost" || host == "127.0.0.1" || host == "::1") {
			return nil
		}
		return fmt.Errorf("refusing insecure http:// upstream %q (use https:// or --allow-insecure-localhost for loopback)", rawURL)
	default:
		return fmt.Errorf("unsupported MCP URL scheme %q (expected https)", u.Scheme)
	}
}

// BuildHTTPClient constructs an *http.Client enforcing TLS 1.2+ and optional mTLS/custom CA.
// Transport-level handshake and response-header timeouts are set instead of http.Client.Timeout
// so long-lived GET /mcp SSE streams are not prematurely disconnected.
func BuildHTTPClient(cfg HTTPConfig) (*http.Client, error) {
	if cfg.EndpointURL != "" {
		if err := ValidateEndpointURL(cfg.EndpointURL, cfg.AllowInsecureLocalhost); err != nil {
			return nil, err
		}
	}
	if cfg.HTTPClient != nil {
		return cfg.HTTPClient, nil
	}

	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
	}

	if cfg.TLSCertPath != "" || cfg.TLSKeyPath != "" {
		if cfg.TLSCertPath == "" || cfg.TLSKeyPath == "" {
			return nil, errors.New("both --tls-cert and --tls-key must be provided for mTLS")
		}
		cert, err := tls.LoadX509KeyPair(cfg.TLSCertPath, cfg.TLSKeyPath)
		if err != nil {
			return nil, fmt.Errorf("load mTLS client keypair: %w", err)
		}
		tlsCfg.Certificates = []tls.Certificate{cert}
	}

	if cfg.TLSCAPath != "" {
		caPEM, err := os.ReadFile(cfg.TLSCAPath)
		if err != nil {
			return nil, fmt.Errorf("read TLS CA bundle: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, fmt.Errorf("parse TLS CA bundle %q: no valid PEM certificates found", cfg.TLSCAPath)
		}
		tlsCfg.RootCAs = pool
	}

	hdrTimeout := cfg.EffectiveRPCTimeout()
	return &http.Client{
		Transport: &http.Transport{
			TLSClientConfig:       tlsCfg,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: hdrTimeout,
			IdleConnTimeout:       90 * time.Second,
		},
	}, nil
}

// ResolveOBOToken returns an externally brokered On-Behalf-Of bearer token if configured.
// Raw client tokens are never passed through.
func ResolveOBOToken(ctx context.Context, cfg HTTPConfig) (string, error) {
	if tok := strings.TrimSpace(cfg.OBOToken); tok != "" {
		return tok, nil
	}
	if cmdLine := strings.TrimSpace(cfg.OBOTokenCmd); cmdLine != "" {
		if cfg.OBOTokenTTL > 0 && cfg.OBOTokenCache != nil {
			cfg.OBOTokenCache.mu.Lock()
			if cfg.OBOTokenCache.token != "" && time.Now().Before(cfg.OBOTokenCache.expires) {
				tok := cfg.OBOTokenCache.token
				cfg.OBOTokenCache.mu.Unlock()
				return tok, nil
			}
			cfg.OBOTokenCache.mu.Unlock()
		}

		parts, err := SplitCommandArgs(cmdLine)
		if err != nil {
			return "", fmt.Errorf("parse obo-token-cmd: %w", err)
		}
		if len(parts) == 0 {
			return "", errors.New("empty obo-token-cmd")
		}
		cmd := exec.CommandContext(ctx, parts[0], parts[1:]...)
		out, err := cmd.Output()
		if err != nil {
			return "", fmt.Errorf("obo token broker command failed: %w", err)
		}
		tok := strings.TrimSpace(string(out))
		if tok == "" {
			return "", errors.New("obo token broker command returned empty token")
		}
		if cfg.OBOTokenTTL > 0 && cfg.OBOTokenCache != nil {
			cfg.OBOTokenCache.mu.Lock()
			cfg.OBOTokenCache.token = tok
			cfg.OBOTokenCache.expires = time.Now().Add(cfg.OBOTokenTTL)
			cfg.OBOTokenCache.mu.Unlock()
		}
		return tok, nil
	}
	return "", nil
}

// FetchToolsHTTP connects to a Streamable HTTP MCP server, completes initialize,
// and retrieves all pages of tools/list (supporting both JSON and SSE responses).
func FetchToolsHTTP(ctx context.Context, cfg HTTPConfig) ([]json.RawMessage, error) {
	snap, err := FetchSnapshotHTTP(ctx, cfg)
	if err != nil {
		return nil, err
	}
	return snap.Tools, nil
}

// FetchSnapshotHTTP connects to a Streamable HTTP MCP server, completes initialize,
// and retrieves tools/list plus optional prompts/list and resources/list when advertised.
func FetchSnapshotHTTP(ctx context.Context, cfg HTTPConfig) (*ServerSnapshot, error) {
	client, err := BuildHTTPClient(cfg)
	if err != nil {
		return nil, err
	}
	rpcTimeout := cfg.EffectiveRPCTimeout()

	var sessionID string
	postRPC := func(req rpcRequest) (*rpcResponse, error) {
		reqCtx, cancel := context.WithTimeout(ctx, rpcTimeout)
		defer cancel()

		body, err := json.Marshal(req)
		if err != nil {
			return nil, err
		}
		httpReq, err := http.NewRequestWithContext(reqCtx, http.MethodPost, cfg.EndpointURL, bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		httpReq.Header.Set("Content-Type", "application/json")
		httpReq.Header.Set("Accept", "application/json, text/event-stream")
		if sessionID != "" {
			httpReq.Header.Set("Mcp-Session-Id", sessionID)
		}
		tok, err := ResolveOBOToken(reqCtx, cfg)
		if err != nil {
			return nil, err
		}
		if tok != "" {
			httpReq.Header.Set("Authorization", "Bearer "+tok)
		}

		resp, err := client.Do(httpReq)
		if err != nil {
			return nil, err
		}
		defer func() { _ = resp.Body.Close() }()

		if sid := resp.Header.Get("Mcp-Session-Id"); sid != "" {
			sessionID = sid
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			errBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
			return nil, fmt.Errorf("upstream HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(errBody)))
		}
		return ReadJSONRPCResponse(resp)
	}

	// 1. initialize
	initResp, err := postRPC(rpcRequest{
		JSONRPC: "2.0",
		ID:      1,
		Method:  "initialize",
		Params: map[string]any{
			"protocolVersion": "2026-07-28",
			"capabilities":    map[string]any{},
			"clientInfo":      map[string]any{"name": "agbom-gate-scanner", "version": "0.3.0"},
		},
	})
	if err != nil {
		return nil, fmt.Errorf("initialize failed: %w", err)
	}
	var initCaps initCapabilitiesResult
	_ = json.Unmarshal(initResp.Result, &initCaps)

	// 1b. Complete MCP initialization handshake with notifications/initialized.
	if notifBody, mErr := json.Marshal(rpcNotification{JSONRPC: "2.0", Method: "notifications/initialized"}); mErr == nil {
		notifCtx, cancel := context.WithTimeout(ctx, rpcTimeout)
		if notifReq, rErr := http.NewRequestWithContext(notifCtx, http.MethodPost, cfg.EndpointURL, bytes.NewReader(notifBody)); rErr == nil {
			notifReq.Header.Set("Content-Type", "application/json")
			notifReq.Header.Set("Accept", "application/json, text/event-stream")
			if sessionID != "" {
				notifReq.Header.Set("Mcp-Session-Id", sessionID)
			}
			if tok, tErr := ResolveOBOToken(notifCtx, cfg); tErr == nil && tok != "" {
				notifReq.Header.Set("Authorization", "Bearer "+tok)
			}
			if notifResp, doErr := client.Do(notifReq); doErr == nil {
				_, _ = io.Copy(io.Discard, io.LimitReader(notifResp.Body, 4096))
				_ = notifResp.Body.Close()
			}
		}
		cancel()
	}

	reqID := 2
	fetchPaginated := func(method, listField string) ([]json.RawMessage, error) {
		all := make([]json.RawMessage, 0)
		var cursor string
		seenCursors := make(map[string]struct{})
		for page := 0; page < MaxPaginationPages; page++ {
			params := map[string]any{}
			if cursor != "" {
				params["cursor"] = cursor
			}
			resp, err := postRPC(rpcRequest{
				JSONRPC: "2.0",
				ID:      reqID,
				Method:  method,
				Params:  params,
			})
			reqID++
			if err != nil {
				return nil, fmt.Errorf("%s page %d failed: %w", method, page, err)
			}
			var rawMap map[string]json.RawMessage
			if err := json.Unmarshal(resp.Result, &rawMap); err != nil {
				return nil, fmt.Errorf("decode %s result: %w", method, err)
			}
			if rawItems, ok := rawMap[listField]; ok && len(rawItems) > 0 && string(rawItems) != "null" {
				var items []json.RawMessage
				if err := json.Unmarshal(rawItems, &items); err != nil {
					return nil, fmt.Errorf("decode %s.%s: %w", method, listField, err)
				}
				all = append(all, items...)
			}
			var nextCursor string
			if rawCur, ok := rawMap["nextCursor"]; ok {
				_ = json.Unmarshal(rawCur, &nextCursor)
			}
			if nextCursor == "" {
				return all, nil
			}
			if _, loop := seenCursors[nextCursor]; loop {
				return nil, fmt.Errorf("%s pagination cursor loop detected (%q)", method, nextCursor)
			}
			seenCursors[nextCursor] = struct{}{}
			cursor = nextCursor
		}
		return nil, fmt.Errorf("%s exceeded max pagination limit (%d pages)", method, MaxPaginationPages)
	}

	// 2. paginated tools/list
	tools, err := fetchPaginated("tools/list", "tools")
	if err != nil {
		return nil, err
	}
	snap := &ServerSnapshot{Tools: tools}

	// 3. optional prompts/list
	if hasCapability(initCaps.Capabilities.Prompts) {
		prompts, err := fetchPaginated("prompts/list", "prompts")
		if err != nil {
			if !isMethodNotFound(err) {
				return nil, err
			}
		} else {
			snap.HasPromptsCap = true
			snap.Prompts = prompts
		}
	}

	// 4. optional resources/list
	if hasCapability(initCaps.Capabilities.Resources) {
		resources, err := fetchPaginated("resources/list", "resources")
		if err != nil {
			if !isMethodNotFound(err) {
				return nil, err
			}
		} else {
			snap.HasResourcesCap = true
			snap.Resources = resources
		}
	}

	return snap, nil
}

// ReadJSONRPCResponse extracts a JSON-RPC response from either application/json or text/event-stream.
func ReadJSONRPCResponse(resp *http.Response) (*rpcResponse, error) {
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	if strings.Contains(ct, "text/event-stream") {
		return readJSONRPCFromSSE(resp.Body)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 16*1024*1024))
	if err != nil {
		return nil, err
	}
	var rpcResp rpcResponse
	if err := json.Unmarshal(raw, &rpcResp); err != nil {
		return nil, fmt.Errorf("decode json-rpc response: %w", err)
	}
	if rpcResp.Error != nil {
		return nil, rpcResp.Error
	}
	return &rpcResp, nil
}

func readJSONRPCFromSSE(r io.Reader) (*rpcResponse, error) {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), 10*1024*1024)

	var dataLines []string
	flush := func() (*rpcResponse, bool, error) {
		if len(dataLines) == 0 {
			return nil, false, nil
		}
		payload := strings.Join(dataLines, "\n")
		dataLines = dataLines[:0]
		var rpcResp rpcResponse
		if err := json.Unmarshal([]byte(payload), &rpcResp); err != nil {
			return nil, false, nil
		}
		if len(rpcResp.ID) == 0 || string(rpcResp.ID) == "null" {
			return nil, false, nil
		}
		if rpcResp.Error != nil {
			return nil, true, rpcResp.Error
		}
		return &rpcResp, true, nil
	}

	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			if resp, done, err := flush(); done || err != nil {
				return resp, err
			}
			continue
		}
		if strings.HasPrefix(line, "data:") {
			dataLines = append(dataLines, strings.TrimSpace(strings.TrimPrefix(line, "data:")))
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if resp, done, err := flush(); done || err != nil {
		return resp, err
	}
	return nil, io.EOF
}
