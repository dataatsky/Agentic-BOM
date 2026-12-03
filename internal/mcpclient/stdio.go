package mcpclient

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

const (
	MaxPaginationPages      = 50
	defaultStdioScanTimeout = 30 * time.Second
)

type rpcNotification struct {
	JSONRPC string `json:"jsonrpc"`
	Method  string `json:"method"`
}

type rpcRequest struct {
	JSONRPC string `json:"jsonrpc"`
	ID      int    `json:"id"`
	Method  string `json:"method"`
	Params  any    `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (e *rpcError) Error() string {
	return fmt.Sprintf("mcp rpc error %d: %s", e.Code, e.Message)
}

// ServerSnapshot holds raw JSON definitions fetched from an MCP server during scan.
type ServerSnapshot struct {
	Tools           []json.RawMessage
	Prompts         []json.RawMessage
	Resources       []json.RawMessage
	HasPromptsCap   bool
	HasResourcesCap bool
}

type initCapabilitiesResult struct {
	Capabilities struct {
		Tools     json.RawMessage `json:"tools"`
		Prompts   json.RawMessage `json:"prompts"`
		Resources json.RawMessage `json:"resources"`
	} `json:"capabilities"`
}

func hasCapability(raw json.RawMessage) bool {
	s := string(raw)
	return len(s) > 0 && s != "null" && s != "false"
}

func isMethodNotFound(err error) bool {
	var re *rpcError
	return errors.As(err, &re) && (re.Code == -32601 || re.Code == -32600)
}

// FetchToolsStdio launches a stdio MCP server, completes initialize, and retrieves
// all pages of tools/list as raw JSON tool objects.
func FetchToolsStdio(command string, args []string) ([]json.RawMessage, error) {
	snap, err := FetchSnapshotStdio(command, args)
	if err != nil {
		return nil, err
	}
	return snap.Tools, nil
}

// FetchSnapshotStdio launches a stdio MCP server, completes initialize, and retrieves
// tools/list plus optional prompts/list and resources/list when advertised in capabilities.
// It enforces a default 30-second scan timeout so hung servers cannot stall scans indefinitely.
func FetchSnapshotStdio(command string, args []string) (*ServerSnapshot, error) {
	ctx, cancel := context.WithTimeout(context.Background(), defaultStdioScanTimeout)
	defer cancel()
	return FetchSnapshotStdioContext(ctx, command, args)
}

// FetchSnapshotStdioContext launches a stdio MCP server under ctx, completes the MCP
// initialize + notifications/initialized handshake, and fetches tools/prompts/resources.
func FetchSnapshotStdioContext(ctx context.Context, command string, args []string) (*ServerSnapshot, error) {
	cmd := exec.CommandContext(ctx, command, args...)
	ConfigureProcessGroup(cmd)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, fmt.Errorf("stdin pipe: %w", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("stdout pipe: %w", err)
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start mcp server: %w", err)
	}

	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = stdin.Close()
			KillProcessGroup(cmd)
		case <-done:
		}
	}()

	defer func() {
		_ = stdin.Close()
		KillProcessGroup(cmd)
		_ = cmd.Wait()
	}()

	snap, err := FetchSnapshotOverPipes(stdin, stdout)
	if err != nil && ctx.Err() != nil {
		return nil, fmt.Errorf("stdio MCP scan timed out or cancelled: %w", ctx.Err())
	}
	return snap, err
}

// FetchToolsOverPipes performs initialize + paginated tools/list over arbitrary streams.
func FetchToolsOverPipes(w io.Writer, r io.Reader) ([]json.RawMessage, error) {
	snap, err := FetchSnapshotOverPipes(w, r)
	if err != nil {
		return nil, err
	}
	return snap.Tools, nil
}

// FetchSnapshotOverPipes performs initialize + paginated tools/list (and optional prompts/list, resources/list).
func FetchSnapshotOverPipes(w io.Writer, r io.Reader) (*ServerSnapshot, error) {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), 10*1024*1024)

	send := func(req rpcRequest) (*rpcResponse, error) {
		b, err := json.Marshal(req)
		if err != nil {
			return nil, err
		}
		if _, err := w.Write(append(b, '\n')); err != nil {
			return nil, err
		}
		for scanner.Scan() {
			line := scanner.Bytes()
			if len(line) == 0 {
				continue
			}
			var resp rpcResponse
			if err := json.Unmarshal(line, &resp); err != nil {
				continue
			}
			// Ignore server notifications while waiting for response.
			if len(resp.ID) == 0 || string(resp.ID) == "null" {
				continue
			}
			// Ignore out-of-order responses whose ID doesn't match this request.
			if strings.TrimSpace(string(resp.ID)) != strconv.Itoa(req.ID) {
				continue
			}
			if resp.Error != nil {
				return nil, resp.Error
			}
			return &resp, nil
		}
		if err := scanner.Err(); err != nil {
			return nil, err
		}
		return nil, io.EOF
	}

	// 1. initialize
	initResp, err := send(rpcRequest{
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
	if notifBytes, mErr := json.Marshal(rpcNotification{JSONRPC: "2.0", Method: "notifications/initialized"}); mErr == nil {
		if _, wErr := w.Write(append(notifBytes, '\n')); wErr != nil {
			return nil, fmt.Errorf("send notifications/initialized: %w", wErr)
		}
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
			resp, err := send(rpcRequest{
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

	// 2. paginated tools/list (always required)
	tools, err := fetchPaginated("tools/list", "tools")
	if err != nil {
		return nil, err
	}
	snap := &ServerSnapshot{Tools: tools}

	// 3. optional prompts/list when advertised in initialize capabilities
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

	// 4. optional resources/list when advertised in initialize capabilities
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
