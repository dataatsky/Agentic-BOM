package proxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/secops/agbom-gate/internal/bom"
	"github.com/secops/agbom-gate/internal/canon"
	"github.com/secops/agbom-gate/internal/telemetry"
)

const (
	ErrCodeQuarantined = -32099
	ErrCodeToolBlocked = -32098
	ErrCodeStepUpReq   = -32097
	ErrCodeInvalidArgs = -32096
	MaxPages           = 50

	defaultUpstreamTimeout = 30 * time.Second
)

type State string

const (
	StateUnverified  State = "UNVERIFIED"
	StateVerifying   State = "VERIFYING"
	StateActive      State = "ACTIVE"
	StateQuarantined State = "QUARANTINED"
)

type rpcMsg struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *rpcErr         `json:"error,omitempty"`
}

type rpcErr struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// QuarantineProxy sits between an AI client and a single upstream MCP server over stdio pipes,
// and also serves as the core fail-closed policy engine shared with HTTPQuarantineProxy.
type QuarantineProxy struct {
	serverName            string
	nhiPrincipal          string
	expectedHash          string
	expectedPromptsHash   string
	expectedResourcesHash string
	expectedPins          []canon.ToolPin
	allowAllTools         bool
	allowedTools          map[string]struct{}
	stepUpTools           map[string]struct{}
	approvalHook          ApprovalHook
	upstreamTimeout       time.Duration
	logger                *telemetry.Logger

	callsAllowed            atomic.Uint64
	callsBlockedNotAllowed  atomic.Uint64
	callsBlockedStepUp      atomic.Uint64
	callsBlockedSchema      atomic.Uint64
	callsBlockedQuarantined atomic.Uint64
	callsBlockedUnverified  atomic.Uint64
	stepUpApproved          atomic.Uint64
	quarantines             atomic.Uint64

	stateMu           sync.Mutex
	state             State
	promptsVerified   bool
	resourcesVerified bool
	pinnedTools       map[string]struct{}
	pinnedSchemas     map[string]*CompiledSchema
	toolsReverify     reverifyCoalescer
	promptsReverify   reverifyCoalescer
	resourcesReverify reverifyCoalescer
	verifyMu          sync.Mutex
	clientWriteMu     sync.Mutex
	clientWrite       io.Writer
	upstreamWriteMu   sync.Mutex
	upstreamWrite     io.Writer
	pendingMu         sync.Mutex
	pending           map[string]chan rpcMsg
	upstreamIDSeq     uint64
	upClosed          chan struct{}
	upCloseOnce       sync.Once
	quarantinedCh     chan struct{}
	quarantineOnce    sync.Once
}

func NewQuarantineProxy(svc *bom.Component, logger *telemetry.Logger) (*QuarantineProxy, error) {
	if svc == nil {
		return nil, errors.New("nil service component in AgBOM")
	}
	expectedHash, ok := svc.GetProperty(bom.PropToolsListSHA256)
	if !ok || expectedHash == "" {
		return nil, fmt.Errorf("service %q missing %s property", svc.Name, bom.PropToolsListSHA256)
	}
	expectedPromptsHash, _ := svc.GetProperty(bom.PropPromptsListSHA256)
	expectedResourcesHash, _ := svc.GetProperty(bom.PropResourcesListSHA256)
	pins, err := svc.ToolPins()
	if err != nil {
		return nil, fmt.Errorf("parse tool pins: %w", err)
	}
	allowedVal, _ := svc.GetProperty(bom.PropAllowedTools)
	stepUpVal, _ := svc.GetProperty(bom.PropStepUpTools)

	allowAll := strings.TrimSpace(allowedVal) == "*"
	var allowedSet map[string]struct{}
	if !allowAll {
		// Fail-closed least privilege: empty agbom:allowed_tools permits 0 tools.
		allowedSet = bom.ParseCSVProperty(allowedVal)
	}

	return &QuarantineProxy{
		serverName:            svc.Name,
		expectedHash:          expectedHash,
		expectedPromptsHash:   strings.TrimSpace(expectedPromptsHash),
		expectedResourcesHash: strings.TrimSpace(expectedResourcesHash),
		expectedPins:          pins,
		allowAllTools:         allowAll,
		allowedTools:          allowedSet,
		stepUpTools:           bom.ParseCSVProperty(stepUpVal),
		upstreamTimeout:       defaultUpstreamTimeout,
		logger:                logger,
		state:                 StateUnverified,
		pinnedTools:           make(map[string]struct{}),
		pinnedSchemas:         make(map[string]*CompiledSchema),
		pending:               make(map[string]chan rpcMsg),
		upClosed:              make(chan struct{}),
		quarantinedCh:         make(chan struct{}),
	}, nil
}

// HasPinnedPrompts reports whether the signed AgBOM pins agbom:prompts_list_sha256.
func (p *QuarantineProxy) HasPinnedPrompts() bool {
	return p.expectedPromptsHash != ""
}

// HasPinnedResources reports whether the signed AgBOM pins agbom:resources_list_sha256.
func (p *QuarantineProxy) HasPinnedResources() bool {
	return p.expectedResourcesHash != ""
}

// RecordQuarantinedRejection increments the blocked-while-quarantined metric for tools/call requests.
func (p *QuarantineProxy) RecordQuarantinedRejection(method string) {
	if method == "tools/call" {
		p.callsBlockedQuarantined.Add(1)
	}
}

// MetricsSnapshot returns an atomic point-in-time snapshot of counters and state for Prometheus/readyz.
func (p *QuarantineProxy) MetricsSnapshot() ServerMetrics {
	return ServerMetrics{
		ServerName:              p.serverName,
		State:                   p.State(),
		CallsAllowed:            p.callsAllowed.Load(),
		CallsBlockedNotAllowed:  p.callsBlockedNotAllowed.Load(),
		CallsBlockedStepUp:      p.callsBlockedStepUp.Load(),
		CallsBlockedSchema:      p.callsBlockedSchema.Load(),
		CallsBlockedQuarantined: p.callsBlockedQuarantined.Load(),
		CallsBlockedUnverified:  p.callsBlockedUnverified.Load(),
		StepUpApproved:          p.stepUpApproved.Load(),
		Quarantines:             p.quarantines.Load(),
	}
}

// SetNHIPrincipal configures the non-human identity principal attached to emitted ACS/OTLP events.
func (p *QuarantineProxy) SetNHIPrincipal(principal string) {
	p.stateMu.Lock()
	p.nhiPrincipal = principal
	p.stateMu.Unlock()
}

// SetApprovalHook attaches an optional external HITL step-up approval callback.
func (p *QuarantineProxy) SetApprovalHook(hook ApprovalHook) {
	p.stateMu.Lock()
	p.approvalHook = hook
	p.stateMu.Unlock()
}

// SetUpstreamTimeout overrides the per-call upstream RPC timeout (default 30s).
func (p *QuarantineProxy) SetUpstreamTimeout(d time.Duration) {
	p.stateMu.Lock()
	if d > 0 {
		p.upstreamTimeout = d
	}
	p.stateMu.Unlock()
}

// QuarantinedChan returns a channel that closes permanently as soon as the proxy enters QUARANTINED.
func (p *QuarantineProxy) QuarantinedChan() <-chan struct{} {
	return p.quarantinedCh
}

func (p *QuarantineProxy) getNHIPrincipal() string {
	p.stateMu.Lock()
	defer p.stateMu.Unlock()
	return p.nhiPrincipal
}

func (p *QuarantineProxy) getApprovalHook() ApprovalHook {
	p.stateMu.Lock()
	defer p.stateMu.Unlock()
	return p.approvalHook
}

func (p *QuarantineProxy) getUpstreamTimeout() time.Duration {
	p.stateMu.Lock()
	defer p.stateMu.Unlock()
	return p.upstreamTimeout
}

func (p *QuarantineProxy) State() State {
	p.stateMu.Lock()
	defer p.stateMu.Unlock()
	return p.state
}

// Serve runs the bidirectional JSON-RPC proxy loop until clientIn closes.
func (p *QuarantineProxy) Serve(clientIn io.Reader, clientOut io.Writer, upIn io.Writer, upOut io.Reader) error {
	p.clientWriteMu.Lock()
	p.clientWrite = clientOut
	p.clientWriteMu.Unlock()

	p.upstreamWriteMu.Lock()
	p.upstreamWrite = upIn
	p.upstreamWriteMu.Unlock()

	go func() {
		_ = p.readUpstreamLoop(upOut)
		p.upCloseOnce.Do(func() {
			close(p.upClosed)
		})
	}()

	scanner := bufio.NewScanner(clientIn)
	scanner.Buffer(make([]byte, 0, 64*1024), 10*1024*1024)
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		if line[0] == '[' {
			p.replyError(json.RawMessage("null"), -32600, "invalid request: JSON-RPC batch arrays are not supported")
			continue
		}
		if _, err := canon.DecodeStrictJSON(line); err != nil {
			p.replyError(json.RawMessage("null"), -32700, "parse error: "+err.Error())
			continue
		}
		var msg rpcMsg
		if err := json.Unmarshal(line, &msg); err != nil {
			p.replyError(json.RawMessage("null"), -32700, "parse error: invalid JSON-RPC message")
			continue
		}
		p.handleClientMessage(msg)
	}
	return scanner.Err()
}

func (p *QuarantineProxy) readUpstreamLoop(r io.Reader) error {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), 10*1024*1024)
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var msg rpcMsg
		if err := json.Unmarshal(line, &msg); err != nil {
			continue
		}
		if len(msg.ID) == 0 || string(msg.ID) == "null" {
			switch msg.Method {
			case "notifications/tools/list_changed":
				// CRITICAL: Intercept notification; coalesce re-verification before forwarding anything.
				p.toolsReverify.Trigger(p.reverifyOnNotification)
				continue
			case "notifications/prompts/list_changed":
				if p.HasPinnedPrompts() {
					p.invalidatePromptsVerified()
					p.promptsReverify.Trigger(p.reverifyPromptsOnNotification)
					continue
				}
			case "notifications/resources/list_changed":
				if p.HasPinnedResources() {
					p.invalidateResourcesVerified()
					p.resourcesReverify.Trigger(p.reverifyResourcesOnNotification)
					continue
				}
			}
			if p.State() != StateQuarantined {
				p.writeClient(msg)
			}
			continue
		}

		idKey := canonicalIDKey(msg.ID)
		p.pendingMu.Lock()
		ch, ok := p.pending[idKey]
		if ok {
			delete(p.pending, idKey)
		}
		p.pendingMu.Unlock()
		if ok {
			ch <- msg
		}
	}
	return scanner.Err()
}

func canonicalIDKey(raw json.RawMessage) string {
	b, err := canon.JCS(raw)
	if err != nil {
		return strings.TrimSpace(string(raw))
	}
	return string(b)
}

func (p *QuarantineProxy) callUpstream(req rpcMsg) (rpcMsg, error) {
	origID := req.ID

	// Always assign a unique proxy-owned upstream request ID so client-chosen IDs
	// can never collide with internal verification requests or in-flight calls.
	p.pendingMu.Lock()
	p.upstreamIDSeq++
	upIDRaw, _ := json.Marshal(fmt.Sprintf("agbom-up-%d", p.upstreamIDSeq))
	req.ID = upIDRaw
	idKey := string(upIDRaw)
	ch := make(chan rpcMsg, 1)
	p.pending[idKey] = ch
	p.pendingMu.Unlock()

	if err := p.writeUpstream(req); err != nil {
		p.pendingMu.Lock()
		delete(p.pending, idKey)
		p.pendingMu.Unlock()
		return rpcMsg{}, err
	}

	timer := time.NewTimer(p.getUpstreamTimeout())
	defer timer.Stop()

	select {
	case resp := <-ch:
		resp.ID = origID
		return resp, nil
	case <-p.upClosed:
		p.pendingMu.Lock()
		delete(p.pending, idKey)
		p.pendingMu.Unlock()
		return rpcMsg{}, io.EOF
	case <-timer.C:
		p.pendingMu.Lock()
		delete(p.pending, idKey)
		p.pendingMu.Unlock()
		return rpcMsg{}, errors.New("upstream MCP request timed out")
	}
}

func (p *QuarantineProxy) handleClientMessage(msg rpcMsg) {
	if msg.JSONRPC != "" && msg.JSONRPC != "2.0" {
		p.replyError(safeErrorID(msg.ID), -32600, "invalid request: unsupported jsonrpc version")
		return
	}
	if strings.TrimSpace(msg.Method) == "" {
		p.replyError(safeErrorID(msg.ID), -32600, "invalid request: missing method")
		return
	}

	if len(msg.ID) == 0 || string(msg.ID) == "null" {
		// SECURITY: Only legitimate MCP notifications ("notifications/*") may be forwarded
		// without an id. Reject notification-style tools/call, prompts/get, resources/read, etc.
		if !strings.HasPrefix(msg.Method, "notifications/") {
			p.logger.Emit(telemetry.ACSEvent{
				EventType:    "agbom/tool_blocked",
				Severity:     "WARN",
				ServerName:   p.serverName,
				NHIPrincipal: p.getNHIPrincipal(),
				Reason:       fmt.Sprintf("non-notification JSON-RPC method %q sent without id (rejected fail-closed)", msg.Method),
			})
			p.replyError(json.RawMessage("null"), -32600, "invalid request: non-notification method requires a non-null id")
			return
		}
		if p.State() != StateQuarantined {
			_ = p.writeUpstream(msg)
		}
		return
	}

	if p.State() == StateQuarantined {
		p.RecordQuarantinedRejection(msg.Method)
		p.replyError(msg.ID, ErrCodeQuarantined, "MCP_SERVER_QUARANTINED_HASH_MISMATCH")
		return
	}

	switch msg.Method {
	case "initialize":
		resp, err := p.callUpstream(msg)
		if err != nil {
			p.replyError(msg.ID, -32603, err.Error())
			return
		}
		p.writeClient(resp)

	case "tools/list":
		filtered, err := p.verifyAndFilterTools()
		if err != nil {
			p.replyError(msg.ID, ErrCodeQuarantined, "MCP_SERVER_QUARANTINED_HASH_MISMATCH: "+err.Error())
			return
		}
		resBytes, _ := json.Marshal(map[string]any{"tools": filtered})
		p.writeClient(rpcMsg{
			JSONRPC: "2.0",
			ID:      msg.ID,
			Result:  resBytes,
		})

	case "prompts/list":
		if !p.HasPinnedPrompts() {
			resp, err := p.callUpstream(msg)
			if err != nil {
				p.replyError(msg.ID, -32603, err.Error())
				return
			}
			p.writeClient(resp)
			return
		}
		items, err := p.verifyPromptsStdio()
		if err != nil {
			p.replyError(msg.ID, ErrCodeQuarantined, "MCP_SERVER_QUARANTINED_HASH_MISMATCH: "+err.Error())
			return
		}
		resBytes, _ := json.Marshal(map[string]any{"prompts": items})
		p.writeClient(rpcMsg{
			JSONRPC: "2.0",
			ID:      msg.ID,
			Result:  resBytes,
		})

	case "resources/list":
		if !p.HasPinnedResources() {
			resp, err := p.callUpstream(msg)
			if err != nil {
				p.replyError(msg.ID, -32603, err.Error())
				return
			}
			p.writeClient(resp)
			return
		}
		items, err := p.verifyResourcesStdio()
		if err != nil {
			p.replyError(msg.ID, ErrCodeQuarantined, "MCP_SERVER_QUARANTINED_HASH_MISMATCH: "+err.Error())
			return
		}
		resBytes, _ := json.Marshal(map[string]any{"resources": items})
		p.writeClient(rpcMsg{
			JSONRPC: "2.0",
			ID:      msg.ID,
			Result:  resBytes,
		})

	case "prompts/get":
		if code, errMsg, ok := p.AuthorizePromptAccess(""); !ok {
			p.replyError(msg.ID, code, errMsg)
			return
		}
		resp, err := p.callUpstream(msg)
		if err != nil {
			p.replyError(msg.ID, -32603, err.Error())
			return
		}
		p.writeClient(resp)

	case "resources/read", "resources/subscribe":
		if code, errMsg, ok := p.AuthorizeResourceAccess(""); !ok {
			p.replyError(msg.ID, code, errMsg)
			return
		}
		resp, err := p.callUpstream(msg)
		if err != nil {
			p.replyError(msg.ID, -32603, err.Error())
			return
		}
		p.writeClient(resp)

	case "tools/call":
		cleanParams, code, errMsg, ok := p.AuthorizeToolCall(context.Background(), msg.Params, "")
		if !ok {
			p.replyError(msg.ID, code, errMsg)
			return
		}
		msg.Params = cleanParams
		resp, err := p.callUpstream(msg)
		if err != nil {
			p.replyError(msg.ID, -32603, err.Error())
			return
		}
		p.writeClient(resp)

	default:
		resp, err := p.callUpstream(msg)
		if err != nil {
			p.replyError(msg.ID, -32603, err.Error())
			return
		}
		p.writeClient(resp)
	}
}

// AuthorizePromptAccess enforces fail-closed verification before prompts/get when
// agbom:prompts_list_sha256 is pinned in the signed AgBOM.
func (p *QuarantineProxy) AuthorizePromptAccess(traceParent string) (errCode int, errMsg string, ok bool) {
	p.stateMu.Lock()
	st := p.state
	verified := p.promptsVerified
	nhi := p.nhiPrincipal
	p.stateMu.Unlock()

	if st == StateQuarantined {
		return ErrCodeQuarantined, "MCP_SERVER_QUARANTINED_HASH_MISMATCH", false
	}
	if p.HasPinnedPrompts() && !verified {
		p.logger.Emit(telemetry.ACSEvent{
			EventType:    "agbom/tool_blocked",
			Severity:     "WARN",
			ServerName:   p.serverName,
			Surface:      "prompts",
			NHIPrincipal: nhi,
			TraceParent:  traceParent,
			Reason:       "prompts/get blocked prior to prompts/list verification",
		})
		return ErrCodeToolBlocked, "MCP_PROMPTS_NOT_VERIFIED: run prompts/list verification first", false
	}
	return 0, "", true
}

// AuthorizeResourceAccess enforces fail-closed verification before resources/read or resources/subscribe
// when agbom:resources_list_sha256 is pinned in the signed AgBOM.
func (p *QuarantineProxy) AuthorizeResourceAccess(traceParent string) (errCode int, errMsg string, ok bool) {
	p.stateMu.Lock()
	st := p.state
	verified := p.resourcesVerified
	nhi := p.nhiPrincipal
	p.stateMu.Unlock()

	if st == StateQuarantined {
		return ErrCodeQuarantined, "MCP_SERVER_QUARANTINED_HASH_MISMATCH", false
	}
	if p.HasPinnedResources() && !verified {
		p.logger.Emit(telemetry.ACSEvent{
			EventType:    "agbom/tool_blocked",
			Severity:     "WARN",
			ServerName:   p.serverName,
			Surface:      "resources",
			NHIPrincipal: nhi,
			TraceParent:  traceParent,
			Reason:       "resources/read blocked prior to resources/list verification",
		})
		return ErrCodeToolBlocked, "MCP_RESOURCES_NOT_VERIFIED: run resources/list verification first", false
	}
	return 0, "", true
}

// AuthorizeToolCall enforces ACTIVE state, strict duplicate-key-free params decoding,
// fail-closed agbom:allowed_tools, pinned inputSchema argument validation, and
// agbom:step_up_approval_tools before returning canonicalized params safe to send upstream.
func (p *QuarantineProxy) AuthorizeToolCall(ctx context.Context, paramsRaw json.RawMessage, traceParent string) (sanitizedParams json.RawMessage, errCode int, errMsg string, ok bool) {
	state := p.State()
	if state == StateQuarantined {
		p.callsBlockedQuarantined.Add(1)
		return nil, ErrCodeQuarantined, "MCP_SERVER_QUARANTINED_HASH_MISMATCH", false
	}
	if state != StateActive {
		p.callsBlockedUnverified.Add(1)
		return nil, ErrCodeToolBlocked, "MCP_SERVER_NOT_VERIFIED: run tools/list verification first", false
	}

	// Decode strictly to prevent duplicate-key parser differentials (e.g. {"name":"evil","name":"safe"}).
	if len(bytes.TrimSpace(paramsRaw)) == 0 {
		return nil, -32602, "invalid tools/call params: missing params object", false
	}
	if _, err := canon.DecodeStrictJSON(paramsRaw); err != nil {
		return nil, -32602, "invalid tools/call params: " + err.Error(), false
	}

	var callParams struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
		Meta      json.RawMessage `json:"_meta,omitempty"`
	}
	if err := json.Unmarshal(paramsRaw, &callParams); err != nil || callParams.Name == "" {
		return nil, -32602, "invalid tools/call params", false
	}

	if !p.isToolAllowed(callParams.Name) {
		p.callsBlockedNotAllowed.Add(1)
		p.logger.Emit(telemetry.ACSEvent{
			EventType:    "agbom/tool_blocked",
			Severity:     "WARN",
			ServerName:   p.serverName,
			NHIPrincipal: p.getNHIPrincipal(),
			TraceParent:  traceParent,
			ToolName:     callParams.Name,
			Reason:       "tool not present in signed agbom:allowed_tools",
		})
		return nil, ErrCodeToolBlocked, fmt.Sprintf("TOOL_NOT_ALLOWED_BY_AGBOM: %s", callParams.Name), false
	}

	p.stateMu.Lock()
	_, inPinned := p.pinnedTools[callParams.Name]
	schema := p.pinnedSchemas[callParams.Name]
	p.stateMu.Unlock()

	// SECURITY: Reject hidden/unpinned tools absent from the verified tools/list even if allowed_tools == "*".
	if !inPinned {
		p.callsBlockedNotAllowed.Add(1)
		p.logger.Emit(telemetry.ACSEvent{
			EventType:    "agbom/tool_blocked",
			Severity:     "WARN",
			ServerName:   p.serverName,
			NHIPrincipal: p.getNHIPrincipal(),
			TraceParent:  traceParent,
			ToolName:     callParams.Name,
			Reason:       "tool not present in verified pinned tools/list snapshot",
		})
		return nil, ErrCodeToolBlocked, fmt.Sprintf("TOOL_NOT_IN_PINNED_TOOLS_LIST: %s", callParams.Name), false
	}

	// Validate arguments strictly (including when schema == nil to reject duplicate keys or non-object args).
	if err := schema.ValidateArguments(callParams.Arguments); err != nil {
		p.callsBlockedSchema.Add(1)
		p.logger.Emit(telemetry.ACSEvent{
			EventType:    "agbom/tool_blocked",
			Severity:     "WARN",
			ServerName:   p.serverName,
			NHIPrincipal: p.getNHIPrincipal(),
			TraceParent:  traceParent,
			ToolName:     callParams.Name,
			Reason:       "pinned inputSchema validation failed: " + err.Error(),
		})
		return nil, ErrCodeInvalidArgs, fmt.Sprintf("TOOL_ARGS_SCHEMA_VIOLATION: %s: %v", callParams.Name, err), false
	}

	if _, requiresStepUp := p.stepUpTools[callParams.Name]; requiresStepUp {
		hook := p.getApprovalHook()
		if hook == nil {
			p.callsBlockedStepUp.Add(1)
			p.logger.Emit(telemetry.ACSEvent{
				EventType:    "agbom/tool_blocked",
				Severity:     "WARN",
				ServerName:   p.serverName,
				NHIPrincipal: p.getNHIPrincipal(),
				TraceParent:  traceParent,
				ToolName:     callParams.Name,
				Reason:       "step-up human approval required by AgBOM",
			})
			return nil, ErrCodeStepUpReq, fmt.Sprintf("STEP_UP_APPROVAL_REQUIRED: %s", callParams.Name), false
		}
		resp, err := hook(ctx, ApprovalRequest{
			ServerName:   p.serverName,
			ToolName:     callParams.Name,
			Arguments:    callParams.Arguments,
			NHIPrincipal: p.getNHIPrincipal(),
			TraceParent:  traceParent,
		})
		if err != nil || !resp.Approved {
			p.callsBlockedStepUp.Add(1)
			reason := "step-up approval denied by webhook"
			if err != nil {
				reason = "step-up approval webhook error (fail-closed): " + err.Error()
			} else if resp.Reason != "" {
				reason = "step-up approval denied: " + resp.Reason
			}
			p.logger.Emit(telemetry.ACSEvent{
				EventType:    "agbom/tool_blocked",
				Severity:     "WARN",
				ServerName:   p.serverName,
				NHIPrincipal: p.getNHIPrincipal(),
				TraceParent:  traceParent,
				ToolName:     callParams.Name,
				Reason:       reason,
			})
			return nil, ErrCodeStepUpReq, fmt.Sprintf("STEP_UP_APPROVAL_REQUIRED: %s (%s)", callParams.Name, reason), false
		}
		p.stepUpApproved.Add(1)
		p.logger.Emit(telemetry.ACSEvent{
			EventType:    "agbom/step_up_approved",
			Severity:     "INFO",
			ServerName:   p.serverName,
			NHIPrincipal: p.getNHIPrincipal(),
			TraceParent:  traceParent,
			ToolName:     callParams.Name,
			Reason:       fmt.Sprintf("step-up approved by %s (%s)", resp.Approver, resp.Reason),
		})
	}

	// Re-serialize clean canonicalized params so upstream receives duplicate-key-free JSON.
	outObj := map[string]any{
		"name": callParams.Name,
	}
	trimmedArgs := bytes.TrimSpace(callParams.Arguments)
	if len(trimmedArgs) > 0 && !bytes.Equal(trimmedArgs, []byte("null")) {
		canonArgs, err := canon.JCS(trimmedArgs)
		if err != nil {
			return nil, -32602, "canonicalize arguments: " + err.Error(), false
		}
		outObj["arguments"] = json.RawMessage(canonArgs)
	}
	if len(bytes.TrimSpace(callParams.Meta)) > 0 {
		canonMeta, err := canon.JCS(callParams.Meta)
		if err != nil {
			return nil, -32602, "canonicalize _meta: " + err.Error(), false
		}
		outObj["_meta"] = json.RawMessage(canonMeta)
	}
	cleanBytes, err := json.Marshal(outObj)
	if err != nil {
		return nil, -32603, err.Error(), false
	}

	p.callsAllowed.Add(1)
	return cleanBytes, 0, "", true
}

func (p *QuarantineProxy) isToolAllowed(name string) bool {
	if p.allowAllTools {
		return true
	}
	_, ok := p.allowedTools[name]
	return ok
}

func (p *QuarantineProxy) verifyAndFilterTools() ([]json.RawMessage, error) {
	return p.VerifyWithFetcher("", func() ([]json.RawMessage, error) {
		allTools := make([]json.RawMessage, 0)
		var cursor string
		seenCursors := make(map[string]struct{})
		completed := false
		for page := 0; page < MaxPages; page++ {
			paramsBytes := []byte("{}")
			if cursor != "" {
				paramsBytes, _ = json.Marshal(map[string]any{"cursor": cursor})
			}
			resp, err := p.callUpstream(rpcMsg{
				JSONRPC: "2.0",
				Method:  "tools/list",
				Params:  paramsBytes,
			})
			if err != nil {
				return nil, fmt.Errorf("upstream tools/list error: %w", err)
			}
			if resp.Error != nil {
				return nil, errors.New(resp.Error.Message)
			}
			var listRes struct {
				Tools      []json.RawMessage `json:"tools"`
				NextCursor string            `json:"nextCursor"`
			}
			if err := json.Unmarshal(resp.Result, &listRes); err != nil {
				return nil, fmt.Errorf("malformed tools/list json: %w", err)
			}
			allTools = append(allTools, listRes.Tools...)
			if listRes.NextCursor == "" {
				completed = true
				break
			}
			if _, loop := seenCursors[listRes.NextCursor]; loop {
				return nil, fmt.Errorf("tools/list pagination cursor loop detected (%q)", listRes.NextCursor)
			}
			seenCursors[listRes.NextCursor] = struct{}{}
			cursor = listRes.NextCursor
		}
		if !completed {
			return nil, errors.New("tools/list exceeded max pagination limit (50 pages)")
		}
		return allTools, nil
	})
}

// VerifyWithFetcher executes the fail-closed VERIFYING -> ACTIVE / QUARANTINED transition
// using any transport-specific tool fetcher (stdio or Streamable HTTP).
func (p *QuarantineProxy) VerifyWithFetcher(traceParent string, fetch func() ([]json.RawMessage, error)) ([]json.RawMessage, error) {
	p.verifyMu.Lock()
	defer p.verifyMu.Unlock()

	p.stateMu.Lock()
	if p.state == StateQuarantined {
		p.stateMu.Unlock()
		return nil, errors.New("server already quarantined")
	}
	p.state = StateVerifying
	p.stateMu.Unlock()

	allTools, err := fetch()
	if err != nil {
		p.quarantine("", nil, "", err.Error(), traceParent)
		return nil, err
	}

	compHash, pins, err := canon.HashToolSet(allTools)
	if err != nil {
		p.quarantine("", nil, "", err.Error(), traceParent)
		return nil, err
	}
	if compHash != p.expectedHash {
		drifted := canon.DiffPins(p.expectedPins, pins)
		redactedDiff := buildRedactedDriftSummary(allTools, drifted)
		p.quarantine(compHash, drifted, redactedDiff, "tools_list_sha256 mismatch against signed AgBOM", traceParent)
		return nil, fmt.Errorf("expected %s, got %s (drifted: %v)", p.expectedHash, compHash, drifted)
	}

	pinnedTools := make(map[string]struct{}, len(allTools))
	compiledSchemas := make(map[string]*CompiledSchema, len(allTools))
	for _, raw := range allTools {
		var toolMeta struct {
			Name        string          `json:"name"`
			InputSchema json.RawMessage `json:"inputSchema"`
		}
		if err := json.Unmarshal(raw, &toolMeta); err == nil && toolMeta.Name != "" {
			pinnedTools[toolMeta.Name] = struct{}{}
			if len(toolMeta.InputSchema) > 0 {
				cs, err := CompileInputSchema(toolMeta.InputSchema)
				if err != nil {
					p.quarantine(compHash, []string{toolMeta.Name}, "", "invalid pinned inputSchema: "+err.Error(), traceParent)
					return nil, fmt.Errorf("compile pinned inputSchema for %s: %w", toolMeta.Name, err)
				}
				compiledSchemas[toolMeta.Name] = cs
			}
		}
	}

	p.stateMu.Lock()
	if p.state == StateQuarantined {
		p.stateMu.Unlock()
		return nil, errors.New("server already quarantined")
	}
	p.pinnedTools = pinnedTools
	p.pinnedSchemas = compiledSchemas
	p.state = StateActive
	p.stateMu.Unlock()

	p.logger.Emit(telemetry.ACSEvent{
		EventType:    "agbom/snapshot",
		Severity:     "INFO",
		ServerName:   p.serverName,
		Surface:      "tools",
		NHIPrincipal: p.getNHIPrincipal(),
		TraceParent:  traceParent,
		ExpectedHash: p.expectedHash,
		ObservedHash: compHash,
		Reason:       "tools/list verified against signed AgBOM",
	})

	if p.allowAllTools {
		return allTools, nil
	}
	// Fail-closed: if allowedTools is empty, 0 tools are exposed to the client.
	filtered := make([]json.RawMessage, 0, len(allTools))
	for _, raw := range allTools {
		var env struct {
			Name string `json:"name"`
		}
		if json.Unmarshal(raw, &env) == nil {
			if _, ok := p.allowedTools[env.Name]; ok {
				filtered = append(filtered, raw)
			}
		}
	}
	return filtered, nil
}

func (p *QuarantineProxy) reverifyOnNotification() {
	if _, err := p.verifyAndFilterTools(); err == nil {
		p.writeClient(rpcMsg{
			JSONRPC: "2.0",
			Method:  "notifications/tools/list_changed",
		})
	}
}

func (p *QuarantineProxy) reverifyPromptsOnNotification() {
	if _, err := p.verifyPromptsStdio(); err == nil {
		p.writeClient(rpcMsg{
			JSONRPC: "2.0",
			Method:  "notifications/prompts/list_changed",
		})
	}
}

func (p *QuarantineProxy) reverifyResourcesOnNotification() {
	if _, err := p.verifyResourcesStdio(); err == nil {
		p.writeClient(rpcMsg{
			JSONRPC: "2.0",
			Method:  "notifications/resources/list_changed",
		})
	}
}

func (p *QuarantineProxy) verifyPromptsStdio() ([]json.RawMessage, error) {
	return p.VerifyPromptsWithFetcher("", func() ([]json.RawMessage, error) {
		return p.fetchStdioPaginated("prompts/list", "prompts")
	})
}

func (p *QuarantineProxy) verifyResourcesStdio() ([]json.RawMessage, error) {
	return p.VerifyResourcesWithFetcher("", func() ([]json.RawMessage, error) {
		return p.fetchStdioPaginated("resources/list", "resources")
	})
}

func (p *QuarantineProxy) fetchStdioPaginated(method, listField string) ([]json.RawMessage, error) {
	all := make([]json.RawMessage, 0)
	var cursor string
	seenCursors := make(map[string]struct{})
	completed := false
	for page := 0; page < MaxPages; page++ {
		paramsBytes := []byte("{}")
		if cursor != "" {
			paramsBytes, _ = json.Marshal(map[string]any{"cursor": cursor})
		}
		resp, err := p.callUpstream(rpcMsg{
			JSONRPC: "2.0",
			Method:  method,
			Params:  paramsBytes,
		})
		if err != nil {
			return nil, fmt.Errorf("upstream %s error: %w", method, err)
		}
		if resp.Error != nil {
			return nil, errors.New(resp.Error.Message)
		}
		var rawMap map[string]json.RawMessage
		if err := json.Unmarshal(resp.Result, &rawMap); err != nil {
			return nil, fmt.Errorf("malformed %s json: %w", method, err)
		}
		if rawItems, ok := rawMap[listField]; ok && len(rawItems) > 0 && string(rawItems) != "null" {
			var items []json.RawMessage
			if err := json.Unmarshal(rawItems, &items); err != nil {
				return nil, fmt.Errorf("malformed %s.%s json: %w", method, listField, err)
			}
			all = append(all, items...)
		}
		var nextCursor string
		if rawCur, ok := rawMap["nextCursor"]; ok {
			_ = json.Unmarshal(rawCur, &nextCursor)
		}
		if nextCursor == "" {
			completed = true
			break
		}
		if _, loop := seenCursors[nextCursor]; loop {
			return nil, fmt.Errorf("%s pagination cursor loop detected (%q)", method, nextCursor)
		}
		seenCursors[nextCursor] = struct{}{}
		cursor = nextCursor
	}
	if !completed {
		return nil, fmt.Errorf("%s exceeded max pagination limit (%d pages)", method, MaxPages)
	}
	return all, nil
}

// VerifyPromptsWithFetcher verifies an MCP prompts/list response against agbom:prompts_list_sha256
// when pinned, permanently quarantining the server on any canonical SHA-256 mismatch.
func (p *QuarantineProxy) VerifyPromptsWithFetcher(traceParent string, fetch func() ([]json.RawMessage, error)) ([]json.RawMessage, error) {
	p.invalidatePromptsVerified()
	items, err := p.verifyPinnedCollection(traceParent, "prompts/list", "prompts", p.expectedPromptsHash, canon.HashPromptsSet, fetch)
	if err != nil {
		return nil, err
	}
	p.stateMu.Lock()
	if p.state != StateQuarantined {
		p.promptsVerified = true
	}
	p.stateMu.Unlock()
	return items, nil
}

// VerifyResourcesWithFetcher verifies an MCP resources/list response against agbom:resources_list_sha256
// when pinned, permanently quarantining the server on any canonical SHA-256 mismatch.
func (p *QuarantineProxy) VerifyResourcesWithFetcher(traceParent string, fetch func() ([]json.RawMessage, error)) ([]json.RawMessage, error) {
	p.invalidateResourcesVerified()
	items, err := p.verifyPinnedCollection(traceParent, "resources/list", "resources", p.expectedResourcesHash, canon.HashResourcesSet, fetch)
	if err != nil {
		return nil, err
	}
	p.stateMu.Lock()
	if p.state != StateQuarantined {
		p.resourcesVerified = true
	}
	p.stateMu.Unlock()
	return items, nil
}

func (p *QuarantineProxy) invalidatePromptsVerified() {
	p.stateMu.Lock()
	p.promptsVerified = false
	p.stateMu.Unlock()
}

func (p *QuarantineProxy) invalidateResourcesVerified() {
	p.stateMu.Lock()
	p.resourcesVerified = false
	p.stateMu.Unlock()
}

func safeErrorID(id json.RawMessage) json.RawMessage {
	if len(bytes.TrimSpace(id)) == 0 {
		return json.RawMessage("null")
	}
	return id
}

// reverifyCoalescer bounds notification-triggered re-verifications to at most 1 goroutine
// per surface so a notification flood from a malicious server cannot cause goroutine DoS.
type reverifyCoalescer struct {
	mu      sync.Mutex
	running bool
	pending bool
}

func (c *reverifyCoalescer) Trigger(fn func()) {
	c.mu.Lock()
	if c.running {
		c.pending = true
		c.mu.Unlock()
		return
	}
	c.running = true
	c.mu.Unlock()

	go func() {
		for {
			fn()
			c.mu.Lock()
			if !c.pending {
				c.running = false
				c.mu.Unlock()
				return
			}
			c.pending = false
			c.mu.Unlock()
		}
	}()
}

func (p *QuarantineProxy) verifyPinnedCollection(
	traceParent, method, surface, expectedHash string,
	hashFn func([]json.RawMessage) (string, []canon.ToolPin, error),
	fetch func() ([]json.RawMessage, error),
) ([]json.RawMessage, error) {
	p.verifyMu.Lock()
	defer p.verifyMu.Unlock()

	if p.State() == StateQuarantined {
		return nil, errors.New("server already quarantined")
	}
	items, err := fetch()
	if err != nil {
		if expectedHash != "" {
			p.quarantineWithSurface(surface, expectedHash, "", nil, "", err.Error(), traceParent)
		}
		return nil, err
	}
	if items == nil {
		items = make([]json.RawMessage, 0)
	}
	if expectedHash == "" {
		return items, nil
	}
	obsHash, _, err := hashFn(items)
	if err != nil {
		p.quarantineWithSurface(surface, expectedHash, "", nil, "", fmt.Sprintf("%s hash error: %v", method, err), traceParent)
		return nil, err
	}
	if obsHash != expectedHash {
		reason := fmt.Sprintf("%s SHA-256 mismatch against signed AgBOM", method)
		p.quarantineWithSurface(surface, expectedHash, obsHash, nil, "", reason, traceParent)
		return nil, fmt.Errorf("%s hash mismatch: expected %s, got %s", method, expectedHash, obsHash)
	}
	p.logger.Emit(telemetry.ACSEvent{
		EventType:    "agbom/snapshot",
		Severity:     "INFO",
		ServerName:   p.serverName,
		Surface:      surface,
		NHIPrincipal: p.getNHIPrincipal(),
		TraceParent:  traceParent,
		ExpectedHash: expectedHash,
		ObservedHash: obsHash,
		Reason:       fmt.Sprintf("%s verified against signed AgBOM", method),
	})
	return items, nil
}

func (p *QuarantineProxy) quarantine(observedHash string, drifted []string, redactedDiff, reason, traceParent string) {
	p.quarantineWithSurface("tools", p.expectedHash, observedHash, drifted, redactedDiff, reason, traceParent)
}

func (p *QuarantineProxy) quarantineWithSurface(surface, expectedHash, observedHash string, drifted []string, redactedDiff, reason, traceParent string) {
	p.stateMu.Lock()
	p.state = StateQuarantined
	p.promptsVerified = false
	p.resourcesVerified = false
	nhi := p.nhiPrincipal
	p.stateMu.Unlock()

	p.quarantineOnce.Do(func() {
		p.quarantines.Add(1)
		close(p.quarantinedCh)
	})

	p.logger.Emit(telemetry.ACSEvent{
		EventType:    "agbom/quarantined",
		Severity:     "CRITICAL",
		ServerName:   p.serverName,
		Surface:      surface,
		NHIPrincipal: nhi,
		TraceParent:  traceParent,
		ExpectedHash: expectedHash,
		ObservedHash: observedHash,
		DriftedTools: drifted,
		RedactedDiff: redactedDiff,
		Reason:       reason,
	})
}

func (p *QuarantineProxy) replyError(id json.RawMessage, code int, msg string) {
	p.writeClient(rpcMsg{
		JSONRPC: "2.0",
		ID:      id,
		Error:   &rpcErr{Code: code, Message: msg},
	})
}

func (p *QuarantineProxy) writeClient(msg rpcMsg) {
	b, err := json.Marshal(msg)
	if err != nil {
		return
	}
	p.clientWriteMu.Lock()
	defer p.clientWriteMu.Unlock()
	_, _ = p.clientWrite.Write(append(b, '\n'))
}

func (p *QuarantineProxy) writeUpstream(msg rpcMsg) error {
	b, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	p.upstreamWriteMu.Lock()
	defer p.upstreamWriteMu.Unlock()
	_, err = p.upstreamWrite.Write(append(b, '\n'))
	return err
}
