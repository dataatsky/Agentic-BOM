package proxy

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/secops/agbom-gate/internal/canon"
)

// WebhookOptions configures authentication and transport for the HITL step-up approval webhook.
type WebhookOptions struct {
	Client      *http.Client
	BearerToken string // Optional Authorization: Bearer token
	HMACSecret  string // Optional HMAC-SHA256 secret attached as X-AgBOM-Signature-256: sha256=<hex>
}

// ApprovalRequest is sent to an external HITL step-up approval hook when a tool listed
// in agbom:step_up_approval_tools is invoked.
type ApprovalRequest struct {
	ServerName   string          `json:"server_name"`
	ToolName     string          `json:"tool_name"`
	Arguments    json.RawMessage `json:"arguments,omitempty"`
	NHIPrincipal string          `json:"nhi_principal,omitempty"`
	TraceParent  string          `json:"traceparent,omitempty"`
}

// ApprovalResponse is returned by an external HITL step-up approval hook.
type ApprovalResponse struct {
	Approved bool   `json:"approved"`
	Approver string `json:"approver,omitempty"`
	Reason   string `json:"reason,omitempty"`
}

// ApprovalHook decides whether a step-up-gated tool call is approved by a human/policy engine.
type ApprovalHook func(ctx context.Context, req ApprovalRequest) (ApprovalResponse, error)

// NewWebhookApprovalHook creates a fail-closed HTTP POST approval callback hook.
// Any transport error, non-2xx status, invalid JSON, or approved=false denies execution.
func NewWebhookApprovalHook(webhookURL string, client *http.Client) ApprovalHook {
	return NewWebhookApprovalHookWithOptions(webhookURL, WebhookOptions{Client: client})
}

// NewWebhookApprovalHookWithOptions creates a fail-closed HTTP POST approval callback hook
// with optional Bearer token authentication, HMAC-SHA256 payload signing, and custom TLS client.
func NewWebhookApprovalHookWithOptions(webhookURL string, opts WebhookOptions) ApprovalHook {
	client := opts.Client
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	return func(ctx context.Context, req ApprovalRequest) (ApprovalResponse, error) {
		body, err := json.Marshal(req)
		if err != nil {
			return ApprovalResponse{}, err
		}
		reqCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		httpReq, err := http.NewRequestWithContext(reqCtx, http.MethodPost, webhookURL, bytes.NewReader(body))
		if err != nil {
			return ApprovalResponse{}, err
		}
		httpReq.Header.Set("Content-Type", "application/json")
		if req.TraceParent != "" {
			httpReq.Header.Set("traceparent", req.TraceParent)
		}
		if tok := strings.TrimSpace(opts.BearerToken); tok != "" {
			httpReq.Header.Set("Authorization", "Bearer "+tok)
		}
		if opts.HMACSecret != "" {
			mac := hmac.New(sha256.New, []byte(opts.HMACSecret))
			_, _ = mac.Write(body)
			httpReq.Header.Set("X-AgBOM-Signature-256", "sha256="+hex.EncodeToString(mac.Sum(nil)))
		}
		resp, err := client.Do(httpReq)
		if err != nil {
			return ApprovalResponse{}, fmt.Errorf("approval webhook request failed: %w", err)
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return ApprovalResponse{}, fmt.Errorf("approval webhook returned HTTP %d", resp.StatusCode)
		}
		raw, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
		if err != nil {
			return ApprovalResponse{}, fmt.Errorf("read approval webhook response: %w", err)
		}
		var out ApprovalResponse
		if err := json.Unmarshal(raw, &out); err != nil {
			return ApprovalResponse{}, fmt.Errorf("decode approval webhook response: %w", err)
		}
		return out, nil
	}
}

var (
	reBearerSecret = regexp.MustCompile(`(?i)bearer\s+[A-Za-z0-9._~+/=-]{8,}`)
	reJWTToken     = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`)
	reAPIKeySecret = regexp.MustCompile(`\b(?:sk-|ghp_|gho_|xoxb-|AKIA)[A-Za-z0-9_-]{8,}\b`)
	rePEMBlock     = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`)
	reKVSecret     = regexp.MustCompile(`(?i)\b(password|passwd|secret|api[_-]?key|access[_-]?token|private[_-]?key)\s*[:=]\s*[^\s"',;]{4,}`)
	reEmailAddress = regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`)
)

// redactText strips common secret/PII patterns and control characters before emitting DFIR snippets.
func redactText(s string, maxRunes int) string {
	cleaned := strings.NewReplacer("\r", " ", "\n", " ", "\t", " ").Replace(s)
	cleaned = rePEMBlock.ReplaceAllString(cleaned, "[REDACTED_PEM]")
	cleaned = reJWTToken.ReplaceAllString(cleaned, "[REDACTED_JWT]")
	cleaned = reBearerSecret.ReplaceAllString(cleaned, "Bearer [REDACTED]")
	cleaned = reAPIKeySecret.ReplaceAllString(cleaned, "[REDACTED_KEY]")
	cleaned = reKVSecret.ReplaceAllString(cleaned, "$1=[REDACTED]")
	cleaned = reEmailAddress.ReplaceAllString(cleaned, "[REDACTED_EMAIL]")
	cleaned = strings.TrimSpace(cleaned)
	runes := []rune(cleaned)
	if maxRunes > 0 && len(runes) > maxRunes {
		return string(runes[:maxRunes]) + "..."
	}
	return cleaned
}

// buildRedactedDriftSummary produces a compact, redacted DFIR summary of drifted tools
// including any static lint codes detected on the mutated definitions.
func buildRedactedDriftSummary(allTools []json.RawMessage, drifted []string) string {
	if len(drifted) == 0 {
		return ""
	}
	driftSet := make(map[string]struct{}, len(drifted))
	for _, d := range drifted {
		driftSet[d] = struct{}{}
	}
	byName := make(map[string]json.RawMessage, len(allTools))
	for _, raw := range allTools {
		var meta struct {
			Name string `json:"name"`
		}
		if json.Unmarshal(raw, &meta) == nil && meta.Name != "" {
			byName[meta.Name] = raw
		}
	}

	var parts []string
	for _, name := range drifted {
		if _, ok := driftSet[name]; !ok {
			continue
		}
		raw, exists := byName[name]
		if !exists {
			parts = append(parts, fmt.Sprintf("%s: <removed from tools/list>", name))
			continue
		}
		var detail struct {
			Description string `json:"description"`
		}
		_ = json.Unmarshal(raw, &detail)
		findings, _ := canon.LintTool(raw)
		codeSet := map[string]struct{}{}
		var codes []string
		for _, f := range findings {
			if _, seen := codeSet[f.Code]; !seen {
				codeSet[f.Code] = struct{}{}
				codes = append(codes, f.Code)
			}
		}
		snippet := redactText(detail.Description, 160)
		if len(codes) > 0 {
			parts = append(parts, fmt.Sprintf("%s [%s]: %q", name, strings.Join(codes, ","), snippet))
		} else {
			parts = append(parts, fmt.Sprintf("%s: %q", name, snippet))
		}
	}
	return strings.Join(parts, "; ")
}
