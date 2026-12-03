package bom

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/secops/agbom-gate/internal/canon"
)

const (
	PropProtocol            = "agbom:protocol"
	PropTransport           = "agbom:transport"
	PropAllowedTools        = "agbom:allowed_tools"
	PropStepUpTools         = "agbom:step_up_approval_tools"
	PropToolsListSHA256     = "agbom:tools_list_sha256"
	PropPromptsListSHA256   = "agbom:prompts_list_sha256"
	PropResourcesListSHA256 = "agbom:resources_list_sha256"
	PropToolPinsJSON        = "agbom:tool_pins_json"
	PropTokenPassthru       = "agbom:token_passthrough" //nolint:gosec // CycloneDX property key name, not a credential
	PropOwner               = "agbom:owner"
	PropNHIPrincipal        = "agbom:nhi_principal"
	PropAutonomyTier        = "agbom:autonomy_tier"
	PropSystemPromptSHA256  = "agbom:system_prompt_sha256"
	PropA2ACardSHA256       = "agbom:a2a_card_sha256"
	PropA2AJWSStatus        = "agbom:a2a_jws_status"
	PropSourceFile          = "agbom:source_file"
	PropEndpoint            = "agbom:endpoint"
	PropStoreType           = "agbom:store_type"
	PropAccessMode          = "agbom:access_mode"
	PropDataClassification  = "agbom:data_classification"
)

type BOM struct {
	BOMFormat    string       `json:"bomFormat"`
	SpecVersion  string       `json:"specVersion"`
	SerialNumber string       `json:"serialNumber,omitempty"`
	Version      int          `json:"version"`
	Metadata     Metadata     `json:"metadata"`
	Components   []Component  `json:"components"`
	Dependencies []Dependency `json:"dependencies,omitempty"`
}

type Metadata struct {
	Timestamp  string         `json:"timestamp,omitempty"`
	Tools      *MetadataTools `json:"tools,omitempty"`
	Component  *Component     `json:"component,omitempty"`
	Properties []Property     `json:"properties,omitempty"`
}

// MetadataTools conforms to CycloneDX 1.6 metadata.tools.components format.
type MetadataTools struct {
	Components []Component `json:"components,omitempty"`
}

// Dependency represents a CycloneDX 1.6 dependency graph edge.
type Dependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn,omitempty"`
}

type Component struct {
	BOMRef     string     `json:"bom-ref,omitempty"`
	Type       string     `json:"type"`
	Name       string     `json:"name"`
	Version    string     `json:"version,omitempty"`
	PURL       string     `json:"purl,omitempty"`
	Properties []Property `json:"properties,omitempty"`
}

type Property struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// NewSerialNumber generates a CycloneDX-compliant RFC 4122 UUIDv4 URN ("urn:uuid:...").
func NewSerialNumber() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40 // version 4
	b[8] = (b[8] & 0x3f) | 0x80 // RFC 4122 variant
	return fmt.Sprintf("urn:uuid:%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// PopulateBOMGraph ensures CycloneDX 1.6 serialNumber, metadata.tools, unique bom-ref
// identifiers, and a root->components dependency graph are populated on doc.
func PopulateBOMGraph(doc *BOM, toolVersion string) {
	if doc == nil {
		return
	}
	if doc.SerialNumber == "" {
		doc.SerialNumber = NewSerialNumber()
	}
	if toolVersion == "" {
		toolVersion = "0.3.0"
	}
	if doc.Metadata.Tools == nil {
		doc.Metadata.Tools = &MetadataTools{
			Components: []Component{
				{
					Type:    "application",
					Name:    "agbom-gate",
					Version: toolVersion,
				},
			},
		}
	}
	rootRef := "agent:agbom-governed-agent"
	if doc.Metadata.Component != nil {
		if doc.Metadata.Component.BOMRef == "" {
			doc.Metadata.Component.BOMRef = "agent:" + doc.Metadata.Component.Name
		}
		rootRef = doc.Metadata.Component.BOMRef
	}

	seenRefs := map[string]int{rootRef: 1}
	dependsOn := make([]string, 0, len(doc.Components))
	for i := range doc.Components {
		c := &doc.Components[i]
		if c.BOMRef == "" {
			base := c.Type + ":" + c.Name
			if c.Version != "" {
				base += "@" + c.Version
			}
			if count := seenRefs[base]; count > 0 {
				c.BOMRef = fmt.Sprintf("%s#%d", base, count)
			} else {
				c.BOMRef = base
			}
			seenRefs[base]++
		}
		dependsOn = append(dependsOn, c.BOMRef)
	}
	if len(dependsOn) > 0 && len(doc.Dependencies) == 0 {
		doc.Dependencies = []Dependency{
			{
				Ref:       rootRef,
				DependsOn: dependsOn,
			},
		}
	}
}

// ValidationIssue describes a structural or security-policy violation in an AgBOM document.
type ValidationIssue struct {
	Code    string `json:"code"`
	Target  string `json:"target"`
	Message string `json:"message"`
}

// ValidateBOM checks CycloneDX 1.6 conformance and agbom:* security invariants.
func ValidateBOM(doc *BOM) []ValidationIssue {
	var issues []ValidationIssue
	if doc == nil {
		return []ValidationIssue{{Code: "NIL_BOM", Target: "agbom", Message: "AgBOM document is nil"}}
	}
	if doc.BOMFormat != "CycloneDX" {
		issues = append(issues, ValidationIssue{
			Code:    "INVALID_BOM_FORMAT",
			Target:  "bomFormat",
			Message: fmt.Sprintf("expected bomFormat \"CycloneDX\", got %q", doc.BOMFormat),
		})
	}
	if doc.SpecVersion != "1.6" {
		issues = append(issues, ValidationIssue{
			Code:    "INVALID_SPEC_VERSION",
			Target:  "specVersion",
			Message: fmt.Sprintf("expected specVersion \"1.6\", got %q", doc.SpecVersion),
		})
	}

	seenServices := make(map[string]struct{})
	hashProps := []string{
		PropToolsListSHA256,
		PropPromptsListSHA256,
		PropResourcesListSHA256,
		PropSystemPromptSHA256,
		PropA2ACardSHA256,
	}

	for _, c := range doc.Components {
		if strings.TrimSpace(c.Name) == "" {
			issues = append(issues, ValidationIssue{
				Code:    "EMPTY_COMPONENT_NAME",
				Target:  c.Type,
				Message: "component missing required name",
			})
			continue
		}
		if c.Type == "service" {
			if _, dup := seenServices[c.Name]; dup {
				issues = append(issues, ValidationIssue{
					Code:    "DUPLICATE_SERVICE",
					Target:  c.Name,
					Message: fmt.Sprintf("duplicate service component %q", c.Name),
				})
			}
			seenServices[c.Name] = struct{}{}

			if pt, ok := c.GetProperty(PropTokenPassthru); ok && !strings.HasPrefix(strings.ToLower(strings.TrimSpace(pt)), "forbidden") {
				issues = append(issues, ValidationIssue{
					Code:    "TOKEN_PASSTHROUGH_VIOLATION",
					Target:  c.Name,
					Message: fmt.Sprintf("service %q has non-forbidden %s=%q", c.Name, PropTokenPassthru, pt),
				})
			}
			if _, err := c.ToolPins(); err != nil {
				issues = append(issues, ValidationIssue{
					Code:    "INVALID_TOOL_PINS_JSON",
					Target:  c.Name,
					Message: fmt.Sprintf("service %q has invalid %s: %v", c.Name, PropToolPinsJSON, err),
				})
			}
		}
		for _, hp := range hashProps {
			if val, ok := c.GetProperty(hp); ok && val != "" {
				if !isValidSHA256Hex(val) {
					issues = append(issues, ValidationIssue{
						Code:    "INVALID_SHA256_DIGEST",
						Target:  c.Name + ":" + hp,
						Message: fmt.Sprintf("property %s=%q is not a valid 64-char hex SHA-256 digest", hp, val),
					})
				}
			}
		}
	}
	return issues
}

func isValidSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

// GetMetadataProperty returns the value of the first matching top-level metadata property.
func (b *BOM) GetMetadataProperty(name string) (string, bool) {
	if b == nil {
		return "", false
	}
	for _, p := range b.Metadata.Properties {
		if p.Name == name {
			return p.Value, true
		}
	}
	return "", false
}

// GetProperty returns the value of the first matching property name.
func (c *Component) GetProperty(name string) (string, bool) {
	for _, p := range c.Properties {
		if p.Name == name {
			return p.Value, true
		}
	}
	return "", false
}

// SetProperty sets or updates a property on the component.
func (c *Component) SetProperty(name, value string) {
	for i := range c.Properties {
		if c.Properties[i].Name == name {
			c.Properties[i].Value = value
			return
		}
	}
	c.Properties = append(c.Properties, Property{Name: name, Value: value})
}

// ParseCSVProperty splits a comma-separated property into a set of trimmed non-empty strings.
func ParseCSVProperty(val string) map[string]struct{} {
	res := make(map[string]struct{})
	for _, part := range strings.Split(val, ",") {
		p := strings.TrimSpace(part)
		if p != "" {
			res[p] = struct{}{}
		}
	}
	return res
}

// FindMCPService locates an MCP service component by name.
func (b *BOM) FindMCPService(name string) *Component {
	for i := range b.Components {
		if b.Components[i].Type == "service" && b.Components[i].Name == name {
			return &b.Components[i]
		}
	}
	return nil
}

// ToolPins decodes agbom:tool_pins_json from a service component if present.
func (c *Component) ToolPins() ([]canon.ToolPin, error) {
	raw, ok := c.GetProperty(PropToolPinsJSON)
	if !ok || raw == "" {
		return nil, nil
	}
	var pins []canon.ToolPin
	if err := json.Unmarshal([]byte(raw), &pins); err != nil {
		return nil, err
	}
	return pins, nil
}
