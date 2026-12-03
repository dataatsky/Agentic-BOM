package proxy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/secops/agbom-gate/internal/canon"
)

const maxValidationDepth = 64

type patternProp struct {
	re     *regexp.Regexp
	schema *CompiledSchema
}

// CompiledSchema validates MCP tool call params.arguments against a pinned JSON Schema
// (Draft-07 / 2020-12 core subset, including local $defs/$ref) without external dependencies.
type CompiledSchema struct {
	ref                  *CompiledSchema
	types                []string
	properties           map[string]*CompiledSchema
	patternProps         []patternProp
	required             []string
	minProperties        *int
	maxProperties        *int
	hasAdditionalProps   bool
	allowAdditionalProps bool
	additionalPropSchema *CompiledSchema
	enumVals             [][]byte // canonical JCS representations
	hasConst             bool
	constVal             []byte
	minLength            *int
	maxLength            *int
	pattern              *regexp.Regexp
	minimum              *float64
	maximum              *float64
	exclusiveMin         *float64
	exclusiveMax         *float64
	multipleOf           *float64
	items                *CompiledSchema
	prefixItems          []*CompiledSchema
	hasAdditionalItems   bool
	allowAdditionalItems bool
	additionalItemSchema *CompiledSchema
	minItems             *int
	maxItems             *int
	uniqueItems          bool
	anyOf                []*CompiledSchema
	oneOf                []*CompiledSchema
	allOf                []*CompiledSchema
	notSchema            *CompiledSchema
}

type schemaCompiler struct {
	root  any
	cache map[string]*CompiledSchema
}

// CompileInputSchema parses a tool's raw inputSchema JSON into a CompiledSchema.
func CompileInputSchema(raw json.RawMessage) (*CompiledSchema, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, nil
	}
	node, err := canon.DecodeStrictJSON(raw)
	if err != nil {
		return nil, fmt.Errorf("decode inputSchema: %w", err)
	}
	sc := &schemaCompiler{
		root:  node,
		cache: make(map[string]*CompiledSchema),
	}
	return sc.compileNode(node)
}

func (sc *schemaCompiler) compileNode(node any) (*CompiledSchema, error) {
	switch v := node.(type) {
	case bool:
		if v {
			return &CompiledSchema{allowAdditionalProps: true, allowAdditionalItems: true}, nil
		}
		// Boolean schema "false" rejects every value.
		return &CompiledSchema{types: []string{"__never__"}}, nil
	case map[string]any:
		cs := &CompiledSchema{allowAdditionalProps: true, allowAdditionalItems: true}
		if err := sc.populateObject(cs, v); err != nil {
			return nil, err
		}
		return cs, nil
	default:
		return nil, fmt.Errorf("schema must be object or boolean, got %T", node)
	}
}

func (sc *schemaCompiler) resolveLocalRef(ref string) (*CompiledSchema, error) {
	if cached, ok := sc.cache[ref]; ok {
		return cached, nil
	}
	if ref != "#" && !strings.HasPrefix(ref, "#/") {
		return nil, fmt.Errorf("unsupported external or non-pointer $ref %q (only local #/... pointers are permitted)", ref)
	}

	target := sc.root
	if ref != "#" {
		tokens := strings.Split(strings.TrimPrefix(ref, "#/"), "/")
		for _, rawTok := range tokens {
			tok := strings.NewReplacer("~1", "/", "~0", "~").Replace(rawTok)
			switch cur := target.(type) {
			case map[string]any:
				next, ok := cur[tok]
				if !ok {
					return nil, fmt.Errorf("unresolved $ref %q: key %q not found", ref, tok)
				}
				target = next
			case []any:
				idx, err := strconv.Atoi(tok)
				if err != nil || idx < 0 || idx >= len(cur) {
					return nil, fmt.Errorf("unresolved $ref %q: invalid array index %q", ref, tok)
				}
				target = cur[idx]
			default:
				return nil, fmt.Errorf("unresolved $ref %q: cannot traverse %T", ref, target)
			}
		}
	}

	// Pre-register placeholder in cache BEFORE recursing to handle cyclic $ref schemas safely.
	placeholder := &CompiledSchema{allowAdditionalProps: true, allowAdditionalItems: true}
	sc.cache[ref] = placeholder

	switch tv := target.(type) {
	case bool:
		if !tv {
			placeholder.types = []string{"__never__"}
		}
		return placeholder, nil
	case map[string]any:
		if err := sc.populateObject(placeholder, tv); err != nil {
			delete(sc.cache, ref)
			return nil, fmt.Errorf("$ref %q: %w", ref, err)
		}
		return placeholder, nil
	default:
		delete(sc.cache, ref)
		return nil, fmt.Errorf("$ref %q target must be object or boolean, got %T", ref, target)
	}
}

func (sc *schemaCompiler) populateObject(cs *CompiledSchema, obj map[string]any) error {
	if refStr, ok := obj["$ref"].(string); ok && refStr != "" {
		target, err := sc.resolveLocalRef(refStr)
		if err != nil {
			return err
		}
		cs.ref = target
	}

	if t, ok := obj["type"]; ok {
		switch tv := t.(type) {
		case string:
			cs.types = []string{tv}
		case []any:
			for _, elem := range tv {
				if s, ok := elem.(string); ok {
					cs.types = append(cs.types, s)
				}
			}
		}
	}

	if props, ok := obj["properties"].(map[string]any); ok {
		cs.properties = make(map[string]*CompiledSchema, len(props))
		for k, v := range props {
			sub, err := sc.compileNode(v)
			if err != nil {
				return fmt.Errorf("property %q: %w", k, err)
			}
			cs.properties[k] = sub
		}
	}

	if pprops, ok := obj["patternProperties"].(map[string]any); ok {
		pkeys := make([]string, 0, len(pprops))
		for pat := range pprops {
			pkeys = append(pkeys, pat)
		}
		sort.Strings(pkeys)
		for _, pat := range pkeys {
			re, err := regexp.Compile(pat)
			if err != nil {
				return fmt.Errorf("invalid patternProperties regex %q: %w", pat, err)
			}
			sub, err := sc.compileNode(pprops[pat])
			if err != nil {
				return fmt.Errorf("patternProperties %q: %w", pat, err)
			}
			cs.patternProps = append(cs.patternProps, patternProp{re: re, schema: sub})
		}
	}

	if req, ok := obj["required"].([]any); ok {
		for _, elem := range req {
			if s, ok := elem.(string); ok {
				cs.required = append(cs.required, s)
			}
		}
		sort.Strings(cs.required)
	}

	if v, ok := asNonNegInt(obj["minProperties"]); ok {
		cs.minProperties = &v
	}
	if v, ok := asNonNegInt(obj["maxProperties"]); ok {
		cs.maxProperties = &v
	}

	if ap, ok := obj["additionalProperties"]; ok {
		cs.hasAdditionalProps = true
		switch apv := ap.(type) {
		case bool:
			cs.allowAdditionalProps = apv
		case map[string]any:
			sub, err := sc.compileNode(apv)
			if err != nil {
				return fmt.Errorf("additionalProperties: %w", err)
			}
			cs.additionalPropSchema = sub
		}
	}

	if ev, ok := obj["enum"].([]any); ok {
		for _, item := range ev {
			b, err := canonicalValue(item)
			if err != nil {
				return fmt.Errorf("enum value: %w", err)
			}
			cs.enumVals = append(cs.enumVals, b)
		}
	}

	if cv, ok := obj["const"]; ok {
		b, err := canonicalValue(cv)
		if err != nil {
			return fmt.Errorf("const value: %w", err)
		}
		cs.hasConst = true
		cs.constVal = b
	}

	if v, ok := asNonNegInt(obj["minLength"]); ok {
		cs.minLength = &v
	}
	if v, ok := asNonNegInt(obj["maxLength"]); ok {
		cs.maxLength = &v
	}
	if pat, ok := obj["pattern"].(string); ok {
		re, err := regexp.Compile(pat)
		if err != nil {
			return fmt.Errorf("invalid schema regex %q: %w", pat, err)
		}
		cs.pattern = re
	}

	if v, ok := asFloat(obj["minimum"]); ok {
		cs.minimum = &v
	}
	if v, ok := asFloat(obj["maximum"]); ok {
		cs.maximum = &v
	}
	if v, ok := asFloat(obj["exclusiveMinimum"]); ok {
		cs.exclusiveMin = &v
	}
	if v, ok := asFloat(obj["exclusiveMaximum"]); ok {
		cs.exclusiveMax = &v
	}
	if v, ok := asFloat(obj["multipleOf"]); ok && v > 0 {
		cs.multipleOf = &v
	}

	if pi, ok := obj["prefixItems"]; ok {
		list, err := sc.compileList(pi)
		if err != nil {
			return fmt.Errorf("prefixItems: %w", err)
		}
		cs.prefixItems = list
	}
	if items, ok := obj["items"]; ok {
		if arr, isArr := items.([]any); isArr {
			// Draft-07 tuple validation form: items: [schema0, schema1, ...]
			list, err := sc.compileList(arr)
			if err != nil {
				return fmt.Errorf("items: %w", err)
			}
			cs.prefixItems = list
		} else {
			sub, err := sc.compileNode(items)
			if err != nil {
				return fmt.Errorf("items: %w", err)
			}
			cs.items = sub
		}
	}
	if ai, ok := obj["additionalItems"]; ok {
		cs.hasAdditionalItems = true
		switch aiv := ai.(type) {
		case bool:
			cs.allowAdditionalItems = aiv
		case map[string]any:
			sub, err := sc.compileNode(aiv)
			if err != nil {
				return fmt.Errorf("additionalItems: %w", err)
			}
			cs.additionalItemSchema = sub
		}
	}
	if v, ok := asNonNegInt(obj["minItems"]); ok {
		cs.minItems = &v
	}
	if v, ok := asNonNegInt(obj["maxItems"]); ok {
		cs.maxItems = &v
	}
	if u, ok := obj["uniqueItems"].(bool); ok {
		cs.uniqueItems = u
	}

	var err error
	if cs.anyOf, err = sc.compileList(obj["anyOf"]); err != nil {
		return fmt.Errorf("anyOf: %w", err)
	}
	if cs.oneOf, err = sc.compileList(obj["oneOf"]); err != nil {
		return fmt.Errorf("oneOf: %w", err)
	}
	if cs.allOf, err = sc.compileList(obj["allOf"]); err != nil {
		return fmt.Errorf("allOf: %w", err)
	}
	if notRaw, ok := obj["not"]; ok {
		sub, err := sc.compileNode(notRaw)
		if err != nil {
			return fmt.Errorf("not: %w", err)
		}
		cs.notSchema = sub
	}

	return nil
}

func (sc *schemaCompiler) compileList(raw any) ([]*CompiledSchema, error) {
	arr, ok := raw.([]any)
	if !ok {
		return nil, nil
	}
	out := make([]*CompiledSchema, 0, len(arr))
	for i, item := range arr {
		sub, err := sc.compileNode(item)
		if err != nil {
			return nil, fmt.Errorf("[%d]: %w", i, err)
		}
		out = append(out, sub)
	}
	return out, nil
}

func (s *CompiledSchema) allowsNull() bool {
	return s.allowsNullDepth(0)
}

func (s *CompiledSchema) allowsNullDepth(depth int) bool {
	if s == nil || depth > maxValidationDepth {
		return false
	}
	if s.ref != nil && s.ref.allowsNullDepth(depth+1) {
		return true
	}
	for _, t := range s.types {
		if t == "null" {
			return true
		}
	}
	return false
}

func (s *CompiledSchema) impliesObjectType() bool {
	return len(s.required) > 0 || len(s.properties) > 0 || len(s.patternProps) > 0 || s.hasAdditionalProps || s.minProperties != nil || s.maxProperties != nil
}

func (s *CompiledSchema) impliesArrayType() bool {
	return s.items != nil || len(s.prefixItems) > 0 || s.minItems != nil || s.maxItems != nil || s.uniqueItems
}

// ValidateArguments validates a raw JSON params.arguments payload against the compiled schema,
// strictly rejecting duplicate object keys at any nesting level.
// If argsRaw is empty or "null" (when null is not explicitly allowed), it is normalized to {}.
func (s *CompiledSchema) ValidateArguments(argsRaw json.RawMessage) error {
	trimmed := bytes.TrimSpace(argsRaw)
	if len(trimmed) == 0 || (bytes.Equal(trimmed, []byte("null")) && (s == nil || !s.allowsNull())) {
		trimmed = []byte("{}")
	}
	val, err := canon.DecodeStrictJSON(trimmed)
	if err != nil {
		return fmt.Errorf("$.arguments: %w", err)
	}
	if s == nil {
		// Per MCP spec, tools/call params.arguments must be a JSON object when provided.
		if _, isObj := val.(map[string]any); !isObj {
			return fmt.Errorf("$.arguments: expected type object, got %s", actualJSONType(val))
		}
		return nil
	}
	return s.validateValue("$.arguments", val, 0)
}

func (s *CompiledSchema) validateValue(path string, val any, depth int) error {
	if depth > maxValidationDepth {
		return fmt.Errorf("%s: exceeded max schema validation depth (%d)", path, maxValidationDepth)
	}
	if s.ref != nil {
		if err := s.ref.validateValue(path, val, depth+1); err != nil {
			return err
		}
	}

	if len(s.types) > 0 {
		matched := false
		for _, expected := range s.types {
			if matchesJSONType(val, expected) {
				matched = true
				break
			}
		}
		if !matched {
			return fmt.Errorf("%s: expected type %s, got %s", path, strings.Join(s.types, "|"), actualJSONType(val))
		}
	} else {
		// Enforce implied container types when schema omits explicit "type".
		if s.impliesObjectType() && !matchesJSONType(val, "object") {
			return fmt.Errorf("%s: expected type object, got %s", path, actualJSONType(val))
		}
		if s.impliesArrayType() && !matchesJSONType(val, "array") {
			return fmt.Errorf("%s: expected type array, got %s", path, actualJSONType(val))
		}
	}

	if s.hasConst {
		b, err := canonicalValue(val)
		if err != nil || !bytes.Equal(b, s.constVal) {
			return fmt.Errorf("%s: value does not match const constraint", path)
		}
	}

	if len(s.enumVals) > 0 {
		b, err := canonicalValue(val)
		if err != nil {
			return fmt.Errorf("%s: cannot canonicalize value for enum check", path)
		}
		found := false
		for _, allowed := range s.enumVals {
			if bytes.Equal(b, allowed) {
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("%s: value not in allowed enum set", path)
		}
	}

	switch x := val.(type) {
	case string:
		runeLen := utf8.RuneCountInString(x)
		if s.minLength != nil && runeLen < *s.minLength {
			return fmt.Errorf("%s: string length %d < minLength %d", path, runeLen, *s.minLength)
		}
		if s.maxLength != nil && runeLen > *s.maxLength {
			return fmt.Errorf("%s: string length %d > maxLength %d", path, runeLen, *s.maxLength)
		}
		if s.pattern != nil && !s.pattern.MatchString(x) {
			return fmt.Errorf("%s: string does not match required pattern %q", path, s.pattern.String())
		}

	case json.Number:
		f, err := strconv.ParseFloat(x.String(), 64)
		if err != nil {
			return fmt.Errorf("%s: invalid number %q", path, x.String())
		}
		if s.minimum != nil && f < *s.minimum {
			return fmt.Errorf("%s: value %v < minimum %v", path, f, *s.minimum)
		}
		if s.maximum != nil && f > *s.maximum {
			return fmt.Errorf("%s: value %v > maximum %v", path, f, *s.maximum)
		}
		if s.exclusiveMin != nil && f <= *s.exclusiveMin {
			return fmt.Errorf("%s: value %v <= exclusiveMinimum %v", path, f, *s.exclusiveMin)
		}
		if s.exclusiveMax != nil && f >= *s.exclusiveMax {
			return fmt.Errorf("%s: value %v >= exclusiveMaximum %v", path, f, *s.exclusiveMax)
		}
		if s.multipleOf != nil {
			q := f / *s.multipleOf
			if math.IsNaN(q) || math.IsInf(q, 0) || math.Abs(q-math.Round(q)) > 1e-9 {
				return fmt.Errorf("%s: value %v is not a multiple of %v", path, f, *s.multipleOf)
			}
		}

	case []any:
		if s.minItems != nil && len(x) < *s.minItems {
			return fmt.Errorf("%s: array length %d < minItems %d", path, len(x), *s.minItems)
		}
		if s.maxItems != nil && len(x) > *s.maxItems {
			return fmt.Errorf("%s: array length %d > maxItems %d", path, len(x), *s.maxItems)
		}
		if len(s.prefixItems) > 0 {
			for i, elem := range x {
				elemPath := fmt.Sprintf("%s[%d]", path, i)
				if i < len(s.prefixItems) {
					if err := s.prefixItems[i].validateValue(elemPath, elem, depth+1); err != nil {
						return err
					}
					continue
				}
				if s.items != nil {
					if err := s.items.validateValue(elemPath, elem, depth+1); err != nil {
						return err
					}
					continue
				}
				if s.hasAdditionalItems {
					if !s.allowAdditionalItems {
						return fmt.Errorf("%s: additional tuple item not allowed by pinned inputSchema", elemPath)
					}
					if s.additionalItemSchema != nil {
						if err := s.additionalItemSchema.validateValue(elemPath, elem, depth+1); err != nil {
							return err
						}
					}
				}
			}
		} else if s.items != nil {
			for i, elem := range x {
				if err := s.items.validateValue(fmt.Sprintf("%s[%d]", path, i), elem, depth+1); err != nil {
					return err
				}
			}
		}
		if s.uniqueItems {
			seen := make(map[string]struct{}, len(x))
			for i, elem := range x {
				b, err := canonicalValue(elem)
				if err != nil {
					return fmt.Errorf("%s[%d]: canonicalize for uniqueItems: %w", path, i, err)
				}
				k := string(b)
				if _, dup := seen[k]; dup {
					return fmt.Errorf("%s[%d]: duplicate array element violates uniqueItems", path, i)
				}
				seen[k] = struct{}{}
			}
		}

	case map[string]any:
		if s.minProperties != nil && len(x) < *s.minProperties {
			return fmt.Errorf("%s: object property count %d < minProperties %d", path, len(x), *s.minProperties)
		}
		if s.maxProperties != nil && len(x) > *s.maxProperties {
			return fmt.Errorf("%s: object property count %d > maxProperties %d", path, len(x), *s.maxProperties)
		}
		for _, reqKey := range s.required {
			if _, ok := x[reqKey]; !ok {
				return fmt.Errorf("%s: missing required property %q", path, reqKey)
			}
		}
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			v := x[k]
			childPath := path + "." + k
			matched := false
			if propSchema, ok := s.properties[k]; ok {
				matched = true
				if err := propSchema.validateValue(childPath, v, depth+1); err != nil {
					return err
				}
			}
			for _, pp := range s.patternProps {
				if pp.re.MatchString(k) {
					matched = true
					if err := pp.schema.validateValue(childPath, v, depth+1); err != nil {
						return err
					}
				}
			}
			if !matched && s.hasAdditionalProps {
				if !s.allowAdditionalProps {
					return fmt.Errorf("%s: additional property %q not allowed by pinned inputSchema", childPath, k)
				}
				if s.additionalPropSchema != nil {
					if err := s.additionalPropSchema.validateValue(childPath, v, depth+1); err != nil {
						return err
					}
				}
			}
		}
	}

	if len(s.allOf) > 0 {
		for _, sub := range s.allOf {
			if err := sub.validateValue(path, val, depth+1); err != nil {
				return err
			}
		}
	}
	if len(s.anyOf) > 0 {
		matched := false
		for _, sub := range s.anyOf {
			if sub.validateValue(path, val, depth+1) == nil {
				matched = true
				break
			}
		}
		if !matched {
			return fmt.Errorf("%s: value failed all anyOf subschemas", path)
		}
	}
	if len(s.oneOf) > 0 {
		matches := 0
		for _, sub := range s.oneOf {
			if sub.validateValue(path, val, depth+1) == nil {
				matches++
			}
		}
		if matches != 1 {
			return fmt.Errorf("%s: value matched %d oneOf subschemas (expected exactly 1)", path, matches)
		}
	}
	if s.notSchema != nil {
		if s.notSchema.validateValue(path, val, depth+1) == nil {
			return fmt.Errorf("%s: value must not match 'not' subschema", path)
		}
	}

	return nil
}

func matchesJSONType(val any, expected string) bool {
	switch expected {
	case "null":
		return val == nil
	case "boolean":
		_, ok := val.(bool)
		return ok
	case "string":
		_, ok := val.(string)
		return ok
	case "array":
		_, ok := val.([]any)
		return ok
	case "object":
		_, ok := val.(map[string]any)
		return ok
	case "number":
		_, ok := val.(json.Number)
		return ok
	case "integer":
		num, ok := val.(json.Number)
		if !ok {
			return false
		}
		f, err := strconv.ParseFloat(num.String(), 64)
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			return false
		}
		return math.Trunc(f) == f
	default:
		return false
	}
}

func actualJSONType(val any) string {
	switch val.(type) {
	case nil:
		return "null"
	case bool:
		return "boolean"
	case string:
		return "string"
	case []any:
		return "array"
	case map[string]any:
		return "object"
	case json.Number:
		return "number"
	default:
		return fmt.Sprintf("%T", val)
	}
}

func asFloat(v any) (float64, bool) {
	switch x := v.(type) {
	case json.Number:
		f, err := strconv.ParseFloat(x.String(), 64)
		return f, err == nil
	case float64:
		return x, true
	case int:
		return float64(x), true
	default:
		return 0, false
	}
}

func asNonNegInt(v any) (int, bool) {
	f, ok := asFloat(v)
	if !ok || math.IsNaN(f) || math.IsInf(f, 0) || math.Trunc(f) != f || f < 0 || f > 1e15 {
		return 0, false
	}
	return int(f), true
}

func canonicalValue(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return canon.JCS(raw)
}
