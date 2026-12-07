// SPDX-License-Identifier: AGPL-3.0-only
package analysis

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"mime"
	"net"
	"net/http"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

const openAIEndpoint = "https://api.openai.com/v1/chat/completions"

var modelPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$`)

type OpenAIProvider struct {
	model, key string
	client     *http.Client
}

func NewOpenAIProvider(model, key string) (*OpenAIProvider, error) {
	if !modelPattern.MatchString(model) || key == "" || len(key) > 1024 || strings.IndexFunc(key, func(r rune) bool { return r <= 32 || r == 127 }) >= 0 {
		return nil, ErrProviderUnavailable
	}
	transport := &http.Transport{
		Proxy:               nil,
		DialContext:         (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: 10 * time.Second,
		IdleConnTimeout: 30 * time.Second, MaxConnsPerHost: 1, MaxIdleConns: 1,
		MaxIdleConnsPerHost: 1, MaxResponseHeaderBytes: 32768, DisableCompression: true,
	}
	return &OpenAIProvider{model: model, key: key, client: &http.Client{
		Transport: transport, Timeout: AnalysisTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

func decisionSchema() map[string]any {
	str := func() map[string]any { return map[string]any{"type": "string"} }
	enum := func(values ...string) map[string]any { return map[string]any{"type": "string", "enum": values} }
	ids := map[string]any{"type": "array", "items": str(), "minItems": 1, "maxItems": MaxEvents}
	finding := map[string]any{
		"type": "object", "additionalProperties": false,
		"required": []string{"evidenceIds", "candidateId", "action", "risk", "reason"},
		"properties": map[string]any{
			"evidenceIds": ids, "candidateId": str(),
			"action": enum("observe", "block_source", "block_destination", "quarantine_host"),
			"risk":   enum("suspected", "high", "critical"), "reason": str(),
		},
	}
	return map[string]any{
		"type": "object", "additionalProperties": false,
		"required": []string{"schemaVersion", "packetId", "packetDigest", "classification", "findings", "summary"},
		"properties": map[string]any{
			"schemaVersion": map[string]any{"type": "integer", "enum": []int{1}},
			"packetId":      str(), "packetDigest": str(),
			"classification": enum("benign", "suspicious", "attack", "insufficient_evidence"),
			"findings":       map[string]any{"type": "array", "items": finding, "maxItems": MaxCandidates},
			"summary":        str(),
		},
	}
}

// The standard decoder accepts duplicate names and case-insensitive matches to
// struct fields. Scan the envelope first so a later member cannot erase a tool
// call, refusal or incomplete finish reason. Unknown API metadata remains valid.
func validateOpenAIEnvelope(data []byte) error {
	if len(data) > MaxResponseBytes || !utf8.Valid(data) {
		return ErrProviderProtocol
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	consumed := map[string][]string{
		"root":    {"choices"},
		"choice":  {"finish_reason", "message"},
		"message": {"role", "content", "refusal", "tool_calls", "function_call"},
	}
	var value func(int, string) error
	value = func(depth int, scope string) error {
		if depth > 16 {
			return ErrProviderProtocol
		}
		token, err := dec.Token()
		if err != nil || (depth == 0 && token != json.Delim('{')) {
			return ErrProviderProtocol
		}
		delimiter, ok := token.(json.Delim)
		if !ok {
			return nil
		}
		switch delimiter {
		case '{':
			seen := make(map[string]bool)
			for dec.More() {
				token, err := dec.Token()
				key, ok := token.(string)
				if err != nil || !ok || seen[key] {
					return ErrProviderProtocol
				}
				seen[key] = true
				for _, name := range consumed[scope] {
					if key != name && strings.EqualFold(key, name) {
						return ErrProviderProtocol
					}
				}
				next := "unknown"
				if scope == "root" && key == "choices" {
					next = "choices"
				} else if scope == "choice" && key == "message" {
					next = "message"
				}
				if err := value(depth+1, next); err != nil {
					return err
				}
			}
			if token, err := dec.Token(); err != nil || token != json.Delim('}') {
				return ErrProviderProtocol
			}
		case '[':
			next := "unknown"
			if scope == "choices" {
				next = "choice"
			}
			for dec.More() {
				if err := value(depth+1, next); err != nil {
					return err
				}
			}
			if token, err := dec.Token(); err != nil || token != json.Delim(']') {
				return ErrProviderProtocol
			}
		default:
			return ErrProviderProtocol
		}
		return nil
	}
	if err := value(0, "root"); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return ErrProviderProtocol
	}
	return nil
}

func (p *OpenAIProvider) Complete(ctx context.Context, request CompletionRequest) (CompletionResponse, error) {
	if p == nil || p.client == nil || p.key == "" || p.model == "" {
		return CompletionResponse{}, ErrProviderUnavailable
	}
	if len(request.Tools) != 0 {
		return CompletionResponse{}, ErrToolCalls
	}
	if request.MaxTokens <= 0 || request.MaxTokens > MaxOutputTokens || len(request.Messages) != 1 || request.Messages[0].Role != "user" {
		return CompletionResponse{}, ErrProviderProtocol
	}
	messages := []map[string]string{{"role": "system", "content": strings.Join(request.System, "\n\n")}, {"role": "user", "content": request.Messages[0].Text()}}
	body, err := json.Marshal(map[string]any{
		"model": p.model, "messages": messages, "stream": false, "store": false,
		"max_completion_tokens": request.MaxTokens,
		"response_format":       map[string]any{"type": "json_schema", "json_schema": map[string]any{"name": "artex_defensive_decision", "strict": true, "schema": decisionSchema()}},
	})
	if err != nil || len(body) > 256*1024 {
		return CompletionResponse{}, ErrProviderProtocol
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, openAIEndpoint, bytes.NewReader(body))
	if err != nil {
		return CompletionResponse{}, ErrProviderUnavailable
	}
	req.Header.Set("Authorization", "Bearer "+p.key)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	response, err := p.client.Do(req)
	if err != nil {
		return CompletionResponse{}, ErrProviderUnavailable
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return CompletionResponse{}, ErrProviderUnavailable
	}
	contentType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || contentType != "application/json" {
		return CompletionResponse{}, ErrProviderProtocol
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, MaxResponseBytes+1))
	if err != nil || validateOpenAIEnvelope(data) != nil {
		return CompletionResponse{}, ErrProviderProtocol
	}
	var wire struct {
		Choices []struct {
			FinishReason string `json:"finish_reason"`
			Message      struct {
				Role         string            `json:"role"`
				Content      *string           `json:"content"`
				Refusal      *string           `json:"refusal"`
				ToolCalls    []json.RawMessage `json:"tool_calls"`
				FunctionCall json.RawMessage   `json:"function_call"`
			} `json:"message"`
		} `json:"choices"`
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	if dec.Decode(&wire) != nil || dec.Decode(new(any)) != io.EOF || len(wire.Choices) != 1 {
		return CompletionResponse{}, ErrProviderProtocol
	}
	choice := wire.Choices[0]
	if len(choice.Message.ToolCalls) != 0 || (len(choice.Message.FunctionCall) != 0 && string(choice.Message.FunctionCall) != "null") {
		return CompletionResponse{}, ErrToolCalls
	}
	if choice.Message.Refusal != nil && *choice.Message.Refusal != "" {
		return CompletionResponse{}, ErrRefusal
	}
	if choice.FinishReason != "stop" {
		return CompletionResponse{}, ErrIncomplete
	}
	if choice.Message.Role != "assistant" || choice.Message.Content == nil {
		return CompletionResponse{}, ErrProviderProtocol
	}
	return CompletionResponse{Message: Message{Role: "assistant", Content: []ContentBlock{{Type: "text", Text: *choice.Message.Content}}}, StopReason: "stop"}, nil
}
