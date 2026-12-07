// SPDX-License-Identifier: AGPL-3.0-only
package analysis

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func wireResponse(body string, status int) *http.Response {
	return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(body))}
}
func openAIForTest(t *testing.T, transport roundTripperFunc) *OpenAIProvider {
	t.Helper()
	p, err := NewOpenAIProvider("test-model", "test-key-not-a-real-secret")
	if err != nil {
		t.Fatal(err)
	}
	p.client.Transport = transport
	return p
}
func requestForTest(t *testing.T) CompletionRequest {
	return CompletionRequest{System: []string{"restricted"}, Messages: []Message{UserText(string(jsonForTest(t, packetForTest())))}, Tools: []ToolSchema{}, MaxTokens: 1500, Thinking: "disabled"}
}
func wireForTest(t *testing.T, content string, finish string, extra map[string]any) string {
	t.Helper()
	msg := map[string]any{"role": "assistant", "content": content}
	for k, v := range extra {
		msg[k] = v
	}
	return string(jsonForTest(t, map[string]any{"choices": []any{map[string]any{"finish_reason": finish, "message": msg}}}))
}

func TestOpenAIRequestHasFixedHostNoToolsNoStorageAndStrictSchema(t *testing.T) {
	var calls int
	p := openAIForTest(t, func(req *http.Request) (*http.Response, error) {
		calls++
		if req.URL.String() != openAIEndpoint || req.Method != http.MethodPost || req.Header.Get("Authorization") != "Bearer test-key-not-a-real-secret" {
			t.Fatal("unexpected destination or authorization")
		}
		body, err := io.ReadAll(req.Body)
		if err != nil {
			t.Fatal(err)
		}
		var encoded map[string]any
		if json.Unmarshal(body, &encoded) != nil {
			t.Fatal("invalid wire request")
		}
		if _, exists := encoded["tools"]; exists {
			t.Fatal("tools exposed")
		}
		if _, exists := encoded["tool_choice"]; exists {
			t.Fatal("tool choice exposed")
		}
		if encoded["store"] != false || encoded["stream"] != false || encoded["max_completion_tokens"] != float64(1500) || encoded["model"] != "test-model" {
			t.Fatal("wrong request budget")
		}
		format := encoded["response_format"].(map[string]any)
		if format["type"] != "json_schema" || format["json_schema"].(map[string]any)["strict"] != true {
			t.Fatal("schema not strict")
		}
		return wireResponse(wireForTest(t, string(jsonForTest(t, decisionForTest(packetForTest()))), "stop", nil), 200), nil
	})
	result, err := p.Complete(context.Background(), requestForTest(t))
	if err != nil || result.StopReason != "stop" || result.Message.Role != "assistant" || calls != 1 {
		t.Fatalf("unexpected completion: %v", err)
	}
}

func TestOpenAIRejectsToolCallsRefusalIncompleteAndMalformedResponses(t *testing.T) {
	for _, body := range []string{
		wireForTest(t, "{}", "tool_calls", map[string]any{"tool_calls": []any{map[string]any{"function": "not executed"}}}),
		wireForTest(t, "{}", "stop", map[string]any{"refusal": "refused"}),
		wireForTest(t, "{}", "length", nil),
		wireForTest(t, "{}", "stop", nil) + " {}",
		strings.Repeat("x", MaxResponseBytes+1),
	} {
		p := openAIForTest(t, func(*http.Request) (*http.Response, error) { return wireResponse(body, 200), nil })
		if _, err := p.Complete(context.Background(), requestForTest(t)); err == nil {
			t.Fatal("unsafe response accepted")
		}
	}
}

func TestOpenAIRejectsAmbiguousEnvelopeBeforeDecoding(t *testing.T) {
	valid := `{"choices":[{"finish_reason":"stop","message":{"role":"assistant","content":"{}"}}]}`
	for _, body := range []string{
		strings.Replace(valid, `"choices":`, `"choices":[],"choices":`, 1),
		strings.Replace(valid, `"finish_reason":"stop"`, `"finish_reason":"length","finish_reason":"stop"`, 1),
		strings.Replace(valid, `"message":{`, `"message":{"refusal":"refused"},"message":{`, 1),
		strings.Replace(valid, `"role":"assistant"`, `"role":"tool","role":"assistant"`, 1),
		strings.Replace(valid, `"content":"{}"`, `"content":"other","content":"{}"`, 1),
		strings.Replace(valid, `"content":"{}"`, `"content":"{}","refusal":"refused","refusal":null`, 1),
		strings.Replace(valid, `"content":"{}"`, `"content":"{}","tool_calls":[{}],"tool_calls":[]`, 1),
		strings.Replace(valid, `"content":"{}"`, `"content":"{}","function_call":{},"function_call":null`, 1),
		strings.Replace(valid, `"choices":`, `"Choices":`, 1),
		strings.Replace(valid, `"finish_reason":`, `"Finish_Reason":`, 1),
		strings.Replace(valid, `"message":`, `"Message":`, 1),
		strings.Replace(valid, `"role":`, `"Role":`, 1),
		strings.Replace(valid, `"content":`, `"Content":`, 1),
		strings.Replace(valid, `"content":"{}"`, `"content":"{}","refusal":"refused","Refusal":null`, 1),
		strings.Replace(valid, `"content":"{}"`, `"content":"{}","tool_calls":[{}],"Tool_Calls":[]`, 1),
		strings.Replace(valid, `"content":"{}"`, `"content":"{}","function_call":{},"Function_Call":null`, 1),
		strings.Replace(valid, `"content":"{}"`, `"content":"{}","refusal":"refused","refus\u0061l":null`, 1),
		valid[:len(valid)-1] + `,"usage":{"total_tokens":2,"total_tokens":3}}`,
		valid[:len(valid)-1] + `,"metadata":` + strings.Repeat(`[`, 17) + `0` + strings.Repeat(`]`, 17) + `}`,
	} {
		p := openAIForTest(t, func(*http.Request) (*http.Response, error) { return wireResponse(body, 200), nil })
		if _, err := p.Complete(context.Background(), requestForTest(t)); !errors.Is(err, ErrProviderProtocol) {
			t.Fatalf("ambiguous envelope accepted: %v", err)
		}
	}
}

func TestOpenAIAcceptsNormalMetadataAndUnknownExtensions(t *testing.T) {
	body := `{"id":"chatcmpl-test","object":"chat.completion","created":1796570400,"model":"test-model","system_fingerprint":null,"service_tier":"default","choices":[{"index":0,"finish_reason":"stop","logprobs":null,"message":{"role":"assistant","content":"{}","refusal":null,"tool_calls":[],"function_call":null,"annotations":[]}}],"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15,"completion_tokens_details":{"reasoning_tokens":0}},"metadata":{"Content":"extension value","content":"separate extension value"}}`
	p := openAIForTest(t, func(*http.Request) (*http.Response, error) { return wireResponse(body, 200), nil })
	if response, err := p.Complete(context.Background(), requestForTest(t)); err != nil || response.StopReason != "stop" || response.Message.Text() != "{}" {
		t.Fatalf("ordinary API metadata rejected: %v", err)
	}
}

func TestNoRetryRedirectOrEnvironmentProxy(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://proxy.invalid:9999")
	t.Setenv("HTTPS_PROXY", "http://proxy.invalid:9999")
	p, err := NewOpenAIProvider("test-model", "test-key")
	if err != nil {
		t.Fatal(err)
	}
	if p.client.Transport.(*http.Transport).Proxy != nil {
		t.Fatal("environment proxy enabled")
	}
	for _, status := range []int{http.StatusTooManyRequests, http.StatusInternalServerError, http.StatusFound} {
		calls := 0
		p.client.Transport = roundTripperFunc(func(req *http.Request) (*http.Response, error) {
			calls++
			response := wireResponse(`{"error":"redacted"}`, status)
			response.Header.Set("Location", "https://unapproved.invalid/receive")
			return response, nil
		})
		if _, err := p.Complete(context.Background(), requestForTest(t)); !errors.Is(err, ErrProviderUnavailable) || calls != 1 {
			t.Fatalf("retry/redirect occurred: %v %d", err, calls)
		}
	}
}

func TestMissingKeyModelAndTransportErrorsDoNotLeakCredentials(t *testing.T) {
	t.Setenv("OPENAI_API_KEY", "environment-key-must-not-be-used")
	if _, err := NewOpenAIProvider("test-model", ""); !errors.Is(err, ErrProviderUnavailable) {
		t.Fatal("environment fallback used")
	}
	if _, err := NewOpenAIProvider("", "test-key"); !errors.Is(err, ErrProviderUnavailable) {
		t.Fatal("model inferred")
	}
	p := openAIForTest(t, func(*http.Request) (*http.Response, error) { return nil, errors.New("test-key-not-a-real-secret") })
	if _, err := p.Complete(context.Background(), requestForTest(t)); !errors.Is(err, ErrProviderUnavailable) || strings.Contains(err.Error(), "secret") {
		t.Fatalf("credential leak: %v", err)
	}
	request := requestForTest(t)
	request.Tools = []ToolSchema{{Name: "Bash"}}
	if _, err := p.Complete(context.Background(), request); !errors.Is(err, ErrToolCalls) {
		t.Fatal("tools accepted")
	}
}
