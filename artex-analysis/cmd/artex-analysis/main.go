// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	analysis "github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis"
)

type fixtureProvider struct{ content string }

func (f fixtureProvider) Complete(context.Context, analysis.CompletionRequest) (analysis.CompletionResponse, error) {
	return analysis.CompletionResponse{Message: analysis.Message{Role: "assistant", Content: []analysis.ContentBlock{{Type: "text", Text: f.content}}}, StopReason: "stop"}, nil
}

func fail(code string) {
	_ = json.NewEncoder(os.Stdout).Encode(map[string]string{"error": code})
	os.Exit(1)
}

func main() {
	flags := flag.NewFlagSet("artex-analysis", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	fixture := flags.String("fixture-response", "", "Explicit offline response fixture")
	openai := flags.Bool("openai", false, "Explicitly allow a request to the fixed OpenAI endpoint")
	if flags.Parse(os.Args[1:]) != nil || flags.NArg() != 0 || ((*fixture != "") == *openai) {
		fail("provider_unavailable")
	}
	input, err := io.ReadAll(io.LimitReader(os.Stdin, analysis.MaxPacketBytes+1))
	if err != nil || len(input) > analysis.MaxPacketBytes {
		fail("invalid_packet")
	}
	packet, err := analysis.DecodePacket(input, time.Now())
	if err != nil {
		fail(err.Error())
	}
	var provider analysis.Completer
	if *fixture != "" {
		file, err := os.Open(*fixture)
		if err != nil {
			fail("fixture_unavailable")
		}
		data, readErr := io.ReadAll(io.LimitReader(file, analysis.MaxResponseBytes+1))
		_ = file.Close()
		if readErr != nil || len(data) > analysis.MaxResponseBytes {
			fail("invalid_decision")
		}
		provider = fixtureProvider{content: string(data)}
	} else {
		provider, err = analysis.NewOpenAIProvider(os.Getenv("ARTEX_LLM_MODEL"), os.Getenv("OPENAI_API_KEY"))
		if err != nil {
			fail("provider_unavailable")
		}
	}
	decision, err := analysis.NewAnalyzer(provider).Analyze(context.Background(), packet)
	if err != nil {
		fail(err.Error())
	}
	if err := json.NewEncoder(os.Stdout).Encode(decision); err != nil {
		fmt.Fprintln(os.Stderr, "output_unavailable")
		os.Exit(1)
	}
}
