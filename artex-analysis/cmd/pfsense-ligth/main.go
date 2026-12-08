// SPDX-License-Identifier: AGPL-3.0-only
// Native, unprivileged batch prototype. No pf adapter or network listener.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"

	analysis "github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/eve"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/ledger"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/localinput"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/policy"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/safejson"
)

type fixtureProvider struct{ response string }

func (f fixtureProvider) Complete(context.Context, analysis.CompletionRequest) (analysis.CompletionResponse, error) {
	return analysis.CompletionResponse{Message: analysis.Message{Role: "assistant", Content: []analysis.ContentBlock{{Type: "text", Text: f.response}}}, StopReason: "stop"}, nil
}

type envelope struct {
	ReceivedAt string          `json:"receivedAt"`
	Channel    eve.Channel     `json:"channel"`
	Record     json.RawMessage `json:"record"`
}

func readConfig(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.New("config_unavailable")
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("invalid_config_file")
	}
	data, err := io.ReadAll(io.LimitReader(f, 65537))
	if err != nil || len(data) > 65536 {
		return nil, errors.New("config_too_large")
	}
	return data, nil
}
func run(args []string, in io.Reader, out io.Writer) error {
	return runWithLoader(args, in, out, localinput.Load)
}

// The loader has no path argument: local mode always uses the fixed, checked
// host configuration and its captured bytes, never caller-selected files.
func runWithLoader(args []string, in io.Reader, out io.Writer, load func() (localinput.Snapshot, error)) error {
	flags := flag.NewFlagSet("pfsense-ligth", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	configPath := flags.String("config", "config/lab.json", "Simulation policy file")
	sourcePath := flags.String("source-config", "config/suricata-lab.json", "Reviewed EVE rules")
	inputPath := flags.String("input", "-", "Local JSONL file or stdin")
	collector := flags.String("collector", "", "Host-supplied collector ID")
	boot := flags.String("sensor-boot", "", "Host-supplied sensor boot ID")
	iface := flags.String("interface", "", "Host-supplied interface ID")
	lab := flags.Bool("lab-envelopes", false, "Explicit synthetic envelopes with LAB identities")
	retime := flags.Bool("lab-retime", false, "Explicitly retime synthetic LAB observations")
	local := flags.Bool("local-source", false, "Use the fixed, verified local UNIX source configuration")
	backend := flags.String("analysis", "none", "none, fixture or explicit openai")
	compact := flags.Bool("compact", false, "Emit only the final simulation summary")
	if flags.Parse(args) != nil || flags.NArg() != 0 || (*retime && !*lab) || (*backend != "none" && *backend != "fixture" && *backend != "openai") {
		return errors.New("invalid_arguments")
	}
	if *local {
		conflict := *backend == "fixture"
		flags.Visit(func(f *flag.Flag) {
			switch f.Name {
			case "config", "source-config", "input", "collector", "sensor-boot", "interface", "lab-envelopes", "lab-retime":
				conflict = true
			}
		})
		if conflict {
			return errors.New("invalid_arguments")
		}
	}
	if !*local && !*lab && (*collector == "" || *boot == "" || *iface == "") {
		return errors.New("collector_context_required")
	}
	var cfgData, sourceData []byte
	var trustedChannel eve.Channel
	provenance := localinput.Provenance{Kind: "raw_channel_unverified"}
	if *lab {
		provenance.Kind = "lab_envelope_unverified"
	}
	if *local {
		snapshot, err := load()
		if err != nil {
			return err
		}
		if !localSnapshotValid(snapshot) {
			return errors.New("invalid_local_snapshot")
		}
		cfgData, sourceData = snapshot.PolicyJSON, snapshot.RulesJSON
		in = bytes.NewReader(snapshot.EVEJSONL)
		trustedChannel = snapshot.Channel
		provenance = snapshot.Provenance
	} else {
		var err error
		cfgData, err = readConfig(*configPath)
		if err != nil {
			return err
		}
	}
	cfg, err := policy.ParseConfig(cfgData)
	if err != nil {
		return errors.New("invalid_policy_config")
	}
	engine, err := policy.New(cfg)
	if err != nil {
		return errors.New("invalid_policy_config")
	}
	if !*local {
		sourceData, err = readConfig(*sourcePath)
		if err != nil {
			return err
		}
	}
	sourceCfg, err := eve.ParseConfig(sourceData)
	if err != nil {
		return errors.New("invalid_source_config")
	}
	if *local && !localChannelAuthorized(trustedChannel, cfg, sourceCfg) {
		return errors.New("local_channel_not_authorized")
	}
	normalizer, err := eve.New(sourceCfg)
	if err != nil {
		return errors.New("invalid_source_config")
	}
	sum := sha256.Sum256(sourceData)
	book, err := ledger.New(engine, "eve-"+hex.EncodeToString(sum[:]))
	if err != nil {
		return errors.New("ledger_unavailable")
	}
	if !*local && *inputPath != "-" {
		f, err := os.Open(*inputPath)
		if err != nil {
			return errors.New("input_unavailable")
		}
		defer f.Close()
		info, err := f.Stat()
		if err != nil || !info.Mode().IsRegular() {
			return errors.New("invalid_input_file")
		}
		in = f
	}
	encoder := json.NewEncoder(out)
	emit := func(v any) error {
		if *compact {
			return nil
		}
		return encoder.Encode(v)
	}
	if err := emit(map[string]any{"type": "mode", "applicationStatus": "simulation_only", "runtime": "native_go", "collectorAuthenticationImplemented": false, "localSource": *local, "provenance": provenance, "labEnvelopeIdentity": *lab, "syntheticRetiming": *retime, "analysisBackend": *backend}); err != nil {
		return err
	}
	limited := &io.LimitedReader{R: in, N: 8*1024*1024 + 1}
	scan := bufio.NewScanner(limited)
	scan.Buffer(make([]byte, 4096), 65537)
	unknown := map[string]bool{}
	analysisStatus := "disabled"
	rejected := 0
	records, total := 0, 0
	for scan.Scan() {
		if limited.N == 0 {
			return errors.New("input_limit_reached")
		}
		line := append([]byte(nil), scan.Bytes()...)
		total += len(line) + 1
		if total > 8*1024*1024 {
			return errors.New("input_limit_reached")
		}
		if len(strings.TrimSpace(string(line))) == 0 {
			continue
		}
		records++
		if records > 4096 {
			return errors.New("record_limit_reached")
		}
		channel := eve.Channel{CollectorID: *collector, SensorBootID: *boot, InterfaceID: *iface}
		if *local {
			channel = trustedChannel
		}
		record := line
		if *lab {
			var wrapped envelope
			if safejson.Decode(line, &wrapped, 65536, false) != nil {
				return errors.New("invalid_lab_envelope")
			}
			channel = wrapped.Channel
			record = wrapped.Record
		}
		if *retime {
			if safejson.Validate(record, 32768) != nil {
				return errors.New("invalid_eve_record")
			}
			var obj map[string]json.RawMessage
			if json.Unmarshal(record, &obj) != nil || obj == nil {
				return errors.New("invalid_eve_record")
			}
			obj["timestamp"], _ = json.Marshal(time.Now().UTC().Format(time.RFC3339Nano))
			record, err = json.Marshal(obj)
			if err != nil {
				return errors.New("invalid_eve_record")
			}
		}
		normalized := normalizer.Normalize(record, channel)
		if normalized.Status == "rejected" {
			rejected++
			if err := emit(map[string]any{"type": "observation_rejected", "reason": normalized.Reason}); err != nil {
				return err
			}
			continue
		}
		stored, err := book.Record(normalized, channel, time.Now().UTC())
		if err != nil {
			rejected++
			if err := emit(map[string]any{"type": "record_rejected", "reason": err.Error()}); err != nil {
				return err
			}
			continue
		}
		if stored.Status == "recorded" && normalized.PolicyEvent == nil && len(normalized.AnalysisCandidates) > 0 && normalized.Evidence != nil {
			unknown[normalized.Evidence.EvidenceID] = true
		}
		if err := emit(map[string]any{"type": "observation", "normalization": normalized.Status, "record": stored}); err != nil {
			return err
		}
	}
	if scan.Err() != nil {
		return errors.New("invalid_or_oversized_jsonl")
	}
	if limited.N == 0 {
		return errors.New("input_limit_reached")
	}
	if *backend != "none" {
		analysisStatus = "unavailable"
		packet, err := book.CreatePacket(time.Now().UTC())
		if err != nil {
			if err := emit(map[string]any{"type": "analysis_unavailable", "reason": err.Error()}); err != nil {
				return err
			}
		} else {
			if err := emit(map[string]any{"type": "analysis_packet", "packet": packet}); err != nil {
				return err
			}
			var provider analysis.Completer
			if *backend == "fixture" {
				findings := []analysis.Finding{}
				for _, candidate := range packet.Candidates {
					wanted := false
					for _, id := range candidate.EvidenceIDs {
						wanted = wanted || unknown[id]
					}
					if wanted {
						findings = append(findings, analysis.Finding{EvidenceIDs: append([]string(nil), candidate.EvidenceIDs...), CandidateID: candidate.ID, Action: candidate.Action, Risk: candidate.AllowedRisks[0], Reason: "Synthetic fixture; no model call."})
					}
				}
				d := analysis.Decision{SchemaVersion: 1, PacketID: packet.PacketID, PacketDigest: packet.Digest, Classification: "suspicious", Findings: findings, Summary: "Offline synthetic native pipeline exercise; not an AI-generated judgment."}
				payload, _ := json.Marshal(d)
				provider = fixtureProvider{string(payload)}
			} else {
				provider, err = analysis.NewOpenAIProvider(os.Getenv("ARTEX_LLM_MODEL"), os.Getenv("OPENAI_API_KEY"))
			}
			if err == nil {
				decision, callErr := analysis.NewAnalyzer(provider).Analyze(context.Background(), packet)
				if callErr != nil {
					err = callErr
				} else {
					payload, marshalErr := json.Marshal(decision)
					if marshalErr != nil {
						return errors.New("analysis_output_unavailable")
					}
					applied := book.ApplyDecision(payload, time.Now().UTC())
					analysisStatus = applied.Status
					if err := emit(map[string]any{"type": "analysis_result", "result": applied}); err != nil {
						return err
					}
				}
			}
			if err != nil {
				if err := emit(map[string]any{"type": "analysis_unavailable", "reason": "provider_unavailable", "localPolicyUnchanged": true}); err != nil {
					return err
				}
			}
		}
	}
	snapshot, err := engine.Snapshot(time.Now().UTC())
	if err != nil {
		return errors.New("snapshot_unavailable")
	}
	if *compact {
		return encoder.Encode(map[string]any{"type": "summary", "applicationStatus": "simulation_only", "runtime": runtime.GOOS + "/" + runtime.GOARCH, "effectiveUid": os.Geteuid(), "collectorAuthenticationImplemented": false, "localSource": *local, "provenance": provenance, "labEnvelopeIdentity": *lab, "syntheticRetiming": *retime, "records": records, "rejected": rejected, "analysisBackend": *backend, "analysisStatus": analysisStatus, "activeBlocks": len(snapshot.ActiveBlocks)})
	}
	return emit(map[string]any{"type": "snapshot", "policy": snapshot})
}

var (
	localIdentifier        = regexp.MustCompile(`^[a-zA-Z0-9_.:-]{1,128}$`)
	localSessionIdentifier = regexp.MustCompile(`^session-[0-9a-f]{32}$`)
)

func localSnapshotValid(snapshot localinput.Snapshot) bool {
	p := snapshot.Provenance
	return snapshot.Config.SchemaVersion == 1 &&
		(snapshot.Config.Purpose == "synthetic_lab" || snapshot.Config.Purpose == "sensor") &&
		p.Kind == "local_unix_mode_snapshot" && p.Verified && !p.SensorBootAuthenticated &&
		p.Purpose == snapshot.Config.Purpose && localSessionIdentifier.MatchString(p.SessionID) &&
		p.SessionID == snapshot.Channel.SensorBootID &&
		snapshot.Config.CollectorID == snapshot.Channel.CollectorID && snapshot.Config.InterfaceID == snapshot.Channel.InterfaceID
}

func localChannelAuthorized(channel eve.Channel, cfg policy.Config, source eve.Config) bool {
	if !localIdentifier.MatchString(channel.CollectorID) || !localIdentifier.MatchString(channel.SensorBootID) || !localIdentifier.MatchString(channel.InterfaceID) {
		return false
	}
	if _, ok := cfg.Collectors[channel.CollectorID]; !ok {
		return false
	}
	collector, ok := source.Collectors[channel.CollectorID]
	if !ok || !slices.Contains(collector.Interfaces, channel.InterfaceID) {
		return false
	}
	// Preserve the same selected interface role across normalization and policy.
	return (slices.Contains(source.WANInterfaces, channel.InterfaceID) && slices.Contains(cfg.WANInterfaces, channel.InterfaceID)) ||
		(slices.Contains(source.InternalInterfaces, channel.InterfaceID) && slices.Contains(cfg.InternalInterfaces, channel.InterfaceID))
}

func main() {
	if err := run(os.Args[1:], os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, `{"status":"failed","applicationStatus":"simulation_only"}`)
		os.Exit(1)
	}
}
