//go:build freebsd && amd64

// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"time"

	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/noc"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/noclocal"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/safejson"
)

func rpc(command noc.Command, write bool) (noclocal.Response, error) {
	c, err := net.DialTimeout("unix", noclocal.SocketPath, time.Second)
	if err != nil {
		return noclocal.Response{}, errors.New("noc_rpc_connect")
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	request := map[string]any{"schemaVersion": 1, "actor": map[string]any{"name": "lab-operator", "canRead": true, "canWrite": write}, "payload": command}
	if json.NewEncoder(c).Encode(request) != nil {
		return noclocal.Response{}, errors.New("noc_rpc_write")
	}
	data, err := bufio.NewReader(io.LimitReader(c, noclocal.MaxResponse+2)).ReadBytes('\n')
	var response noclocal.Response
	if err != nil || safejson.Decode(data, &response, noclocal.MaxResponse, false) != nil {
		return response, errors.New("noc_rpc_response")
	}
	return response, nil
}

func readNOC() (noc.Snapshot, error) {
	r, err := rpc(noc.Command{Action: "snapshot"}, true)
	if err != nil || !r.OK || r.Snapshot == nil || !r.Snapshot.Healthy || len(r.Snapshot.Blocks) != 2 {
		return noc.Snapshot{}, errors.Join(errors.New("noc_snapshot_not_confirmed"), err)
	}
	return *r.Snapshot, nil
}

func (s *nocLab) packets(allowed bool) error {
	if err := s.network.Probe(9, false, allowed); err != nil {
		return fmt.Errorf("noc_source_probe: %w", err)
	}
	if err := s.network.Probe(10, true, allowed); err != nil {
		return fmt.Errorf("noc_upload_probe: %w", err)
	}
	if err := s.network.Probe(10, false, true); err != nil {
		return fmt.Errorf("noc_control_probe: %w", err)
	}
	return nil
}

func mutateAll(action string) error {
	snapshot, err := readNOC()
	if err != nil {
		return err
	}
	for _, block := range snapshot.Blocks {
		command := noc.Command{Action: action, BlockID: block.ID, ExpectedRevision: block.Revision, Reason: "Verificacao sintetica autorizada", RequestID: fmt.Sprintf("lab-%s-%d-%d", action, block.Revision, time.Now().UnixNano())}
		if action == "release_temporary" {
			command.Minutes = 15
		}
		if action == "remove_exception" {
			for _, e := range snapshot.Exceptions {
				if e.BlockID == block.ID {
					command.ExceptionID = e.ID
				}
			}
		}
		r, err := rpc(command, true)
		if err != nil || !r.OK {
			return errors.Join(fmt.Errorf("noc_mutation_%s_%s", action, r.Error), err)
		}
	}
	return nil
}

func (s *nocLab) selftest(ctx context.Context) (err error) {
	stage := "initial_snapshot"
	step := func(name string) {
		stage = name
		if s.nativeMode {
			fmt.Println("NOC_STAGE", name)
		}
	}
	defer func() {
		if err != nil {
			err = fmt.Errorf("noc_stage_%s: %w", stage, err)
		}
	}()
	if _, err := readNOC(); err != nil {
		return err
	}
	step("initial_block_packets")
	if err := s.packets(false); err != nil {
		return err
	}
	snapshot, _ := readNOC()
	b := snapshot.Blocks[0]
	command := noc.Command{Action: "release_temporary", BlockID: b.ID, ExpectedRevision: b.Revision, Minutes: 15, Reason: "Leitor nao pode liberar", RequestID: "readonly-denied"}
	if r, err := rpc(command, false); err != nil || r.OK || r.Error != "forbidden" {
		return errors.Join(errors.New("noc_readonly_not_enforced"), err)
	}
	step("temporary_release")
	if err := mutateAll("release_temporary"); err != nil {
		return err
	}
	if err := s.packets(true); err != nil {
		return err
	}
	if r, err := rpc(command, true); err != nil || r.OK || r.Error != "stale_revision" {
		return errors.Join(errors.New("noc_stale_not_enforced"), err)
	}
	step("fresh_evidence_reblock")
	if err := s.observe(time.Hour); err != nil {
		return err
	}
	if err := s.packets(false); err != nil {
		return err
	}
	step("scoped_exception")
	if err := mutateAll("add_exception"); err != nil {
		return err
	}
	if err := s.observe(time.Hour); err != nil {
		return err
	}
	if err := s.packets(true); err != nil {
		return err
	}
	step("controller_reload")
	if err := s.stop(); err != nil {
		return err
	}
	if err := s.load(); err != nil {
		return err
	}
	if err := s.start(ctx); err != nil {
		return err
	}
	if err := s.packets(true); err != nil {
		return err
	}
	step("exception_removal")
	if err := mutateAll("remove_exception"); err != nil {
		return err
	}
	if err := s.packets(false); err != nil {
		return err
	}
	step("expiry")
	ttl := 3 * time.Second
	if s.nativeMode {
		ttl = 6 * time.Second
	}
	if err := s.observe(ttl); err != nil {
		return err
	}
	time.Sleep(ttl + 200*time.Millisecond)
	if _, err := readNOC(); err != nil {
		return err
	}
	if err := s.packets(true); err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(map[string]any{"status": "passed", "mode": "synthetic_lab", "rootPeerRPC": true, "readOnlyDenied": true, "staleDenied": true, "temporaryRelease": true, "freshEvidenceReblocks": true, "exceptionsScoped": true, "controllerReloadFromDisk": true, "exceptionRemovalReblocks": true, "ttlRestores": true, "actualSourceAndUploadPackets": true, "controlUnaffected": true, "nativeWebAuthentication": false, "processCrashRecovery": false})
}
