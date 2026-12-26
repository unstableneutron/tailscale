// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux && !ts_omit_tswg

package main

import (
	"os"

	"github.com/tailscale/wireguard-go/tun"
	"golang.org/x/sys/unix"
	"tailscale.com/envknob"
	"tailscale.com/net/tstun"
	"tailscale.com/types/logger"
	"tailscale.com/wgengine/tswg"
)

// useTSWG reports whether to try the experimental tswg kernel data plane
// (https://github.com/tailscale/tailscale/issues/426) instead of a TUN
// device and wireguard-go.
var useTSWG = envknob.RegisterBool("TS_DEBUG_TSWG")

// newTSWGDevice returns the tswg device named name for the kernel data
// plane, or ok=false (after logging why) if tswg isn't wanted or can't be
// used, in which case the caller falls back to a TUN device.
func newTSWGDevice(logf logger.Logf, name string) (_ tun.Device, ok bool) {
	if !useTSWG() {
		return nil, false
	}
	if cause := os.Getenv(tswgFailedEnv); cause != "" {
		logf("tswg: not using the kernel data plane, as it failed: %s", cause)
		return nil, false
	}
	dev, err := tswg.NewTailscaleDevice(name, int(tstun.DefaultTUNMTU()))
	if err != nil {
		logf("tswg: not using the kernel data plane: %v; falling back to TUN", err)
		return nil, false
	}
	logf("tswg: using the kernel data plane on %s", name)
	return dev, true
}

// tswgFailedEnv is the environment variable with which restartWithoutTSWG
// tells the new tailscaled why not to use tswg. Unlike TS_DEBUG_TSWG, a
// config file can't override it.
const tswgFailedEnv = "TS_TSWG_FAILED"

// restartWithoutTSWG deletes the tswg device named name and its ACL, and
// replaces this process with a new tailscaled that uses a TUN device, because
// of cause. It doesn't return. Starting afresh, rather than swapping engines,
// puts tailscaled in a state it's known to handle: that after a crash. The PID
// stays the same, so a supervisor doesn't notice, and the next tailscaled it
// starts tries tswg again.
func restartWithoutTSWG(logf logger.Logf, name string, cause error) {
	logf("tswg: restarting without the kernel data plane: %v", cause)
	removeStaleTSWGDevice(logf, name)
	exe, err := os.Executable()
	if err == nil {
		err = os.Setenv(tswgFailedEnv, cause.Error())
	}
	if err == nil {
		err = unix.Exec(exe, os.Args, os.Environ())
	}
	logf("tswg: restarting: %v", err)
	os.Exit(1)
}

// removeStaleTSWGDevice deletes a tswg device named name, as a previous
// tailscaled in kernel mode may have left behind, so that a TUN device can
// take its name, and then its ACL.
func removeStaleTSWGDevice(logf logger.Logf, name string) {
	deleted, err := tswg.DeleteStaleLink(name)
	if err != nil {
		logf("tswg: %v", err)
		return // keep its ACL
	}
	if deleted {
		logf("tswg: deleted a stale kernel device %s", name)
	}
	if err := tswg.RemoveACL(); err != nil {
		logf("tswg: %v", err)
	}
}
