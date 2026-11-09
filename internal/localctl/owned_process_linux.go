//go:build linux

package localctl

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

func probeProcessIdentity(pid int) (*processIdentity, error) {
	root := "/proc/" + strconv.Itoa(pid)
	stat, err := os.ReadFile(root + "/stat")
	if err != nil {
		return nil, err
	}
	end := bytes.LastIndexByte(stat, ')')
	if end < 0 {
		return nil, errUnverifiableProcess
	}
	fields := strings.Fields(string(stat[end+1:]))
	if len(fields) < 20 {
		return nil, errUnverifiableProcess
	}
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return nil, err
	}
	cmd, err := os.ReadFile(root + "/cmdline")
	if err != nil {
		return nil, err
	}
	if len(cmd) == 0 || cmd[len(cmd)-1] != 0 {
		return nil, errUnverifiableProcess
	}
	parts := bytes.Split(cmd[:len(cmd)-1], []byte{0})
	argv := make([]string, len(parts))
	for i, p := range parts {
		argv[i] = string(p)
	}
	f, err := os.Open(root + "/exe")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var ex unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &ex); err != nil {
		return nil, err
	}
	// proc directory UID is reported by unix.Stat independently of the image.
	var proc unix.Stat_t
	if err := unix.Stat(root, &proc); err != nil {
		return nil, err
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return nil, err
	}
	return &processIdentity{Boot: strings.TrimSpace(string(boot)), Start: fields[19], UID: proc.Uid, Device: uint64(ex.Dev), Inode: ex.Ino, SHA256: hex.EncodeToString(h.Sum(nil)), Argv: argv}, nil
}

// A pidfd binds all signals and exit observations to the verified incarnation.
// No numeric-PID fallback is allowed for migration quiescence.
func stopVerifiedPlatform(ctx context.Context, p *Profile, r *pidRecord) error {
	if err := requirePlatformRole(p, r); err != nil {
		return err
	}
	return stopVerifiedProcess(ctx, r)
}

func stopVerifiedProcess(ctx context.Context, r *pidRecord) error {
	if r == nil || r.Identity == nil || r.PID <= 0 {
		return errUnverifiableProcess
	}
	fd, err := unix.PidfdOpen(r.PID, 0)
	if errors.Is(err, unix.ESRCH) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("%w: pidfd open: %v", errUnverifiableProcess, err)
	}
	defer unix.Close(fd)
	actual, err := probeProcessIdentity(r.PID)
	if err != nil {
		return fmt.Errorf("%w: identity read: %v", errUnverifiableProcess, err)
	}
	if !processIdentityMatches(r.Identity, actual) || actual.UID != uint32(os.Getuid()) {
		return fmt.Errorf("%w: process birth, executable or user changed", errUnverifiableProcess)
	}
	if err := unix.PidfdSendSignal(fd, unix.SIGTERM, nil, 0); err != nil && !errors.Is(err, unix.ESRCH) {
		return err
	}
	wait := func(until time.Time) (bool, error) {
		for time.Now().Before(until) {
			if err := ctx.Err(); err != nil {
				return false, err
			}
			fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
			_, err := unix.Poll(fds, 100)
			if errors.Is(err, unix.EINTR) {
				continue
			}
			if err != nil {
				return false, err
			}
			if fds[0].Revents&(unix.POLLERR|unix.POLLNVAL) != 0 {
				return false, errUnverifiableProcess
			}
			if fds[0].Revents&unix.POLLIN != 0 {
				return true, nil
			}
		}
		return false, nil
	}
	gone, err := wait(time.Now().Add(15 * time.Second))
	if err != nil || gone {
		return err
	}
	if err := unix.PidfdSendSignal(fd, unix.SIGKILL, nil, 0); err != nil && !errors.Is(err, unix.ESRCH) {
		return err
	}
	gone, err = wait(time.Now().Add(5 * time.Second))
	if err != nil {
		return err
	}
	if !gone {
		return errors.New("owned platform exit remains unconfirmed; migration refused")
	}
	return nil
}
