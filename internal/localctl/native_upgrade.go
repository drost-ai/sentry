package localctl

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

func (p *Profile) inspectNativeCatalog() (upgradeInspection, error) {
	binary, err := p.startPlatformArtifact()
	if err != nil {
		return upgradeInspection{}, err
	}
	return p.inspectNativeCatalogFrom(binary)
}
func (p *Profile) inspectNativeCatalogFrom(binary string) (upgradeInspection, error) {
	pg := p.postgres()
	var r upgradeInspection
	cmd := exec.Command(binary, "inspect-catalog", "-config", filepath.Join(p.Layout().Config, "platform.json"), "-owner-dsn-file", p.Resolve(pg.OwnerDSNFile), "-runtime-role", pg.RuntimeRole)
	b, err := cmd.CombinedOutput()
	if err != nil {
		return r, fmt.Errorf("read-only catalog inspection failed: %w: %s", err, strings.TrimSpace(string(b)))
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return r, fmt.Errorf("invalid read-only catalog inspection: %w", err)
	}
	return r, nil
}

func (p *Profile) nativeUpgradeDriver(out io.Writer, binary string) (upgradeDriver, error) {
	pg := p.postgres()
	candidate, err := fileDigest(binary)
	if err != nil {
		return upgradeDriver{}, err
	}
	config, err := fileDigest(filepath.Join(p.Layout().Config, "platform.json"))
	if err != nil {
		return upgradeDriver{}, err
	}
	owner, err := fileDigest(p.Resolve(pg.OwnerDSNFile))
	if err != nil {
		return upgradeDriver{}, err
	}
	runtime, err := fileDigest(p.Resolve(pg.RuntimeDSNFile))
	if err != nil {
		return upgradeDriver{}, err
	}
	sum := sha256.Sum256([]byte(owner + ":" + runtime))
	d := upgradeDriver{CandidateSHA: candidate, ConfigSHA: config, SecretRefsSHA: hex.EncodeToString(sum[:]), Inspect: func() (upgradeInspection, error) { return p.inspectNativeCatalogFrom(binary) }}
	d.Capture = func() (*pidRecord, string, bool, error) {
		r, err := readPid(p.Layout(), "platform")
		if errors.Is(err, os.ErrNotExist) {
			return nil, "", false, nil
		}
		if err != nil {
			return nil, "", false, err
		}
		actual, err := probeProcessIdentity(r.PID)
		if errors.Is(err, os.ErrNotExist) {
			return r, "", false, nil
		}
		if err != nil {
			return nil, "", false, fmt.Errorf("%w: cannot probe recorded platform: %v", errUnverifiableProcess, err)
		}
		if err := requirePlatformRole(p, r); err != nil {
			return nil, "", false, err
		}
		if !processIdentityMatches(r.Identity, actual) {
			return nil, "", false, errUnverifiableProcess
		}
		return r, "", true, nil
	}
	d.Stop = func(u *catalogUpgrade) error {
		fmt.Fprintln(out, "  catalog maintenance: stopping only the verified owned platform")
		ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
		defer cancel()
		if err := stopVerifiedPlatform(ctx, p, u.OldNative); err != nil {
			return err
		}
		current, err := readPid(p.Layout(), "platform")
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		a, _ := json.Marshal(current)
		b, _ := json.Marshal(u.OldNative)
		if string(a) != string(b) {
			return errors.New("platform PID record changed during catalog stop; new record retained")
		}
		return os.Remove(pidPath(p.Layout(), "platform"))
	}
	d.Migrate = func() error {
		cmd := exec.Command(binary, "migrate-catalog", "-config", filepath.Join(p.Layout().Config, "platform.json"), "-owner-dsn-file", p.Resolve(pg.OwnerDSNFile), "-runtime-role", pg.RuntimeRole)
		b, err := cmd.CombinedOutput()
		if err != nil {
			return fmt.Errorf("catalog migration failed: %s", strings.TrimSpace(string(b)))
		}
		fmt.Fprintf(out, "  %s\n", strings.TrimSpace(string(b)))
		return nil
	}
	return d, nil
}

func (p *Profile) finishNativeUpgrade(plan *Plan, out io.Writer) error {
	u, err := loadCatalogUpgrade(p)
	if err != nil || u == nil || u.Phase == "complete" {
		return err
	}
	if u.Phase != "migrated" && u.Phase != "artifacts_ready" && u.Phase != "started" {
		return errors.New("catalog migration must finish before platform artifacts can be finalized")
	}
	owned, err := fileDigest(ownedPath(p.Layout()))
	if err != nil {
		return err
	}
	u.ArtifactsReady = true
	u.FinalOwnedSHA = owned
	u.Phase = "artifacts_ready"
	if err := u.save(p); err != nil {
		return err
	}
	if u.WasRunning {
		var platform PlannedProcess
		for _, pp := range plan.Processes {
			if pp.Name == "platform" {
				platform = pp
			}
		}
		if platform.Binary == "" {
			return errors.New("reviewed plan has no platform process")
		}
		if _, err := startProcess(p, platform, out); err != nil {
			return err
		}
		rec, err := readPid(p.Layout(), "platform")
		if err != nil {
			return err
		}
		actual, err := probeProcessIdentity(rec.PID)
		if err != nil {
			return err
		}
		if rec.BinarySHA != u.CandidateSHA || !processIdentityMatches(rec.Identity, actual) {
			return errUnverifiableProcess
		}
		u.Phase = "started"
		if err := u.save(p); err != nil {
			return err
		}
		admin, err := p.adminClient()
		if err != nil {
			return err
		}
		if err := waitHealthy(admin, 20*time.Second); err != nil {
			return err
		}
	}
	u.Phase = "complete"
	return u.save(p)
}

func (p *Profile) guardNativePlatformStart(binary string) error {
	u, err := loadCatalogUpgrade(p)
	if err != nil || u == nil {
		return err
	}
	sha, err := fileDigest(binary)
	if err != nil {
		return err
	}
	if u.Phase != "complete" {
		config, err := fileDigest(filepath.Join(p.Layout().Config, "platform.json"))
		if err != nil {
			return err
		}
		if config != u.ConfigSHA {
			return errors.New("platform configuration differs from the pinned catalog upgrade")
		}
		if !u.ArtifactsReady || sha != u.CandidateSHA {
			return errors.New("unfinished catalog upgrade forbids this platform start; resume the reviewed apply")
		}
		owned, err := fileDigest(ownedPath(p.Layout()))
		if err != nil {
			return err
		}
		if owned != u.FinalOwnedSHA {
			return errors.New("owned artifacts changed after catalog finalization")
		}
	}
	status, err := p.inspectNativeCatalog()
	if err != nil {
		return err
	}
	if status.Supported < u.SchemaFloor || status.Current < u.SchemaFloor || status.TargetSHA != u.TargetSHA || status.HistorySHA != u.HistorySHA {
		return errors.New("platform start does not satisfy the catalog upgrade target/history/schema floor")
	}
	if u.CatalogID != status.CatalogID {
		return p.bindNativeBootstrap(u, status)
	}
	return nil
}

// A random ID durably chosen before startup is committed atomically during
// Store initialization. Matching that ID permits recovery after the candidate
// has exited; a merely matching installation name never permits adoption.
func (p *Profile) bindNativeBootstrap(u *catalogUpgrade, status upgradeInspection) error {
	if u.CatalogID != "" || u.BootstrapCatalogID == "" || status.CatalogID != u.BootstrapCatalogID || status.Installation != p.Installation || !u.ArtifactsReady {
		return errors.New("catalog identity changed outside authorized bootstrap")
	}
	u.CatalogID = status.CatalogID
	return u.save(p)
}

func (p *Profile) finishNativeBootstrap() error {
	u, err := loadCatalogUpgrade(p)
	if err != nil || u == nil || u.CatalogID != "" {
		return err
	}
	s, err := p.inspectNativeCatalog()
	if err != nil {
		return err
	}
	if s.TargetSHA != u.TargetSHA || s.HistorySHA != u.HistorySHA || s.Current < u.SchemaFloor {
		return errors.New("bootstrap target/history/schema changed")
	}
	return p.bindNativeBootstrap(u, s)
}
