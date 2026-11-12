//go:build awsqual && awsfault

package awsqual_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	kmsapi "github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/smithy-go"
	"github.com/drost-ai/sentry/internal/archive"
	"github.com/drost-ai/sentry/internal/awsconf"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/fixture"
	"github.com/drost-ai/sentry/internal/keys"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/work"
)

type ownerFaultApproval struct {
	OwnerFaults struct {
		DisableEnablePrimary bool   `json:"disable_enable_primary"`
		OwnerARN             string `json:"owner_arn"`
		OwnedStack           string `json:"owned_stack"`
		WatchdogSHA256       string `json:"watchdog_sha256"`
	} `json:"owner_faults"`
}

type kmsWatchdog struct {
	nonce string
	done  <-chan error
}

// This qualification-only case deliberately uses an owner client separate
// from every product-role client. It is never linked into a product binary.
func TestAWSKMSSameKeyRevocationAndRecovery(t *testing.T) {
	if os.Getenv("SENTRY_AWS_QUALIFICATION_OWNER_CASE") != "kms-same-key" {
		t.Skip("requires the separately authorized owner fault runner")
	}
	if flag.Lookup("test.run").Value.String() != "^TestAWSKMSSameKeyRevocationAndRecovery$" {
		t.Fatal("owner fault must be the sole, exactly selected test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	var owner *kmsapi.Client
	var approval ownerFaultApproval
	if rehearsal == "" {
		data, err := os.ReadFile(os.Getenv("SENTRY_AWS_QUALIFICATION_AUTH"))
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(data)
		if hex.EncodeToString(sum[:]) != os.Getenv("SENTRY_AWS_QUALIFICATION_CONFIRM") {
			t.Fatal("owner authorization digest mismatch")
		}
		if err := json.Unmarshal(data, &approval); err != nil {
			t.Fatal(err)
		}
		if !approval.OwnerFaults.DisableEnablePrimary || approval.OwnerFaults.OwnerARN == "" || approval.OwnerFaults.OwnedStack == "" || approval.OwnerFaults.WatchdogSHA256 == "" {
			t.Fatal("explicit owner fault authorization is incomplete")
		}
		cfg, err := awsconf.Load(ctx, awsconf.Settings{Region: auth.Region, CredentialsFrom: awsconf.SourceDefault}, &http.Client{Timeout: 30 * time.Second, Transport: meter.Transport("owner", nil)})
		if err != nil {
			t.Fatal(err)
		}
		identity, err := sts.NewFromConfig(cfg).GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
		if err != nil || aws.ToString(identity.Account) != auth.AccountID || aws.ToString(identity.Arn) != approval.OwnerFaults.OwnerARN {
			t.Fatal("owner identity does not match the authorization", err)
		}
		owner = kmsapi.NewFromConfig(cfg)
		metadata, err := owner.DescribeKey(ctx, &kmsapi.DescribeKeyInput{KeyId: aws.String(auth.KMSKeyARN)})
		if err != nil || metadata.KeyMetadata == nil || aws.ToString(metadata.KeyMetadata.Arn) != auth.KMSKeyARN || !metadata.KeyMetadata.Enabled {
			t.Fatal("owned primary key is not enabled", err)
		}
		tags, err := owner.ListResourceTags(ctx, &kmsapi.ListResourceTagsInput{KeyId: aws.String(auth.KMSKeyARN)})
		if err != nil {
			t.Fatal(err)
		}
		owned, synthetic := false, false
		for _, tag := range tags.Tags {
			owned = owned || aws.ToString(tag.TagKey) == "drost:qualification" && aws.ToString(tag.TagValue) == approval.OwnerFaults.OwnedStack
			synthetic = synthetic || aws.ToString(tag.TagKey) == "drost:synthetic-only" && aws.ToString(tag.TagValue) == "true"
		}
		if !owned || !synthetic {
			t.Fatal("key is not tagged as this owned synthetic qualification resource")
		}
	}
	setEnabled := func(c context.Context, enabled bool) error {
		if rehearsal != "" {
			return (fixture.Control{URL: rehearsal, Token: "rehearsal-admin-token-0000000"}).SetKMSKey(auth.KMSKeyARN, enabled)
		}
		var err error
		if enabled {
			current, err := owner.DescribeKey(c, &kmsapi.DescribeKeyInput{KeyId: aws.String(auth.KMSKeyARN)})
			if err != nil {
				return err
			}
			if current.KeyMetadata != nil && current.KeyMetadata.Enabled {
				return nil
			}
			_, err = owner.EnableKey(c, &kmsapi.EnableKeyInput{KeyId: aws.String(auth.KMSKeyARN)})
		} else {
			_, err = owner.DisableKey(c, &kmsapi.DisableKeyInput{KeyId: aws.String(auth.KMSKeyARN)})
		}
		if err != nil {
			return err
		}
		for i := 0; i < 20; i++ {
			out, err := owner.DescribeKey(c, &kmsapi.DescribeKeyInput{KeyId: aws.String(auth.KMSKeyARN)})
			if err != nil {
				return err
			}
			if out.KeyMetadata != nil && out.KeyMetadata.Enabled == enabled {
				return nil
			}
			select {
			case <-c.Done():
				return c.Err()
			case <-time.After(250 * time.Millisecond):
			}
		}
		return errors.New("key state did not converge")
	}
	var watchdog *kmsWatchdog
	if rehearsal == "" {
		watchdog = armKMSWatchdog(t, approval.OwnerFaults.WatchdogSHA256)
	}
	defer func() {
		// Exactly one test is selected, so this cannot waive a later case's
		// budget. Restoration remains admissible even after a failed bound.
		meter.Cleanup()
		restore, done := context.WithTimeout(context.Background(), 45*time.Second)
		defer done()
		if err := setEnabled(restore, true); err != nil {
			t.Errorf("PRIMARY KEY RESTORATION FAILED; independent watchdog remains armed: %v", err)
			return
		}
		if rehearsal == "" {
			path := filepath.Join(filepath.Dir(report), "owner-key-restored.json")
			if err := writeOwnerReceipt(path, map[string]any{"nonce": watchdog.nonce, "key_arn": auth.KMSKeyARN, "key_enabled_verified": true, "at": time.Now().UTC()}); err != nil {
				t.Error(err)
				return
			}
			select {
			case err := <-watchdog.done:
				if err != nil {
					t.Errorf("recovery watchdog did not acknowledge restoration: %v", err)
				}
			case <-time.After(5 * time.Second):
				t.Error("watchdog restoration acknowledgment timed out")
			}
		}
	}()
	if rehearsal == "" {
		_, err := kmsapi.NewFromConfig(mustConfig(t, writer)).DisableKey(ctx, &kmsapi.DisableKeyInput{KeyId: aws.String(auth.KMSKeyARN)})
		var api smithy.APIError
		if err == nil || !errors.As(err, &api) || (api.ErrorCode() != "AccessDeniedException" && api.ErrorCode() != "AccessDenied") {
			t.Fatal("product writer was not explicitly denied DisableKey", err)
		}
	}
	b := keys.Binding{Installation: installation, Target: "qual", Class: "routine", Unit: runID, Format: "drost.sentry.archive-segment.v1"}
	w, r := kms(t, writer, auth.KMSKeyARN), kms(t, reader, auth.KMSKeyARN)
	dek, wrapped, err := w.GenerateDataKey(ctx, b)
	if err != nil {
		t.Fatal(err)
	}
	cache := keys.NewCache(r, 4, 5*time.Minute)
	if got, err := cache.Unwrap(ctx, wrapped, b); err != nil || !bytes.Equal(got, dek) {
		t.Fatal("baseline unwrap failed", err)
	}
	p := newPipeline(t, "key-fault/", archive.Config{SegmentMaxRecords: 1, SegmentMaxAge: time.Second, EvictLocalAfter: time.Second})
	old := p.commit(1, 4<<10)
	p.archive()
	time.Sleep(1100 * time.Millisecond)
	p.drain(archive.QueueEvict, archive.EvictorLease, p.ar.Evict)
	if got, source, err := p.read(old[0]); err != nil || source != store.SourceArchive || !bytes.Equal(got, p.bodies[old[0]]) {
		t.Fatal("baseline cold archive read failed", err)
	}
	if err := setEnabled(ctx, false); err != nil {
		t.Fatal(err)
	}
	preflight, ok := w.(interface{ Preflight(context.Context) error })
	if !ok {
		t.Fatal("KMS provider has no preflight")
	}
	if err := preflight.Preflight(ctx); !keys.IsUnavailable(err) {
		t.Fatal("disabled key preflight did not report unavailable", err)
	}
	// KMS control-plane changes are eventually consistent. Poll only the
	// declared propagation window; an unrelated error is not denial proof.
	disabled := func(err error) bool {
		var unavailable *keys.ErrKeyUnavailable
		return errors.As(err, &unavailable) && (strings.Contains(unavailable.Reason, "DisabledException") || strings.Contains(unavailable.Reason, "KMSInvalidStateException"))
	}
	denialDeadline := time.Now().Add(time.Minute)
	for {
		_, err := r.Unwrap(ctx, wrapped, b)
		if disabled(err) {
			break
		}
		if err != nil {
			t.Fatal("unrelated error is not a disabled-key witness", err)
		}
		if time.Now().After(denialDeadline) {
			t.Fatal("KMS denial did not propagate within declared60s")
		}
		time.Sleep(250 * time.Millisecond)
	}
	if got, err := cache.Unwrap(ctx, wrapped, b); err != nil || !bytes.Equal(got, dek) {
		t.Fatal("bounded warm cache did not preserve its exact prior key", err)
	}
	cache.Purge()
	if _, err := cache.Unwrap(ctx, wrapped, b); !keys.IsUnavailable(err) {
		t.Fatal("purged cache hid real KMS denial", err)
	}
	p.st.SetColdReader(archive.NewCold(p.st, p.reader, kms(t, reader, auth.KMSKeyARN)))
	if _, _, err := p.read(old[0]); !errors.Is(err, store.ErrKeyUnavailable) {
		t.Fatal("fresh cold reader did not expose key_unavailable", err)
	}
	pending := p.commit(1, 4<<10)
	lease, err := work.Acquire(p.st, archive.LeaseName, "archiver-qual", 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	var unavailable bool
	for i := 0; i < 20; i++ {
		err = p.ar.Step(ctx, lease)
		if err != nil && !disabled(err) {
			t.Fatal(err)
		}
		if err := p.st.View(func(tx *store.Tx) error {
			c, err := archive.GetCustody(tx, pending[0])
			if err != nil {
				return err
			}
			if c == nil || c.SegmentID == "" {
				return nil
			}
			it, err := work.Get(tx, archive.QueueSegments, c.SegmentID)
			if err != nil {
				return err
			}
			unavailable = it != nil && it.Attempts > 0 && (strings.Contains(it.LastError, "DisabledException") || strings.Contains(it.LastError, "KMSInvalidStateException"))
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if unavailable {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !unavailable {
		t.Fatal("new segment did not persist an explicit disabled-key retry")
	}
	if got, source, err := p.read(pending[0]); err != nil || source != store.SourceLocal || !bytes.Equal(got, p.bodies[pending[0]]) {
		t.Fatal("local durable bytes lost during key denial", err)
	}
	if err := p.st.View(func(tx *store.Tx) error {
		c, err := archive.GetCustody(tx, pending[0])
		if err != nil {
			return err
		}
		if c == nil || c.State == contract.ArchiveCommitted {
			return errors.New("denied segment falsely committed")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := setEnabled(ctx, true); err != nil {
		t.Fatal(err)
	}
	recoveryDeadline := time.Now().Add(time.Minute)
	for {
		got, err := r.Unwrap(ctx, wrapped, b)
		if err == nil {
			if !bytes.Equal(got, dek) {
				t.Fatal("same original wrapped key changed")
			}
			break
		}
		if !disabled(err) || time.Now().After(recoveryDeadline) {
			t.Fatal("same original wrapped key did not recover within60s", err)
		}
		time.Sleep(250 * time.Millisecond)
	}
	for {
		var stats archive.Stats
		if err := p.st.View(func(tx *store.Tx) error { var err error; stats, err = archive.Overview(tx, p.now(), 1000); return err }); err != nil {
			t.Fatal(err)
		}
		if stats.Pending == 0 && stats.Active == 0 {
			break
		}
		if time.Now().After(recoveryDeadline) {
			t.Fatal("archive did not recover within declared60s")
		}
		if err := p.ar.Step(ctx, lease); err != nil && !disabled(err) {
			t.Fatal(err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	time.Sleep(1100 * time.Millisecond)
	p.drain(archive.QueueEvict, archive.EvictorLease, p.ar.Evict)
	for _, id := range append(old, pending...) {
		if got, source, err := p.read(id); err != nil || source != store.SourceArchive || !bytes.Equal(got, p.bodies[id]) {
			t.Fatal("recovered exact archive read failed", err)
		}
	}
	record("kms-same-key-recovery", map[string]any{"result": "PASS", "same_configured_key": true, "writer_disable_denial_checked": rehearsal == "", "bounded_cached_unwrap": true, "purged_cache_unavailable": true, "fresh_cold_read_unavailable": true, "local_durable_pending_retained": true, "no_false_archive_commit": true, "recovered_archive_records": 2, "independent_watchdog_armed": rehearsal == "", "scope": "Functional same-key revocation/recovery and custody only; no capacity, HA, erasure or whole-release claim"})
}

func writeOwnerReceipt(path string, value any) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path+".tmp", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, err = f.Write(append(data, '\n'))
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err = os.Rename(path+".tmp", path); err != nil {
		return err
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

func armKMSWatchdog(t *testing.T, expectedHash string) *kmsWatchdog {
	t.Helper()
	script, err := os.ReadFile(os.Getenv("SENTRY_AWS_KEY_WATCHDOG_SCRIPT"))
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(script)
	if hex.EncodeToString(sum[:]) != expectedHash {
		t.Fatal("watchdog source digest mismatch")
	}
	root := filepath.Dir(report)
	copyPath := filepath.Join(root, "key-recovery-watchdog.py")
	f, err := os.OpenFile(copyPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.Write(script); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		t.Fatal(err)
	}
	random := make([]byte, 16)
	if _, err = rand.Read(random); err != nil {
		t.Fatal(err)
	}
	nonce := hex.EncodeToString(random)
	log, err := os.OpenFile(filepath.Join(root, "watchdog-private.log"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("python3", "-I", copyPath, os.Getenv("SENTRY_AWS_QUALIFICATION_AUTH"), root, nonce)
	cmd.Stdout, cmd.Stderr = log, log
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err = cmd.Start(); err != nil {
		log.Close()
		t.Fatal(err)
	}
	log.Close()
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case err := <-done:
			t.Fatal("watchdog exited before arming", err)
		default:
		}
		data, err := os.ReadFile(filepath.Join(root, "watchdog-armed.json"))
		if err == nil {
			var receipt struct {
				Nonce  string `json:"nonce"`
				KeyARN string `json:"key_arn"`
			}
			if json.Unmarshal(data, &receipt) == nil && receipt.Nonce == nonce && receipt.KeyARN == auth.KMSKeyARN {
				select {
				case err := <-done:
					t.Fatal("watchdog exited before arming", err)
				default:
				}
				return &kmsWatchdog{nonce: nonce, done: done}
			}
		}
		if err := cmd.Process.Signal(syscall.Signal(0)); err != nil {
			t.Fatal("watchdog exited before arming", err)
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal(fmt.Sprintf("watchdog did not arm; no key disabled (PID%d)", cmd.Process.Pid))
	return nil
}
