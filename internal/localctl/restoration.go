package localctl

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"

	"github.com/drost-ai/sentry/internal/apiclient"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/seal"
)

// RestorationOptions are the inputs of a restoration operation.
type RestorationOptions struct {
	Gateways        []string // start
	Reason          string   // start, end, reissue
	DurationSeconds int      // start
	ID              string   // end, confirm, reissue
	// Out receives the activation (start, reissue while active) or the
	// retirement (end, reissue once ended), owner-only; it must not exist.
	// ReceiptFile holds the path executor's closure receipt (confirm).
	Out, ReceiptFile string
}

// KeyPreflight is the emergency key check an operator compares with the
// path executor's before relying on a restoration.
type KeyPreflight struct {
	KeyFile  string `json:"key_file"`
	KeyCheck string `json:"key_check"`
	Note     string `json:"note"`
}

// Restoration runs an emergency restoration operation through the admin
// API (docs/gateway-policies.md): preflight, start, end, reissue, confirm or
// list. Tokens are written to files, never printed.
func Restoration(p *Profile, op string, o RestorationOptions) (any, error) {
	if op == "preflight" {
		path := filepath.Join(p.Layout().SecretsPlatform, "emergency.key")
		k, err := seal.LoadKeyFile(path)
		if err != nil {
			return nil, fmt.Errorf("emergency key: %w (set edge.recovery.emergency_key and apply)", err)
		}
		return KeyPreflight{KeyFile: path, KeyCheck: contract.ActivationKeyCheck(k.Subkey(seal.PurposeActivation)),
			Note: "the path executor must report the same key check; placing the key there is the operator's step"}, nil
	}
	admin, err := p.adminClient()
	if err != nil {
		return nil, err
	}
	return restoration(context.Background(), admin, p.Target.ID, op, o)
}

// A token-writing operation (start, end, reissue) is completed even when
// its response or the token file is lost after the platform committed it
// (EC-14 EL2-02):
//
//   - Before calling the platform, the operation reserves its output: the
//     token file must not exist, and a pending file next to it (Out +
//     ".pending", owner-only) records the operation and, for start, its
//     idempotency key. Creating it proves the destination is writable.
//   - The token is written to a new owner-only file in the same directory,
//     synced, and linked into place (never replacing a file), then the
//     pending file is removed.
//   - If the call or the write fails, the pending file stays. Running the
//     same command again finds it and repeats the operation under the same
//     identity: the platform returns the same restoration and activation
//     (start), the same retirement (end), or the current token (reissue),
//     without a second coverage change. A refusal by the platform (an API
//     error below 500) removes it: nothing was recorded.

// pendingOperation is the identity of a token-writing operation in flight.
type pendingOperation struct {
	Operation       string   `json:"operation"`
	Target          string   `json:"target"`
	IdempotencyKey  string   `json:"idempotency_key,omitempty"`
	RestorationID   string   `json:"restoration_id,omitempty"`
	Gateways        []string `json:"gateways,omitempty"`
	Reason          string   `json:"reason,omitempty"`
	DurationSeconds int      `json:"duration_seconds,omitempty"`
}

func restoration(ctx context.Context, admin *apiclient.Client, target, op string, o RestorationOptions) (any, error) {
	base := "/v1/admin/targets/" + target + "/emergency-restorations"
	var r contract.EmergencyRestoration
	switch op {
	case "list":
		var l contract.EmergencyRestorationList
		return l, admin.Do(ctx, "GET", base, nil, &l)
	case "start":
		if o.Out == "" || len(o.Gateways) == 0 || o.Reason == "" {
			return nil, errors.New("restoration start needs -gateways, -reason and -out")
		}
		pend, err := reserve(o.Out, pendingOperation{Operation: "start", Target: target, IdempotencyKey: newOperationKey(), Gateways: o.Gateways, Reason: o.Reason, DurationSeconds: o.DurationSeconds})
		if err != nil {
			return nil, err
		}
		err = admin.Do(ctx, "POST", base, contract.EmergencyRestorationRequest{Gateways: o.Gateways, Reason: o.Reason, DurationSeconds: o.DurationSeconds, IdempotencyKey: pend.IdempotencyKey}, &r)
		return deliver(o.Out, &r, err, "activation")
	case "end", "reissue":
		if o.Out == "" || o.ID == "" || o.Reason == "" {
			return nil, fmt.Errorf("restoration %s needs -id, -reason and -out", op)
		}
		if _, err := reserve(o.Out, pendingOperation{Operation: op, Target: target, RestorationID: o.ID}); err != nil {
			return nil, err
		}
		var err error
		if op == "end" {
			err = admin.Do(ctx, "POST", base+"/"+o.ID+"/end", contract.EndRestorationRequest{Reason: o.Reason}, &r)
			return deliver(o.Out, &r, err, "retirement")
		}
		err = admin.Do(ctx, "POST", base+"/"+o.ID+"/reissue", contract.ReissueRestorationRequest{Reason: o.Reason}, &r)
		kind := "activation"
		if r.Retirement != "" {
			kind = "retirement"
		}
		return deliver(o.Out, &r, err, kind)
	case "confirm":
		if o.ID == "" || o.ReceiptFile == "" {
			return nil, errors.New("restoration confirm needs -id and -receipt")
		}
		data, err := os.ReadFile(o.ReceiptFile)
		if err != nil {
			return nil, err
		}
		return r, admin.Do(ctx, "POST", base+"/"+o.ID+"/closure", contract.ConfirmClosureRequest{Receipt: strings.TrimSpace(string(data))}, &r)
	}
	return nil, fmt.Errorf("unknown restoration operation %q (preflight|start|end|reissue|confirm|list)", op)
}

// newOperationKey returns a random idempotency key for one operation.
func newOperationKey() string {
	var b [16]byte
	rand.Read(b[:])
	return "restoration-" + hex.EncodeToString(b[:])
}

// reserve checks that out can receive a token and returns the operation to
// run: the pending one recorded next to it by an earlier run of the same
// command, or op, which it records. A pending operation of another kind or
// with other inputs is refused.
func reserve(out string, op pendingOperation) (pendingOperation, error) {
	if _, err := os.Lstat(out); err == nil {
		return op, fmt.Errorf("%s exists; tokens are written to a new file", out)
	}
	pending := out + ".pending"
	data, err := os.ReadFile(pending)
	if err == nil {
		var prior pendingOperation
		if json.Unmarshal(data, &prior) != nil {
			return op, fmt.Errorf("%s is not a pending restoration operation; remove it to start over", pending)
		}
		key := prior.IdempotencyKey
		prior.IdempotencyKey = op.IdempotencyKey
		if !reflect.DeepEqual(prior, op) {
			return op, fmt.Errorf("%s holds a pending %s with other inputs; rerun that command to complete it, or remove the file", pending, prior.Operation)
		}
		prior.IdempotencyKey = key
		return prior, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return op, err
	}
	if err := writeNew(pending, append(renderJSON(op), '\n')); err != nil {
		return op, fmt.Errorf("output destination %s is not usable: %w (nothing was sent to the platform)", out, err)
	}
	return op, nil
}

// deliver writes the token of a completed call and clears the reservation,
// or explains how to complete the operation.
func deliver(out string, r *contract.EmergencyRestoration, callErr error, kind string) (any, error) {
	pending := out + ".pending"
	if callErr != nil {
		var apiErr *apiclient.Error
		if errors.As(callErr, &apiErr) && apiErr.Status < 500 {
			os.Remove(pending) // refused: the platform recorded nothing
			syncDir(filepath.Dir(out))
			return nil, callErr
		}
		return nil, fmt.Errorf("%w; the platform may have recorded the operation: run the same command again to complete it (%s holds its identity)", callErr, pending)
	}
	token := r.Activation + r.Retirement
	r.Activation, r.Retirement = "", ""
	if token == "" {
		os.Remove(pending)
		syncDir(filepath.Dir(out))
		return *r, fmt.Errorf("restoration %s has no current %s (coverage %s); nothing was written", r.RestorationID, kind, r.Coverage)
	}
	if err := writeToken(out, token); err != nil {
		return *r, fmt.Errorf("restoration %s is recorded but its %s could not be written to %s: %w; run the same command again (or -op reissue -id %s) to write it", r.RestorationID, kind, out, err, r.RestorationID)
	}
	os.Remove(pending)
	syncDir(filepath.Dir(out))
	return *r, nil
}

// writeToken writes token to a new owner-only file next to path, syncs it
// and links it into place, so path appears complete or not at all and never
// replaces an existing file.
func writeToken(path, token string) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".token-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	_, werr := f.WriteString(token + "\n")
	cerr := f.Chmod(0o600)
	serr := f.Sync()
	if err := errors.Join(werr, cerr, serr, f.Close()); err != nil {
		return err
	}
	if err := os.Link(tmp, path); err != nil {
		return err
	}
	return syncDir(dir)
}

// writeNew creates path owner-only with data, synced; it fails if path
// exists.
func writeNew(path string, data []byte) error {
	if err := writeFile(path, data, 0o600, false); err != nil {
		return err
	}
	return syncDir(filepath.Dir(path))
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
