package localctl

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/seal"
)

// RestorationOptions are the inputs of a restoration operation.
type RestorationOptions struct {
	Gateways        []string // start
	Reason          string   // start, end
	DurationSeconds int      // start
	ID              string   // end, confirm
	// Out receives the activation (start) or retirement (end), owner-only;
	// it must not exist. ReceiptFile holds the path executor's closure
	// receipt (confirm).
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
// API (docs/gateway-policies.md): preflight, start, end, confirm or list.
// Tokens are written to files, never printed.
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
	base := "/v1/admin/targets/" + p.Target.ID + "/emergency-restorations"
	ctx := context.Background()
	var r contract.EmergencyRestoration
	switch op {
	case "list":
		var l contract.EmergencyRestorationList
		return l, admin.Do(ctx, "GET", base, nil, &l)
	case "start":
		if o.Out == "" || len(o.Gateways) == 0 || o.Reason == "" {
			return nil, errors.New("restoration start needs -gateways, -reason and -out")
		}
		if err := checkNew(o.Out); err != nil {
			return nil, err
		}
		if err := admin.Do(ctx, "POST", base, contract.EmergencyRestorationRequest{Gateways: o.Gateways, Reason: o.Reason, DurationSeconds: o.DurationSeconds}, &r); err != nil {
			return nil, err
		}
		token := r.Activation
		r.Activation = ""
		return r, os.WriteFile(o.Out, []byte(token+"\n"), 0o600)
	case "end":
		if o.Out == "" || o.ID == "" || o.Reason == "" {
			return nil, errors.New("restoration end needs -id, -reason and -out")
		}
		if err := checkNew(o.Out); err != nil {
			return nil, err
		}
		if err := admin.Do(ctx, "POST", base+"/"+o.ID+"/end", contract.EndRestorationRequest{Reason: o.Reason}, &r); err != nil {
			return nil, err
		}
		token := r.Retirement
		r.Retirement = ""
		return r, os.WriteFile(o.Out, []byte(token+"\n"), 0o600)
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
	return nil, fmt.Errorf("unknown restoration operation %q (preflight|start|end|confirm|list)", op)
}

func checkNew(path string) error {
	if _, err := os.Lstat(path); err == nil {
		return fmt.Errorf("%s exists; tokens are written to a new file", path)
	}
	return nil
}
