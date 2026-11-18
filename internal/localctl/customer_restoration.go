package localctl

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/drost-ai/sentry/internal/apiclient"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/emergency"
)

// EmergencyInputs are what a customer installation records for the
// operator's restoration commands, so the operator supplies only their
// restoration key and a reason: the front door control URL, the front door
// receipt key recorded at installation, the reviewed certificate the
// restoration path must present, and a request through the address
// clients use to verify traffic.
type EmergencyInputs struct {
	FrontDoorURL     string `json:"frontdoor_url"`
	FrontDoorKeyFile string `json:"frontdoor_key_file"`
	CertFile         string `json:"cert_file"`
	VerifyURL        string `json:"verify_url"`
	VerifyAddr       string `json:"verify_addr"`
	VerifyCA         string `json:"verify_ca"`
	VerifyClientCert string `json:"verify_client_cert,omitempty"`
	VerifyClientKey  string `json:"verify_client_key,omitempty"`
}

// EmergencyInputs resolves the restoration inputs of a customer
// installation.
func (p *Profile) EmergencyInputs() (*EmergencyInputs, error) {
	if !p.customer() {
		return nil, errors.New("restoration inputs come from a customer profile (drost.sentry.customer-profile.v1)")
	}
	l := p.Layout()
	cp, err := LoadCheckpoints(p)
	if err != nil {
		return nil, err
	}
	addr := p.Customer.FrontDoor.StagingListen
	if cp.CutoverDone {
		addr = p.Customer.FrontDoor.Listen
	}
	cert, _, ca, _ := p.customerTLSPaths()
	in := &EmergencyInputs{FrontDoorURL: "http://" + p.Customer.FrontDoor.ControlListen, FrontDoorKeyFile: l.frontDoorPublic(), CertFile: cert,
		VerifyURL: p.appURL(p.adapterHealth()), VerifyAddr: dialable(addr), VerifyCA: ca}
	in.VerifyClientCert, in.VerifyClientKey = p.clientCertificate()
	if _, err := os.Stat(in.FrontDoorKeyFile); err != nil {
		return nil, fmt.Errorf("the front door receipt key recorded at installation: %w (run drostctl install prepare)", err)
	}
	return in, nil
}

// ReconcileResult reports a reconciliation of the front door audit log
// into the platform.
type ReconcileResult struct {
	LogID          string                            `json:"log_id"`
	FrontDoorHead  uint64                            `json:"frontdoor_audit_head"`
	Imported       int                               `json:"imported_entries"`
	Requests       int                               `json:"requests"`
	PreviousLog    *contract.FrontDoorReconciliation `json:"previous_log,omitempty"`
	Reconciliation contract.FrontDoorReconciliation  `json:"reconciliation"`
}

// maxImportBytes bounds one import request below the platform's JSON
// request limit (lines are escaped inside the request document).
const maxImportBytes = 640 << 10

// ReconcileFrontDoor imports the front door's audit log into the platform
// from where the platform's reconciliation of that log stands. It first
// checks that the front door still holds the entry the platform reconciled
// last, byte for byte, so a changed or truncated log is reported instead of
// silently skipped. Repeating it is harmless.
func ReconcileFrontDoor(ctx context.Context, p *Profile) (*ReconcileResult, error) {
	in, err := p.EmergencyInputs()
	if err != nil {
		return nil, err
	}
	fd, err := emergency.NewClient(in.FrontDoorURL)
	if err != nil {
		return nil, err
	}
	admin, err := p.adminClient()
	if err != nil {
		return nil, err
	}
	first, head, err := fd.AuditLines(ctx, 0, 1)
	if err != nil {
		return nil, fmt.Errorf("front door audit: %w", err)
	}
	if len(first) == 0 {
		return nil, errors.New("the front door audit log is empty")
	}
	res := &ReconcileResult{LogID: emergency.LineSHA256(first[0]), FrontDoorHead: head}
	base := "/v1/admin/targets/" + p.Target.ID + "/frontdoor-audit"
	var latest contract.FrontDoorReconciliation
	if err := admin.Do(ctx, "GET", base, nil, &latest); err != nil {
		return nil, fmt.Errorf("platform reconciliation: %w", err)
	}
	if latest.LogID != "" && latest.LogID != res.LogID {
		// The front door started a new log (its state was replaced); the
		// previous one stays reconciled as far as it was.
		res.PreviousLog = &latest
	}
	var cur contract.FrontDoorReconciliation
	if err := admin.Do(ctx, "GET", base+"?log_id="+res.LogID, nil, &cur); err != nil {
		return nil, fmt.Errorf("platform reconciliation: %w", err)
	}
	after := cur.HeadSeq
	if after > 0 {
		lines, _, err := fd.AuditLines(ctx, after-1, 1)
		if err != nil {
			return nil, fmt.Errorf("front door audit: %w", err)
		}
		if len(lines) == 0 || emergency.LineSHA256(lines[0]) != cur.HeadSHA256 {
			return nil, fmt.Errorf("the front door audit log no longer holds entry %d as the platform reconciled it: the log was changed or truncated; keep it for investigation", after)
		}
	}
	for {
		lines, h, err := fd.AuditLines(ctx, after, contract.MaxFrontDoorAuditLines)
		if err != nil {
			return nil, fmt.Errorf("front door audit: %w", err)
		}
		res.FrontDoorHead = h
		if len(lines) == 0 {
			break
		}
		batch, size := []string{}, 0
		for _, l := range lines {
			if size+2*len(l) > maxImportBytes && len(batch) > 0 {
				break
			}
			batch, size = append(batch, string(l)), size+2*len(l)
		}
		var rec contract.FrontDoorReconciliation
		if err := admin.Do(ctx, "POST", base, contract.FrontDoorAuditImport{LogID: res.LogID, Lines: batch}, &rec); err != nil {
			return res, fmt.Errorf("import front door audit entries %d-%d: %w", after+1, after+uint64(len(batch)), err)
		}
		res.Imported += rec.Imported
		res.Requests++
		after = rec.HeadSeq
	}
	if err := admin.Do(ctx, "GET", base+"?log_id="+res.LogID, nil, &res.Reconciliation); err != nil {
		return res, err
	}
	return res, nil
}

// restorationReconciliation fills the status's view of the platform's
// reconciliation of the front door log and the coverage not restored.
func (p *Profile) restorationReconciliation(ctx context.Context, st *InstallStatus, retiredThrough uint64) {
	admin, err := p.adminClient()
	if err != nil {
		return
	}
	base := "/v1/admin/targets/" + p.Target.ID
	var rec contract.FrontDoorReconciliation
	if err := admin.Do(ctx, "GET", base+"/frontdoor-audit", nil, &rec); err != nil {
		var apiErr *contract.APIError
		if errors.As(err, &apiErr) && apiErr.Code == contract.ErrCapabilityUnavailable {
			st.Restoration.Reconciliation = "not available: this release's platform does not reconcile the front door audit log"
		} else {
			st.Restoration.Reconciliation = "unknown: " + err.Error()
		}
		return
	}
	st.Restoration.Reconciliation = fmt.Sprintf("platform reconciled through entry %d of %d", rec.HeadSeq, st.Restoration.AuditHeadSeq)
	if rec.LogID == "" {
		st.Restoration.Reconciliation = "nothing reconciled yet"
	}
	for _, r := range rec.Restorations {
		st.Restoration.CoverageNotRestored = append(st.Restoration.CoverageNotRestored, fmt.Sprintf("%s generation %d: %s since %s", r.RestorationID, r.Generation, r.Coverage, r.ActivatedAt.Format("2006-01-02T15:04:05Z07:00")))
	}
	var list contract.OperatorRestorationList
	known := uint64(0)
	if admin.Do(ctx, "GET", base+"/operator-restorations", nil, &list) == nil {
		for _, r := range list.Restorations {
			known = max(known, r.Generation)
		}
	}
	if retiredThrough > known {
		st.Problems = append(st.Problems, fmt.Sprintf("the front door retired restoration generation %d, which the platform has not reconciled: drostctl emergency reconcile -profile PROFILE", retiredThrough))
	} else if len(st.Restoration.CoverageNotRestored) > 0 && st.Restoration.Active == "" {
		st.Problems = append(st.Problems, "the platform records coverage not restored for a closed restoration: drostctl emergency reconcile -profile PROFILE")
	}
}

// ReturnReport is the deliberate return-to-Sentry check after a
// restoration ended: new connections reach the gateway again, a request
// through the client path becomes local-durable evidence with the client
// identity the front door asserted, and the platform has reconciled the
// front door's record of the restoration.
type ReturnReport struct {
	Activation         string           `json:"activation,omitempty"`
	FrontDoorMode      string           `json:"front_door_mode"`
	ApplicationAnswers string           `json:"application_answers"`
	EvidenceID         string           `json:"evidence_id,omitempty"`
	RequestToEvidence  float64          `json:"request_to_evidence_seconds,omitempty"`
	Reconcile          *ReconcileResult `json:"reconcile,omitempty"`
	Problems           []string         `json:"problems"`
}

// ReturnToSentry checks that traffic is captured again and reconciles the
// front door audit into the platform.
func ReturnToSentry(ctx context.Context, p *Profile) (*ReturnReport, error) {
	rep := &ReturnReport{Problems: []string{}}
	in, err := p.EmergencyInputs()
	if err != nil {
		return nil, err
	}
	fdc, err := emergency.NewClient(in.FrontDoorURL)
	if err != nil {
		return nil, err
	}
	st, err := fdc.Status(ctx, false)
	if err != nil {
		return nil, fmt.Errorf("front door status: %w", err)
	}
	rep.FrontDoorMode = st.Mode
	if st.Active != nil {
		rep.Problems = append(rep.Problems, "a restoration is still open: "+st.Active.RestorationID)
		return rep, nil
	}
	rep.Activation = p.activation
	if p.observing() {
		detail, err := p.customerReady(in.VerifyAddr, 20*time.Second)
		rep.ApplicationAnswers = detail
		if err != nil {
			rep.Problems = append(rep.Problems, "forwarding after observing restoration: "+err.Error())
		}
		return rep, nil
	}
	token, err := apiclient.ReadTokenFile(filepath.Join(p.Layout().SecretsClients, "install-verifier.token"))
	if err != nil {
		return nil, fmt.Errorf("the install-verifier principal's token: %w", err)
	}
	api := apiclient.New(p.Addresses().HostPlatformURL, token, nil)
	client, err := p.customerClient(in.VerifyAddr, 15*time.Second)
	if err != nil {
		return nil, err
	}
	since := time.Now().UTC().Add(-time.Second)
	start := time.Now()
	resp, err := client.Get(in.VerifyURL)
	if err != nil {
		rep.ApplicationAnswers = "no answer: " + err.Error()
		rep.Problems = append(rep.Problems, "the application does not answer through the front door")
	} else {
		resp.Body.Close()
		rep.ApplicationAnswers = fmt.Sprintf("%d through %s", resp.StatusCode, in.VerifyAddr)
		if resp.StatusCode >= 500 {
			rep.Problems = append(rep.Problems, "the application answers "+resp.Status)
		}
	}
	fd, _ := p.frontDoorAddr()
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline) && rep.EvidenceID == ""; time.Sleep(200 * time.Millisecond) {
		var page contract.ObservationPage
		if api.Do(ctx, "POST", "/v1/observations/query", contract.ObservationQuery{Target: p.Target.ID, Since: &since, Limit: 200}, &page) != nil {
			continue
		}
		for _, ob := range page.Observations {
			if ob.HTTP != nil && ob.Source != nil && ob.Durability.State == contract.DurabilityLocalDurable && ob.Source.Resolution == contract.MethodProxyProtocolV2 && ob.Source.PeerIP == fd.String() {
				rep.EvidenceID, rep.RequestToEvidence = ob.EvidenceID, time.Since(start).Seconds()
				break
			}
		}
	}
	if rep.EvidenceID == "" {
		rep.Problems = append(rep.Problems, "no local-durable evidence of the request within 20 s: traffic is not captured yet (check drostctl install status)")
	}
	if rec, err := ReconcileFrontDoor(ctx, p); err != nil {
		rep.Problems = append(rep.Problems, "reconcile: "+err.Error())
	} else {
		rep.Reconcile = rec
		for _, r := range rec.Reconciliation.Restorations {
			rep.Problems = append(rep.Problems, fmt.Sprintf("restoration %s: coverage %s on the platform", r.RestorationID, r.Coverage))
		}
	}
	return rep, nil
}
