package api_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/seal"
	"github.com/drost-ai/sentry/internal/testenv"
)

// A projected exec carries the keyed argv fingerprint, never an unkeyed
// digest of its arguments: equal arguments share it within the target,
// and nobody without the platform's key can test a guess against it.
func TestSensorProjectionCarriesOnlyAKeyedArgvFingerprint(t *testing.T) {
	f := newSensorFixture(t)
	ctx := context.Background()
	argv := []byte("mysql\x00--password=hunter2")
	r1 := f.commit(f.exec("exec-fp-1", argv), f.exec("exec-fp-2", argv), f.exec("exec-fp-3", []byte("mysql\x00--password=hunter3")))
	admin := f.env.AdminClient()
	spec := contract.GrantSpec{Principal: f.env.Principals["reader"].PrincipalID, Targets: []string{testenv.Target}, Capabilities: []string{}, Modes: []string{},
		Constraints: contract.GrantConstraints{MaxDurationSeconds: 900, MaxConcurrentActions: 1, MaxActionsPerHour: 1, MaxImpactFraction: 0.1,
			OnInsufficientBaseline: "deny", MinEvidenceDurability: contract.DurabilityLocalDurable, MaxEvidenceAgeSeconds: 1800, MaxPredicateConditions: 4}}
	if err := admin.Do(ctx, "POST", "/v1/admin/grants", spec, nil); err != nil {
		t.Fatal(err)
	}
	reader := f.env.Client("reader")
	var obs [3]contract.SensorObservation
	var raw [3][]byte
	for i := range obs {
		var m json.RawMessage
		if err := reader.Do(ctx, "GET", "/v1/sensor/observations/"+r1.Results[i].EvidenceID, nil, &m); err != nil {
			t.Fatal(err)
		}
		raw[i] = m
		json.Unmarshal(m, &obs[i])
	}
	want := contract.ArgvFingerprint(f.env.Store().Key().Subkey(seal.PurposeFingerprint), testenv.Target, argv)
	sum := sha256.Sum256(argv)
	switch {
	case obs[0].Format != contract.FormatSensorObservation || obs[0].Process.ArgvFingerprint != want || obs[1].Process.ArgvFingerprint != want:
		t.Fatalf("fingerprints %q %q, want %q (%s)", obs[0].Process.ArgvFingerprint, obs[1].Process.ArgvFingerprint, want, obs[0].Format)
	case obs[2].Process.ArgvFingerprint == want:
		t.Fatal("different arguments share a fingerprint")
	case bytes.Contains(raw[0], []byte(hex.EncodeToString(sum[:]))) || bytes.Contains(raw[0], []byte("argv_sha256")) || bytes.Contains(raw[0], []byte("hunter2")):
		t.Fatalf("the projection discloses the arguments or their unkeyed digest: %s", raw[0])
	}
}
