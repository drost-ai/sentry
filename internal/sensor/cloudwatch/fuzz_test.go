package cloudwatch

import (
	"bytes"
	"testing"
)

// The provider responses and the checkpoint are external or stored input:
// decoding never panics, and a decoded checkpoint encodes back to itself.
func FuzzParseFilterOutput(f *testing.F) {
	f.Add([]byte(`{"events":[{"logStreamName":"kube-apiserver-audit-1","timestamp":1793300000000,"message":"{}","ingestionTime":1793300001000,"eventId":"37"}],"nextToken":"t"}`))
	f.Add([]byte(`{"events":[]}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		out, err := ParseFilterOutput(b)
		if err == nil {
			for _, e := range out.Events {
				if e.EventID == "" || e.Timestamp <= 0 || e.IngestionTime <= 0 {
					t.Fatalf("accepted an event without ID or times: %+v", e)
				}
			}
		}
		ParseError(400, b)
	})
}

func FuzzParseCredentials(f *testing.F) {
	f.Add([]byte(`<AssumeRoleWithWebIdentityResponse><AssumeRoleWithWebIdentityResult><Credentials><AccessKeyId>A</AccessKeyId><SecretAccessKey>S</SecretAccessKey><SessionToken>T</SessionToken><Expiration>2026-10-29T21:00:00Z</Expiration></Credentials></AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>`))
	f.Add([]byte(`{"AccessKeyId":"A","SecretAccessKey":"S","Token":"T","Expiration":"2026-10-29T21:00:00Z"}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		for _, status := range []int{200, 403} {
			if c, err := ParseSTS(status, b); err == nil && (c.AccessKeyID == "" || c.SecretAccessKey == "" || c.SessionToken == "" || c.Expires.IsZero()) {
				t.Fatalf("incomplete STS credentials accepted: %+v", c)
			}
			if c, err := ParseContainer(status, b); err == nil && (c.AccessKeyID == "" || c.SecretAccessKey == "") {
				t.Fatalf("incomplete container credentials accepted: %+v", c)
			}
		}
	})
}

func FuzzCheckpoint(f *testing.F) {
	r := &Reader{cfg: Config{LogGroup: "/aws/eks/e05/cluster", StreamPrefix: DefaultStreamPrefix}}
	f.Add(r.encode(state{scannedTo: 1793300000000, seen: map[uint64]int64{1: 1793299990000, 42: 1793299999000}}))
	f.Add([]byte(`{"format":"drost.sentry.cloudwatch-checkpoint.v1","scanned_to_ms":1,"seen":"AAAA"}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		st, group, prefix, err := decodeCheckpoint(b)
		if err != nil {
			return
		}
		r := &Reader{cfg: Config{LogGroup: group, StreamPrefix: prefix}}
		again, g2, p2, err := decodeCheckpoint(r.encode(st))
		if err != nil || g2 != group || p2 != prefix || again.scannedTo != st.scannedTo || len(again.seen) != len(st.seen) {
			t.Fatalf("checkpoint round trip: %v", err)
		}
		if !bytes.Equal(r.encode(again), r.encode(st)) {
			t.Fatal("checkpoint encoding is not deterministic")
		}
	})
}
