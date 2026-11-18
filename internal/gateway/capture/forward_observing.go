package capture

import (
	"context"
	"net/http"
	"strings"

	"github.com/drost-ai/sentry/internal/contract"
	probeauth "github.com/drost-ai/sentry/internal/probe"
)

// ObserveForward applies the normal reverse-proxy admission and header
// boundary without allocating a capture, consulting policy, or recording a
// refusal. The request ID remains an ephemeral forwarding header.
func ObserveForward(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		canceled := r.ProtoMajor == 1 && r.Context().Err() != nil
		if canceled {
			r = r.WithContext(context.WithoutCancel(r.Context()))
		}
		peer := peerOf(r)
		stripH2CUpgrade(r.Header)
		if canceled && r.Header.Get("Upgrade") == "" {
			w.Header().Set("Connection", "close")
		}
		id := contract.NewID("rq")
		r.Header.Set(RequestIDHeader, id)
		r.Header.Del(AttemptHeader)
		r.Header.Del(IngressReceiptHeader)
		w.Header().Set(RequestIDHeader, id)

		if r.Method == http.MethodConnect {
			writeSentry(w, http.StatusMethodNotAllowed, "connect_not_supported", "", 0)
			return
		}
		for header := range r.Header {
			if strings.EqualFold(header, probeauth.Header) {
				writeSentry(w, http.StatusForbidden, "probe_rejected", "", 0)
				return
			}
		}
		if peer.notAdmitted != "" {
			writeSentry(w, http.StatusForbidden, "origin_not_admitted", "", 0)
			return
		}
		next.ServeHTTP(w, r)
	})
}
