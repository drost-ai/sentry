package api

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"

	"github.com/drost-ai/sentry/internal/auth"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
)

// Transactions (E02 EC-07): the projected manifest of a transaction, open
// or final, and audited verified reads of its committed bytes, including
// while the stream is still open.

func (s *Server) registerTransactions() {
	s.Handle("getTransaction", s.getTransaction)
	s.Handle("readTransactionBody", s.readTransactionBody)
}

func transactionParams(c *Call) (string, string, error) {
	target, id := c.Request.URL.Query().Get("target"), c.Param("request_id")
	if !contract.ValidName(target) {
		return "", "", contract.Errorf(contract.ErrInvalidRequest, "target is required")
	}
	if !contract.ValidID("rq", id) {
		return "", "", contract.Errorf(contract.ErrInvalidRequest, "malformed request id")
	}
	return target, id, nil
}

func (s *Server) getTransaction(c *Call) (any, error) {
	target, id, err := transactionParams(c)
	if err != nil {
		return nil, err
	}
	var out contract.TransactionView
	err = s.view(c, func(tx *store.Tx, scope auth.Scope) error {
		if err := scope.RequireTarget(target); err != nil {
			return notFound()
		}
		e, err := tx.Transaction(target, id)
		if err != nil {
			return err
		}
		if e == nil {
			return notFound()
		}
		out = e.View()
		return nil
	})
	return out, err
}

func (s *Server) readTransactionBody(c *Call) (any, error) {
	target, id, err := transactionParams(c)
	if err != nil {
		return nil, err
	}
	part := c.Param("part")
	if !contract.ValidPart(part) {
		return nil, contract.Errorf(contract.ErrInvalidRequest, "unknown part")
	}
	q := c.Request.URL.Query()
	offset, length := int64(0), int64(0)
	for name, dst := range map[string]*int64{"offset": &offset, "length": &length} {
		if v := q.Get(name); v != "" {
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil || n < 0 {
				return nil, contract.Errorf(contract.ErrInvalidRequest, "%s must be a non-negative integer", name)
			}
			*dst = n
		}
	}
	// Authorize and audit like any raw read, against the transaction's
	// open (or only) record.
	var subject string
	err = s.view(c, func(tx *store.Tx, scope auth.Scope) error {
		if err := scope.RequireTarget(target); err != nil {
			return notFound()
		}
		e, err := tx.Transaction(target, id)
		if err != nil {
			return err
		}
		if e == nil {
			return notFound()
		}
		subject = e.OpenEvidenceID
		if subject == "" {
			subject = e.FinalEvidenceID
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	_, _, source, err := s.rawGrant(c, subject, "transaction body:"+part)
	if err != nil {
		return nil, err
	}
	body, n, err := s.opts.Store.TransactionBody(target, id, part, offset, length)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return nil, notFound()
	case errors.Is(err, store.ErrRangeUnavailable):
		return nil, contract.Errorf(contract.ErrRangeUnavailable, "the requested range of %s is not committed", part)
	case err != nil:
		s.auditFailure(c, target, subject, source, err, "transaction body:"+part)
		return nil, retrievalError(err)
	}
	defer body.Close()
	w := c.Writer
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(n, 10))
	w.Header().Set("Sentry-Range-Start", strconv.FormatInt(offset, 10))
	c.MarkStreamed(http.StatusOK)
	w.WriteHeader(http.StatusOK)
	if copied, err := io.Copy(w, body); err != nil || copied != n {
		// Never deliver unverified or short bytes as the requested range.
		s.log.Error("transaction body stream aborted", "request_id", c.RequestID, "integrity", errors.Is(err, store.ErrIntegrity))
		if err == nil {
			err = fmt.Errorf("%w: short transaction body", store.ErrIntegrity)
		}
		s.auditFailure(c, target, subject, source, err, "transaction body:"+part)
		panic(http.ErrAbortHandler)
	}
	return nil, nil
}
