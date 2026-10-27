package api

import (
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
)

// RegisterBackup installs the online backup route (E03 SC-12).
func (s *Server) RegisterBackup(backup func() (contract.BackupManifest, error)) {
	s.Handle("createBackup", func(c *Call) (any, error) {
		var req contract.BackupRequest
		if err := c.DecodeJSON(&req); err != nil {
			return nil, err
		}
		m, err := backup()
		outcome, code := "allowed", ""
		if err != nil {
			outcome, code = "failed", string(contract.ErrUnavailable)
		}
		s.opts.Store.Update(func(tx *store.Tx) error {
			return tx.Audit(contract.AuditEntry{Principal: c.Principal.PrincipalID, Operation: "platform.backup", Subject: m.BackupID, Outcome: outcome, Code: code, Reason: req.Reason})
		})
		if err != nil {
			s.log.Error("backup failed", "request_id", c.RequestID, "error", err.Error())
			return nil, contract.Errorf(contract.ErrUnavailable, "backup failed: %v", err)
		}
		return m, nil
	})
}
