package ingest

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"

	"github.com/drost-ai/sentry/internal/api"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
)

// MaxSensorBatchBytes bounds one sensor batch request (a batch may carry
// audit originals of up to 1 MiB each).
const MaxSensorBatchBytes = 16 << 20

// SensorService serves the sensor producer plane (E05): epoch
// registration, the calling sensor's own source, and batch commits of
// sealed sensor records. A sensor principal is bound to one target and
// producer name; its registered source bounds the kinds, cluster and node
// it may submit (store.CommitSensorRecords).
type SensorService struct {
	store *store.Store
	log   *slog.Logger
	hooks []store.SensorHook
	// Admit, when set, is asked before each batch is committed; its error
	// refuses the batch (the agent keeps it in its spool and retries).
	Admit func() error
}

// NewSensor creates the sensor producer service.
func NewSensor(st *store.Store, log *slog.Logger) *SensorService {
	return &SensorService{store: st, log: log}
}

// AddHook registers a commit hook (archive custody, retention lateness,
// coverage).
func (s *SensorService) AddHook(h store.SensorHook) { s.hooks = append(s.hooks, h) }

func sensorBinding(c *api.Call) (store.ProducerBinding, error) {
	p := c.Principal
	if p.Role != contract.RoleSensor || p.Target == "" || p.Producer == "" {
		return store.ProducerBinding{}, contract.Errorf(contract.ErrForbiddenRole, "sensor principal is not bound to a target")
	}
	return store.ProducerBinding{Principal: p.PrincipalID, Target: p.Target, Producer: p.Producer}, nil
}

func (s *SensorService) source(b store.ProducerBinding) (*contract.SensorSource, error) {
	var src *contract.SensorSource
	err := s.store.View(func(tx *store.Tx) error {
		var err error
		src, err = tx.SensorSource(b.Target, b.Producer)
		return err
	})
	if err == nil && src == nil {
		err = contract.Errorf(contract.ErrSensorScope, "no sensor source is registered for this target and producer").WithDetail("reason", "source_unregistered")
	}
	return src, err
}

// Register installs the sensor producer handlers.
func (s *SensorService) Register(srv *api.Server) {
	srv.Handle("registerSensorEpoch", func(c *api.Call) (any, error) {
		b, err := sensorBinding(c)
		if err != nil {
			return nil, err
		}
		if _, err := s.source(b); err != nil {
			return nil, err
		}
		var req contract.ProducerEpochRequest
		if err := c.DecodeJSON(&req); err != nil {
			return nil, err
		}
		return s.store.RegisterEpoch(b, req.Epoch)
	})
	srv.Handle("sensorProducerState", func(c *api.Call) (any, error) {
		b, err := sensorBinding(c)
		if err != nil {
			return nil, err
		}
		return s.store.ProducerState(b)
	})
	srv.Handle("settleSensorEpoch", func(c *api.Call) (any, error) {
		b, err := sensorBinding(c)
		if err != nil {
			return nil, err
		}
		if _, err := s.source(b); err != nil {
			return nil, err
		}
		var req contract.ProducerSettlement
		if err := c.DecodeJSON(&req); err != nil {
			return nil, err
		}
		return s.store.Settle(b, req)
	})
	srv.Handle("getOwnSensorSource", func(c *api.Call) (any, error) {
		b, err := sensorBinding(c)
		if err != nil {
			return nil, err
		}
		src, err := s.source(b)
		if err != nil {
			return nil, contract.Errorf(contract.ErrNotFound, "no sensor source is registered for this credential")
		}
		return src, nil
	})
	srv.Handle("commitSensorBatch", func(c *api.Call) (any, error) {
		b, err := sensorBinding(c)
		if err != nil {
			return nil, err
		}
		return s.CommitBatch(b, c.Request.Body)
	})
}

type sensorBatchEnvelope struct {
	Format  string            `json:"format"`
	Records []json.RawMessage `json:"records"`
}

// CommitBatch commits a sensor batch: each record is decoded and validated
// on its own (a malformed record is rejected alone), the valid ones commit
// in order under per-record savepoints of one group-committed transaction,
// and the result lists a durable receipt or a rejection per record, in
// request order.
func (s *SensorService) CommitBatch(b store.ProducerBinding, body io.Reader) (contract.ProducerBatchReceipt, error) {
	out := contract.ProducerBatchReceipt{Format: contract.FormatProducerBatchReceipt, Results: []contract.BatchResult{}}
	if s.Admit != nil {
		if err := s.Admit(); err != nil {
			return out, err
		}
	}
	data, err := io.ReadAll(io.LimitReader(body, MaxSensorBatchBytes+1))
	if err != nil {
		return out, contract.Errorf(contract.ErrInvalidRequest, "could not read request body")
	}
	if len(data) > MaxSensorBatchBytes {
		return out, contract.Errorf(contract.ErrPayloadTooLarge, "batch exceeds %d bytes", MaxSensorBatchBytes)
	}
	var env sensorBatchEnvelope
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&env); err != nil || env.Format != contract.FormatSensorBatch {
		return out, contract.Errorf(contract.ErrSchemaViolation, "body is not a %s document", contract.FormatSensorBatch)
	}
	if len(env.Records) == 0 || len(env.Records) > contract.MaxSensorBatchRecords {
		return out, contract.Errorf(contract.ErrSchemaViolation, "a sensor batch holds 1 to %d records", contract.MaxSensorBatchRecords)
	}
	results := make([]contract.BatchResult, len(env.Records))
	var valid []*contract.SensorRecord
	var validIdx []int
	for i, raw := range env.Records {
		results[i] = contract.BatchResult{Index: i}
		var rec contract.SensorRecord
		if err := contract.DecodeBytes(raw, &rec); err != nil {
			reject(&results[i], err)
			continue
		}
		results[i].EvidenceID = rec.Identity.EvidenceID()
		valid = append(valid, &rec)
		validIdx = append(validIdx, i)
	}
	if len(valid) > 0 {
		committed, err := s.store.CommitSensorRecords(b, valid, s.hooks)
		if err != nil {
			return out, err
		}
		for j, r := range committed {
			res := &results[validIdx[j]]
			if r.Err != nil {
				reject(res, r.Err)
				continue
			}
			receipt := r.Receipt
			res.Receipt, res.Status = &receipt, contract.BatchCommitted
			if receipt.Duplicate {
				res.Status = contract.BatchDuplicate
			}
		}
	}
	out.Results = results
	return out, nil
}
