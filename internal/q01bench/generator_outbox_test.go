package q01bench

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/drost-ai/sentry/internal/apiclient"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/seal"
	sensorspool "github.com/drost-ai/sentry/internal/sensor/spool"
)

const generatorOutboxBytes = 256 << 20
const generatorCursor = "q01.generated-through"

type generatorOutboxConfig struct {
	Dir      string `json:"dir"`
	KeyFile  string `json:"key_file"`
	Epoch    string `json:"epoch"`
	MaxBytes int64  `json:"max_bytes"`
}

func (c genConfig) sourceEpoch(p int) string {
	if p >= 0 && p < len(c.Outboxes) && c.Outboxes[p].Epoch != "" {
		return c.Outboxes[p].Epoch
	}
	return epoch // small hand-built unit fixtures only
}

func (c genConfig) openOutbox(p int) (*sensorspool.Spool, error) {
	if p < 0 || p >= len(c.Outboxes) {
		return nil, fmt.Errorf("missing configured sensor outbox")
	}
	o := c.Outboxes[p]
	if o.MaxBytes <= 0 || o.MaxBytes > generatorOutboxBytes {
		return nil, fmt.Errorf("generator outbox must have a bounded byte quota")
	}
	sp, err := sensorspool.Open(sensorspool.Options{Dir: o.Dir, KeyFile: o.KeyFile, Installation: c.Installation, Producers: map[string]string{c.Target: producerName(p)}, MaxBytes: o.MaxBytes})
	if err != nil {
		return nil, err
	}
	if sp.Epoch(c.Target) != o.Epoch {
		sp.Close()
		return nil, fmt.Errorf("configured epoch differs from durable outbox")
	}
	return sp, nil
}

func prepareGeneratorOutbox(root, installation, target string, p int) (generatorOutboxConfig, error) {
	dir := filepath.Join(root, "sensor-outboxes", fmt.Sprintf("producer-%d", p))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return generatorOutboxConfig{}, err
	}
	key := filepath.Join(dir, "spool.key")
	if _, err := os.Stat(key); os.IsNotExist(err) {
		if _, err := seal.GenerateKeyFile(key, "q01-sensor-outbox"); err != nil {
			return generatorOutboxConfig{}, err
		}
	} else if err != nil {
		return generatorOutboxConfig{}, err
	}
	sp, err := sensorspool.Open(sensorspool.Options{Dir: filepath.Join(dir, "state"), KeyFile: key, Installation: installation, Producers: map[string]string{target: producerName(p)}, MaxBytes: generatorOutboxBytes})
	if err != nil {
		return generatorOutboxConfig{}, err
	}
	o := generatorOutboxConfig{Dir: filepath.Join(dir, "state"), KeyFile: key, Epoch: sp.Epoch(target), MaxBytes: generatorOutboxBytes}
	return o, sp.Close()
}

func generatorThrough(sp *sensorspool.Spool) (uint64, error) {
	raw, err := sp.ReadCursor(generatorCursor)
	if err != nil {
		return 0, err
	}
	if raw == nil {
		return 0, nil
	}
	if len(raw) != 8 {
		return 0, fmt.Errorf("invalid durable generator allocation cursor")
	}
	return binary.BigEndian.Uint64(raw), nil
}

func (g *gen) fatalMessage() string {
	if p := g.fatal.Load(); p != nil {
		return *p
	}
	return ""
}

func (g *gen) noteTerminal(p int, seq uint64) {
	for old := g.terminal[p].Load(); seq > old; old = g.terminal[p].Load() {
		if g.terminal[p].CompareAndSwap(old, seq) {
			return
		}
	}
}
func (g *gen) fail(err error) {
	if err == nil {
		return
	}
	message := err.Error()
	g.fatal.CompareAndSwap(nil, &message)
	if g.halt != nil {
		g.haltOnce.Do(func() { close(g.halt) })
	}
}

func (g *gen) openDurableOutboxes() error {
	if len(g.cfg.Outboxes) != producers {
		return fmt.Errorf("sensor generator requires one bounded durable outbox per producer")
	}
	for p := range producers {
		sp, err := g.cfg.openOutbox(p)
		if err != nil {
			return err
		}
		g.outboxes[p] = sp
		last, err := generatorThrough(sp)
		if err != nil {
			return err
		}
		g.seq[p].Store(last)
		// Recover all retained offers before delivery. Memory remains bounded by
		// this producer's explicit spool quota; no source payload is logged.
		pending, err := sp.PendingWindow(g.cfg.Target, int(g.cfg.Outboxes[p].MaxBytes), int(g.cfg.Outboxes[p].MaxBytes))
		if err != nil {
			return err
		}
		for _, item := range pending {
			var rec contract.SensorRecord
			if err := json.Unmarshal(item.Record, &rec); err != nil {
				return err
			}
			line := ledgerLine{K: "seal", P: p, Q: item.Seq, N: 1, O: rec.Times.ObservedAt.UnixNano()}
			if rec.Exec != nil && rec.Exec.Process.Binary == "/tmp/q01-probe" {
				line.Probe = item.Seq
			}
			g.led.add(line)
		}
		g.sampleOutbox(p)
	}
	return nil
}

func (g *gen) sampleOutbox(p int) {
	st := g.outboxes[p].Stats()
	g.spoolBytes[p].Store(st.UsedBytes)
	g.pendingRecords[p].Store(int64(st.Pending[g.cfg.Target]))
	if st.OverQuota || st.Quarantined != 0 || st.Rejected != 0 || st.Notices != 0 {
		g.fail(fmt.Errorf("producer%d outbox is overquota or contains rejected/quarantined loss", p))
	}
}

func (g *gen) captureDurable(p int, start time.Time, stop <-chan struct{}) {
	sp := g.outboxes[p]
	last := start
	for n := 0; ; n++ {
		due := start.Add(time.Duration(n+1) * batchInterval)
		if !withinOfferSpan(g.cfg, start, due) {
			return
		}
		now, ready, err := awaitOffer(stop, due)
		if err != nil {
			g.fail(err)
			return
		}
		if !ready {
			return
		}
		per := sensorBaseQuota(g.cfg.Load.SensorPerSecond, p, uint64(n))
		{
			probe := now.Sub(last) >= escalateEvery*producers
			if probe {
				last = now
			}
			before := g.seq[p].Load()
			recs := g.batch(p, per, now, probe, n%int(10*time.Second/batchInterval) == 0)
			if len(recs) == 0 {
				continue
			}
			line := ledgerLine{Due: due.UnixNano(), Base: per, K: "seal", P: p, Q: recs[0].Identity.Sequence, N: len(recs), O: now.UnixNano()}
			if probe {
				line.Probe = recs[per].Identity.Sequence
			}
			pointers := make([]*contract.SensorRecord, len(recs))
			for i := range recs {
				pointers[i] = &recs[i]
			}
			cursor := make([]byte, 8)
			binary.BigEndian.PutUint64(cursor, g.seq[p].Load())
			g.captureMu[p].Lock()
			_, err = sp.Commit(pointers, map[string][]byte{generatorCursor: cursor})
			g.captureMu[p].Unlock()
			if err != nil {
				// Overflow is a failed offered workload, never a fabricated gap or
				// a silently lowered capture rate. Existing pending bytes survive.
				g.seq[p].Store(before)
				line.E = err.Error()
				g.led.add(line)
				g.failed.Add(uint64(len(recs)))
				g.fail(fmt.Errorf("producer%d capture: %w", p, err))
				return
			}
			g.led.add(line)
			g.sampleOutbox(p)
		}
	}
}

func (g *gen) deliverDurable(ctx context.Context, p int, captured <-chan struct{}) {
	sp := g.outboxes[p]
	client := apiclient.New(g.cfg.PlatformURL, g.cfg.Tokens[p], nil)
	sender := durableSensorSender{spool: sp, target: g.cfg.Target, beforeAttempt: func(ctx context.Context) error { return g.awaitDeliveryResume(ctx, p, captured) }, send: func(ctx context.Context, body []byte) (contract.ProducerBatchReceipt, error) {
		var r contract.ProducerBatchReceipt
		err := client.Do(ctx, "POST", "/v1/sensor-producer/record-batches", json.RawMessage(body), &r)
		return r, err
	}, onAttempt: func(a deliveryAttempt) {
		line := ledgerLine{K: "retry", P: p, Q: a.First, N: a.Records, T: a.At.UnixNano(), E: a.Error}
		if a.Acknowledged {
			line.K = "ack"
			g.sent.Add(uint64(a.Records))
			g.noteTerminal(p, a.Last)
		} else {
			g.deliveryRetries.Add(1)
		}
		g.led.add(line)
		g.sampleOutbox(p)
	}}
	for {
		changed := sp.Changed()
		if err := sender.drain(ctx); err != nil {
			g.fail(fmt.Errorf("producer%d delivery retains pending outbox: %w", p, err))
			return
		}
		select {
		case <-captured:
			if err := sender.drain(ctx); err != nil {
				g.fail(err)
			}
			return
		default:
		}
		select {
		case <-ctx.Done():
			g.fail(ctx.Err())
			return
		case <-captured:
		case <-changed:
		}
	}
}
