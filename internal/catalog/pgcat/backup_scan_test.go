package pgcat

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"strconv"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/drost-ai/sentry/internal/catalog"
)

type observedBackupQuery struct {
	pgx.Tx
	attempts, binaryStreams int
	streamClosedCanceled    bool
}

type observedBackupRows struct {
	pgx.Rows
	ctx context.Context
	tx  *observedBackupQuery
}

func (r observedBackupRows) Close() {
	r.tx.streamClosedCanceled = r.ctx.Err() != nil
	r.Rows.Close()
}

func (t *observedBackupQuery) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	if !strings.Contains(sql, "AS expanded") {
		return t.Tx.Query(ctx, sql, args...)
	}
	t.attempts++
	rows, err := t.Tx.Query(ctx, sql, args...)
	if err != nil {
		return rows, err
	}
	fields := rows.FieldDescriptions()
	if len(fields) == 2 && fields[0].Format == pgx.BinaryFormatCode && fields[1].Format == pgx.BinaryFormatCode {
		t.binaryStreams++
	}
	return observedBackupRows{rows, ctx, t}, nil
}

func TestBackupScanOrdinaryRoleAndScopedBudget(t *testing.T) {
	for _, tc := range []struct {
		name, tempLimit             string
		optIn, fast, spill, refused bool
	}{
		{name: "stock-unlimited", tempLimit: "-1"},
		{name: "bounded-without-opt-in", tempLimit: "3GB"},
		{name: "bounded", tempLimit: "3GB", optIn: true, fast: true},
		{name: "explicit-unlimited-refusal", tempLimit: "-1", optIn: true, refused: true},
		{name: "explicit-excessive-refusal", tempLimit: "4GB", optIn: true, refused: true},
		{name: "quota-refusal", tempLimit: "0kB", optIn: true, fast: true, spill: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			srv, db := setup(t)
			bootstrap, err := pgx.Connect(ctx, srv.SuperDSN(db.Name))
			if err != nil {
				t.Fatal(err)
			}
			defer bootstrap.Close(context.Background())
			// This is the startup policy input, with no GRANT SET to the
			// ordinary application's database role.
			if _, err := bootstrap.Exec(ctx, "ALTER DATABASE "+quoteIdent(db.Name)+" SET temp_file_limit='"+tc.tempLimit+"'"); err != nil {
				t.Fatal(err)
			}
			if _, err := bootstrap.Exec(ctx, `INSERT INTO sentry_cat.catalog_entries(bucket, key, value)
				SELECT 'large', int4send(i), CASE WHEN i % 2=0 THEN ''::bytea ELSE decode('00ff', 'hex') || int4send(i) END
				FROM generate_series(1,$1::integer) i`, backupScanMinRows+1); err != nil {
				t.Fatal(err)
			}
			b, err := Open(ctx, Options{DSN: db.RuntimeDSN, Schema: "sentry_cat", AllowInsecureLocal: true, MaterializedBackupScan: tc.optIn})
			if err != nil {
				t.Fatal(err)
			}
			defer b.Close()
			if err := b.Update(ctx, func(tx catalog.Tx) error {
				if err := tx.Put("small", []byte{0xff}, []byte{0, 0xff}); err != nil {
					return err
				}
				return tx.SetCounter("large", 23)
			}); err != nil {
				t.Fatal(err)
			}

			observer := &observedBackupQuery{}
			seen := 0
			err = b.View(ctx, func(tx catalog.Tx) error {
				p := tx.(*ptx)
				observer.Tx = p.tx
				p.tx = observer
				var canChangeTemp bool
				if err := p.tx.QueryRow(ctx, `SELECT has_parameter_privilege('temp_file_limit', 'SET')`).Scan(&canChangeTemp); err != nil || canChangeTemp {
					t.Fatalf("unexpected runtime temp authority: %v %v", canChangeTemp, err)
				}
				workMem := "128MB"
				if tc.spill {
					workMem = "64kB"
				}
				if _, err := p.tx.Exec(ctx, "SELECT set_config('work_mem',$1,true),set_config('max_parallel_workers_per_gather','0',true)", workMem); err != nil {
					return err
				}
				checkNestedRead := func(k, v []byte) error {
					got, err := tx.Get("small", k)
					if !bytes.Equal(v, got) || err != nil {
						return errors.New("normal nested read failed")
					}
					return nil
				}
				if err := p.ScanBackup("small", checkNestedRead); err != nil {
					return err
				}
				if observer.attempts != 0 {
					t.Fatal("small bucket used materialized sort")
				}

				err := p.ScanBackup("large", func(k, v []byte) error {
					seen++
					if len(k) != 4 || binary.BigEndian.Uint32(k) != uint32(seen) {
						t.Fatalf("row %d is out of byte ordering", seen)
					}
					if v == nil || seen%2 == 0 && len(v) != 0 || seen%2 != 0 && !bytes.Equal(v, append([]byte{0, 0xff}, k...)) {
						t.Fatalf("row %d changed its byte value: %x", seen, v)
					}
					// The current key is owned by the consumer. This
					// must not change byte-order validation for the next.
					if tc.fast {
						k[0] = 0xff
					}
					return nil
				})
				if err != nil {
					return err
				}
				var restored, restoredParallel string
				if err := p.tx.QueryRow(ctx, "SELECT current_setting('work_mem'),current_setting('max_parallel_workers_per_gather')").Scan(&restored, &restoredParallel); err != nil || restored != workMem || restoredParallel != "0" {
					t.Fatalf("resource settings leaked inside transaction: %s %s %v", restored, restoredParallel, err)
				}
				counter, err := tx.Counter("large")
				if err != nil || counter != 23 {
					t.Fatalf("counter after stream: %d %v", counter, err)
				}
				return tx.Scan("small", catalog.ScanOptions{}, checkNestedRead)
			})
			if tc.spill {
				var pgErr *Error
				if !errors.As(err, &pgErr) || pgErr.Code != "53400" || !strings.Contains(pgErr.Message, "temporary file size") || seen != 0 {
					t.Fatal(seen, err)
				}
			} else if tc.refused {
				if err == nil || !strings.Contains(err.Error(), "effective temp_file_limit") || seen != 0 {
					t.Fatal(seen, err)
				}
			} else if err != nil || seen != backupScanMinRows+1 {
				t.Fatal(seen, err)
			}
			wantStreams := 0
			if tc.fast {
				wantStreams = 1
			}
			if observer.attempts != wantStreams || observer.binaryStreams != wantStreams && !tc.spill {
				t.Fatalf("unexpected backup stream route: %d binary %d expected %d", observer.attempts, observer.binaryStreams, wantStreams)
			}
			if err := b.View(ctx, func(tx catalog.Tx) error {
				p := tx.(*ptx)
				var sessionMem string
				if err := p.tx.QueryRow(ctx, "SHOW work_mem").Scan(&sessionMem); err != nil || sessionMem == "128MB" || sessionMem == "64kB" {
					t.Fatalf("settings leaked to another transaction: %s %v", sessionMem, err)
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestBackupScanCancelsStreamOnConsumerFailure(t *testing.T) {
	srv, db := setup(t)
	admin, err := pgx.Connect(t.Context(), srv.SuperDSN(db.Name))
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close(context.Background())
	if _, err := admin.Exec(t.Context(), "ALTER DATABASE "+quoteIdent(db.Name)+" SET temp_file_limit='3GB'"); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(t.Context(),
		`INSERT INTO sentry_cat.catalog_entries(bucket,key,value)
		  SELECT 'fixture',int4send(i),int4send(i) || decode(repeat('fa',1024),'hex')
		  FROM generate_series(1,$1::integer) i`, backupScanMinRows); err != nil {
		t.Fatal(err)
	}
	b, err := Open(t.Context(), Options{DSN: db.RuntimeDSN, Schema: "sentry_cat", AllowInsecureLocal: true, MaterializedBackupScan: true})
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	for _, canceled := range []bool{false, true} {
		t.Run("canceled="+strconv.FormatBool(canceled), func(t *testing.T) {
			request, cancel := context.WithCancel(t.Context())
			defer cancel()
			want := errors.New("private backup destination failed")
			if canceled {
				want = context.Canceled
			}
			seen := 0
			observer := &observedBackupQuery{}
			err := b.View(request, func(tx catalog.Tx) error {
				p := tx.(*ptx)
				observer.Tx = p.tx
				p.tx = observer
				return p.ScanBackup("fixture", func([]byte, []byte) error {
					seen++
					if canceled {
						cancel()
						return request.Err()
					}
					return want
				})
			})
			if !errors.Is(err, want) || seen != 1 || observer.attempts != 1 || !observer.streamClosedCanceled {
				t.Fatal(err, seen, observer.attempts, observer.streamClosedCanceled)
			}
			if err := b.View(t.Context(), func(tx catalog.Tx) error {
				got, err := tx.Get("fixture", []byte{0, 0, 0, 1})
				if err != nil || len(got) != 1028 {
					t.Fatalf("failed stream pinned or changed source: len=%d err=%v", len(got), err)
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
		})
	}
}
