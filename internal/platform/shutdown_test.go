package platform_test

import (
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/testenv"
)

func TestShutdownInterruptsAnUnfinishedBlobUpload(t *testing.T) {
	env := testenv.Start(t, testenv.Options{NoGateway: true})
	principal := env.Principals["gw-1-producer"]
	epoch := contract.NewEpoch()
	if _, err := env.Store().RegisterEpoch(store.ProducerBinding{Principal: principal.PrincipalID, Target: testenv.Target, Producer: testenv.Producer}, epoch); err != nil {
		t.Fatal(err)
	}
	conn, err := net.Dial("tcp", env.PlatformAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	fmt.Fprintf(conn, "PUT /v1/producer/blobs/%s/1/request_body HTTP/1.1\r\nHost: %s\r\nAuthorization: Bearer %s\r\nSentry-Content-SHA256: %s\r\nContent-Length: 1000\r\n\r\nx", epoch, env.PlatformAddr, env.Tokens["gw-1-producer"], strings.Repeat("0", 64))
	env.WaitFor("upload body being read", 5*time.Second, func() bool {
		files, _ := filepath.Glob(filepath.Join(env.Store().Dir(), "blobs", "staging", "*.tmp"))
		return len(files) > 0
	})
	stopped := make(chan struct{})
	go func() { env.StopPlatform(); close(stopped) }()
	select {
	case <-stopped:
	case <-time.After(15 * time.Second):
		conn.Close()
		select {
		case <-stopped:
		case <-time.After(5 * time.Second):
		}
		t.Fatal("shutdown did not interrupt the unfinished upload and drain ownership")
	}
}
