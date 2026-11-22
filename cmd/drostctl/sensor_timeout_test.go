package main

import (
	"flag"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/sensorctl"
)

func TestSensorVerifyTimeout(t *testing.T) {
	cloud := &sensorctl.AuditSource{CloudWatch: &sensorctl.CloudWatchSource{}}
	for _, test := range []struct {
		name  string
		audit *sensorctl.AuditSource
		args  []string
		want  time.Duration
	}{
		{"node default", nil, nil, 3 * time.Minute},
		{"file audit default", &sensorctl.AuditSource{LogDir: "/audit"}, nil, 3 * time.Minute},
		{"cloud audit default", cloud, nil, 8 * time.Minute},
		{"cloud explicit short", cloud, []string{"-timeout", "45s"}, 45 * time.Second},
		{"cloud explicit former default", cloud, []string{"--timeout=3m"}, 3 * time.Minute},
		{"cloud explicit zero", cloud, []string{"-timeout=0s"}, 0},
		{"node explicit", nil, []string{"-timeout=8m"}, 8 * time.Minute},
	} {
		t.Run(test.name, func(t *testing.T) {
			flags := flag.NewFlagSet("sensor verify", flag.ContinueOnError)
			timeout := flags.Duration("timeout", defaultSensorVerifyTimeout, "")
			if err := flags.Parse(test.args); err != nil {
				t.Fatal(err)
			}
			if got := sensorVerifyTimeout(flags, &sensorctl.Profile{Audit: test.audit}, *timeout); got != test.want {
				t.Fatalf("effective timeout %s; want %s", got, test.want)
			}
		})
	}
}
