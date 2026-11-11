package objstore

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
)

// A 403 is ambiguous on AWS. These checks require independently authorized
// exact-key/version metadata before reporting absence, and keep real denials.
func TestS3ReadErrorsNeedVersionAbsenceWitness(t *testing.T) {
	const key = "inst/seg/a.dsa"
	version := func(id string, latest bool) string {
		return fmt.Sprintf("<Version><Key>%s</Key><VersionId>%s</VersionId><IsLatest>%t</IsLatest></Version>", key, id, latest)
	}
	marker := "<DeleteMarker><Key>" + key + "</Key><VersionId>deleted</VersionId><IsLatest>true</IsLatest></DeleteMarker>"
	cases := []struct {
		name, requested string
		pages           []string
		listStatus      int
		badPagination   string
		want            error
	}{
		{name: "absent-current", pages: []string{""}, want: ErrNotFound},
		{name: "absent-exact-version", requested: "missing", pages: []string{version("existing", true)}, want: ErrNotFound},
		{name: "neighbor-is-not-exact-key", pages: []string{"<Version><Key>" + key + ".extra</Key><VersionId>neighbor</VersionId><IsLatest>true</IsLatest></Version>"}, want: ErrNotFound},
		{name: "existing-current-denied", pages: []string{version("existing", true)}, want: ErrDenied},
		{name: "existing-version-denied", requested: "existing", pages: []string{version("existing", false)}, want: ErrDenied},
		{name: "listing-denied", listStatus: 403, want: ErrDenied},
		{name: "listing-unavailable", listStatus: 503, want: ErrDenied},
		{name: "current-history-without-latest-is-ambiguous", pages: []string{version("old", false)}, want: ErrDenied},
		{name: "current-delete-marker", pages: []string{version("old", false) + marker}, want: ErrNotFound},
		{name: "exact-marker-keeps-denial", requested: "deleted", pages: []string{marker}, want: ErrDenied},
		{name: "requested-version-on-second-page", requested: "old", pages: []string{version("new", true), version("old", false)}, want: ErrDenied},
		{name: "absence-needs-final-page", requested: "missing", pages: []string{version("new", true), version("old", false)}, want: ErrNotFound},
		{name: "missing-completion-flag", pages: []string{""}, badPagination: "flag", want: ErrDenied},
		{name: "truncated-without-next-marker", pages: []string{""}, badPagination: "marker", want: ErrDenied},
		{name: "truncated-without-version-marker", pages: []string{""}, badPagination: "version-marker", want: ErrDenied},
	}
	for _, tc := range cases {
		for _, operation := range []string{"HEAD", "GET"} {
			t.Run(tc.name+"/"+operation, func(t *testing.T) {
				var lists atomic.Int32
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.Method == "GET" && r.URL.Query().Has("versions") {
						if r.URL.Query().Get("prefix") != key {
							t.Error("absence witness was not scoped to the exact requested key")
						}
						page := int(lists.Add(1)) - 1
						if tc.listStatus != 0 {
							w.WriteHeader(tc.listStatus)
							fmt.Fprint(w, "<Error><Code>AccessDenied</Code></Error>")
							return
						}
						if page >= len(tc.pages) {
							t.Error("unexpected extra listing request")
							w.WriteHeader(400)
							return
						}
						if page > 0 && r.URL.Query().Get("key-marker") != key {
							t.Error("version pagination lost its marker")
						}
						if tc.badPagination != "" {
							fmt.Fprint(w, "<ListVersionsResult>")
							if tc.badPagination == "marker" || tc.badPagination == "version-marker" {
								fmt.Fprint(w, "<IsTruncated>true</IsTruncated>")
							}
							if tc.badPagination == "version-marker" {
								fmt.Fprintf(w, "<NextKeyMarker>%s</NextKeyMarker>", key)
							}
							fmt.Fprint(w, "</ListVersionsResult>")
							return
						}
						fmt.Fprintf(w, "<ListVersionsResult><IsTruncated>%t</IsTruncated><NextKeyMarker>%s</NextKeyMarker><NextVersionIdMarker>next</NextVersionIdMarker>%s</ListVersionsResult>", page+1 < len(tc.pages), key, tc.pages[page])
						return
					}
					w.WriteHeader(403)
					if r.Method != "HEAD" {
						fmt.Fprint(w, "<Error><Code>AccessDenied</Code></Error>")
					}
				}))
				defer srv.Close()
				cfg := aws.Config{Region: "us-test-1", HTTPClient: srv.Client(), RetryMaxAttempts: 1,
					Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
						return aws.Credentials{AccessKeyID: "fixture", SecretAccessKey: "fixture-secret"}, nil
					})}
				s := NewS3(cfg, "archive", "inst/", srv.URL)
				var err error
				if operation == "HEAD" {
					_, err = s.Head(context.Background(), "seg/a.dsa", tc.requested)
				} else {
					_, err = s.GetRange(context.Background(), "seg/a.dsa", tc.requested, 0, 1)
				}
				if !errors.Is(err, tc.want) {
					t.Fatalf("got %v, want %v", err, tc.want)
				}
				if errors.Is(tc.want, ErrNotFound) && lists.Load() == 0 {
					t.Fatal("absence reported without an authorized version witness")
				}
			})
		}
	}
}
