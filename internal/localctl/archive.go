package localctl

import (
	"errors"
	"fmt"
	"io"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
)

// ArchiveProfile (E03) enables archival: a local versioned directory
// (engineering) or S3, with payload keys from local key rings (created by
// apply, never replaced) or AWS KMS. Credentials stay in owner-only files
// the profile references; drostctl never reads them into output.
type ArchiveProfile struct {
	Adapter string             `json:"adapter"` // local | s3
	S3      *S3ArchiveProfile  `json:"s3,omitempty"`
	Keys    ArchiveKeysProfile `json:"keys"`
	// PreservationKeys (optional) enables preservation under a separate
	// key (a separate local ring, or a different KMS key).
	PreservationKeys       *ArchiveKeysProfile `json:"preservation_keys,omitempty"`
	SegmentMaxAgeSeconds   int                 `json:"segment_max_age_s,omitempty"`
	OverdueAfterSeconds    int                 `json:"overdue_after_s,omitempty"`
	EvictLocalAfterSeconds int                 `json:"evict_local_after_s,omitempty"`
	// Trace (diagnostics) makes the platform write each committed
	// segment's timing, sizes and request counts (no evidence content) to
	// archive-trace.jsonl in its state directory.
	Trace bool `json:"trace,omitempty"`
}

// S3ArchiveProfile names the bucket and the three roles' credentials.
type S3ArchiveProfile struct {
	Bucket string `json:"bucket"`
	Prefix string `json:"prefix"`
	Region string `json:"region"`
	// TestOnlyEndpoint points the adapter at the test-only S3/KMS protocol
	// fixture (sentry-fixture s3kms). It never qualifies Amazon S3.
	TestOnlyEndpoint string            `json:"test_only_endpoint,omitempty"`
	Writer           AWSCredentialsRef `json:"writer"`
	Reader           AWSCredentialsRef `json:"reader"`
	Deleter          AWSCredentialsRef `json:"deleter"`
}

// AWSCredentialsRef selects one role's credentials: an owner-only static
// credentials file, or the SDK default chain with an optional role to
// assume.
type AWSCredentialsRef struct {
	CredentialsFile string `json:"credentials_file,omitempty"`
	RoleARN         string `json:"role_arn,omitempty"`
}

// ArchiveKeysProfile selects a key provider.
type ArchiveKeysProfile struct {
	Provider         string            `json:"provider"` // local | aws-kms
	KeyARN           string            `json:"key_arn,omitempty"`
	Region           string            `json:"region,omitempty"`
	TestOnlyEndpoint string            `json:"test_only_endpoint,omitempty"`
	Credentials      AWSCredentialsRef `json:"credentials,omitempty"`
}

var (
	s3Bucket = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)
	s3Prefix = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,200}/$`)
)

func (p *Profile) validateArchive() []error {
	a := p.Archive
	if a == nil {
		return nil
	}
	var errs []error
	switch a.Adapter {
	case "local":
		if a.S3 != nil {
			errs = append(errs, errors.New("archive.s3 is only valid with adapter s3"))
		}
	case "s3":
		s := a.S3
		if s == nil || !s3Bucket.MatchString(s.Bucket) || !s3Prefix.MatchString(s.Prefix) || s.Region == "" {
			errs = append(errs, errors.New("archive.s3 needs a bucket, a region and a prefix ending in /"))
			break
		}
		files := map[string]bool{}
		for name, c := range map[string]AWSCredentialsRef{"writer": s.Writer, "reader": s.Reader, "deleter": s.Deleter} {
			if c.CredentialsFile == "" && c.RoleARN == "" {
				errs = append(errs, fmt.Errorf("archive.s3.%s needs credentials_file or role_arn", name))
			}
			if c.CredentialsFile != "" {
				if files[c.CredentialsFile] {
					errs = append(errs, errors.New("archive.s3 roles must use separate credentials (writer, reader and deleter)"))
				}
				files[c.CredentialsFile] = true
			}
		}
	default:
		errs = append(errs, errors.New("archive.adapter must be local or s3"))
	}
	check := func(name string, k *ArchiveKeysProfile) {
		switch k.Provider {
		case "local":
			if k.KeyARN != "" {
				errs = append(errs, fmt.Errorf("%s.key_arn is only valid with provider aws-kms", name))
			}
		case "aws-kms":
			if !strings.HasPrefix(k.KeyARN, "arn:aws:kms:") || k.Region == "" {
				errs = append(errs, fmt.Errorf("%s.aws-kms needs key_arn and region", name))
			}
		default:
			errs = append(errs, fmt.Errorf("%s.provider must be local or aws-kms", name))
		}
	}
	check("archive.keys", &a.Keys)
	if pk := a.PreservationKeys; pk != nil {
		check("archive.preservation_keys", pk)
		if pk.Provider == "aws-kms" && pk.KeyARN == a.Keys.KeyARN {
			errs = append(errs, errors.New("archive.preservation_keys must be a different key from archive.keys"))
		}
	}
	return errs
}

// archivePreflight checks the referenced credential files before apply
// changes anything.
func (p *Profile) archivePreflight() error {
	a := p.Archive
	if a == nil {
		return nil
	}
	var errs []error
	if s := a.S3; s != nil {
		for name, c := range map[string]AWSCredentialsRef{"writer": s.Writer, "reader": s.Reader, "deleter": s.Deleter} {
			if c.CredentialsFile != "" {
				errs = append(errs, checkSecretFile("archive.s3."+name+".credentials_file", p.Resolve(c.CredentialsFile)))
			}
		}
	}
	for name, k := range map[string]*ArchiveKeysProfile{"archive.keys": &a.Keys, "archive.preservation_keys": a.PreservationKeys} {
		if k != nil && k.Credentials.CredentialsFile != "" {
			errs = append(errs, checkSecretFile(name+".credentials.credentials_file", p.Resolve(k.Credentials.CredentialsFile)))
		}
	}
	return errors.Join(errs...)
}

func (p *Profile) awsCredentials(c AWSCredentialsRef) map[string]any {
	if c.CredentialsFile != "" {
		m := map[string]any{"credentials": "static_file", "credentials_file": p.Resolve(c.CredentialsFile)}
		if c.RoleARN != "" {
			m["role_arn"] = c.RoleARN
		}
		return m
	}
	m := map[string]any{"credentials": "default"}
	if c.RoleARN != "" {
		m["role_arn"] = c.RoleARN
	}
	return m
}

func (p *Profile) keysConfig(k *ArchiveKeysProfile, ring string) map[string]any {
	if k.Provider == "local" {
		return map[string]any{"provider": "local", "local_ring_dir": "../secrets/platform/" + ring}
	}
	kms := map[string]any{"key_arn": k.KeyARN, "region": k.Region, "credentials": p.awsCredentials(k.Credentials)}
	if k.TestOnlyEndpoint != "" {
		kms["endpoint"] = k.TestOnlyEndpoint
	}
	return map[string]any{"provider": "aws-kms", "aws_kms": kms}
}

// platformArchiveConfig is the platform configuration's archive section.
func (p *Profile) platformArchiveConfig() map[string]any {
	a := p.Archive
	if a == nil {
		return nil
	}
	c := map[string]any{"adapter": a.Adapter, "keys": p.keysConfig(&a.Keys, "archive-ring")}
	if a.PreservationKeys != nil {
		c["preservation_keys"] = p.keysConfig(a.PreservationKeys, "preservation-ring")
	}
	for k, v := range map[string]int{"segment_max_age_s": a.SegmentMaxAgeSeconds, "overdue_after_s": a.OverdueAfterSeconds, "evict_local_after_s": a.EvictLocalAfterSeconds} {
		if v > 0 {
			c[k] = v
		}
	}
	if p.GroupRetention != nil {
		c["experimental_indexed_work"] = true
	}
	if p.groupedCustodyRuntime() {
		c["segment_max_records"] = 256
	}
	if a.Trace {
		c["trace"] = true
	}
	if a.Adapter == "local" {
		c["local"] = map[string]any{"dir": "../platform-archive"}
	} else {
		s := a.S3
		sc := map[string]any{"bucket": s.Bucket, "prefix": s.Prefix, "region": s.Region,
			"writer": p.awsCredentials(s.Writer), "reader": p.awsCredentials(s.Reader), "deleter": p.awsCredentials(s.Deleter)}
		if s.TestOnlyEndpoint != "" {
			sc["endpoint"] = s.TestOnlyEndpoint
		}
		c["s3"] = sc
	}
	return c
}

// ArchivePlan is the archive part of a reviewed plan (references, never
// secrets).
type ArchivePlan struct {
	Adapter          string   `json:"adapter"`
	Location         string   `json:"location"`
	TestOnly         bool     `json:"test_only_fixture"`
	Credentials      []string `json:"credential_files,omitempty"`
	Keys             string   `json:"keys"`
	PreservationKeys string   `json:"preservation_keys,omitempty"`
	Note             string   `json:"note"`
}

func keysPlan(k *ArchiveKeysProfile, ring string) string {
	if k.Provider == "local" {
		return "local key ring secrets/platform/" + ring + " (created by apply if absent, never replaced)"
	}
	return "aws-kms " + k.KeyARN + " (" + k.Region + ")"
}

func (p *Profile) archivePlan() *ArchivePlan {
	a := p.Archive
	if a == nil {
		return nil
	}
	out := &ArchivePlan{Adapter: a.Adapter, Keys: keysPlan(&a.Keys, "archive-ring")}
	if a.PreservationKeys != nil {
		out.PreservationKeys = keysPlan(a.PreservationKeys, "preservation-ring")
	}
	if a.Adapter == "local" {
		out.Location = "platform-archive under the state directory (not off-host durability)"
		out.Note = "engineering adapter"
	} else {
		out.Location = "s3://" + a.S3.Bucket + "/" + a.S3.Prefix + " (" + a.S3.Region + ")"
		out.TestOnly = a.S3.TestOnlyEndpoint != ""
		for _, c := range []AWSCredentialsRef{a.S3.Writer, a.S3.Reader, a.S3.Deleter} {
			if c.CredentialsFile != "" {
				out.Credentials = append(out.Credentials, p.Resolve(c.CredentialsFile))
			}
		}
		out.Note = "the platform refuses an incompatible bucket at start (versioning, lifecycle); Amazon S3 is unqualified until SC-17"
		if out.TestOnly {
			out.Note = "TEST-ONLY S3/KMS protocol fixture at " + a.S3.TestOnlyEndpoint + ": not Amazon S3, not a qualification"
		}
	}
	return out
}

// localRings lists the local key rings the profile uses.
func (p *Profile) localRings() []string {
	a := p.Archive
	if a == nil {
		return nil
	}
	var out []string
	if a.Keys.Provider == "local" {
		out = append(out, filepath.Join(p.Layout().SecretsPlatform, "archive-ring"))
	}
	if a.PreservationKeys != nil && a.PreservationKeys.Provider == "local" {
		out = append(out, filepath.Join(p.Layout().SecretsPlatform, "preservation-ring"))
	}
	return out
}

// prepareArchive preflights the archive bucket and key providers without
// opening or acquiring the live catalog. It checks dependencies
// of a native installation through the platform binary (drostctl links
// neither the archive nor the key packages). A compose platform refuses
// an incompatible archive when it opens it.
func (p *Profile) prepareArchive(out io.Writer) error {
	if p.Archive == nil || p.Mode == ModeCompose {
		return nil
	}
	cfg := filepath.Join(p.Layout().Config, "platform.json")
	msg, err := exec.Command(filepath.Join(p.Bins(), "sentry-platform"), "preflight-archive", "-config", cfg).CombinedOutput()
	if err != nil {
		return fmt.Errorf("preflight failed: %s", strings.TrimSpace(string(msg)))
	}
	fmt.Fprintf(out, "  preflight: %s\n", strings.Join(strings.Fields(string(msg)), " "))
	return nil
}
