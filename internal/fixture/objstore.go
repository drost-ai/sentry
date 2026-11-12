package fixture

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ObjectStore is a TEST-ONLY S3 and KMS protocol fixture: an independent
// process that speaks the subset of the Amazon S3 REST API and the AWS KMS
// JSON API that Sentry's archive and key adapters use, written from the
// public API documentation. It authenticates every request with AWS
// Signature Version 4, enforces per-credential permissions, prefixes and
// KMS encryption-context conditions, keeps object versions in memory, and
// injects faults on request. It proves that the adapters speak the
// documented protocol to an independent implementation; it is not Amazon
// S3 or AWS KMS, not a storage product, and not AWS qualification.
type ObjectStore struct {
	cfg     ObjectStoreConfig
	admin   string
	mu      sync.Mutex
	buckets map[string]*fxBucket
	uploads map[string]*fxUpload
	kms     map[string]*fxKMSKey
	creds   map[string]ObjectStoreCredential
	faults  []*fxFault
	log     []FixtureOp
	now     func() time.Time
	seq     int
}

// ObjectStoreConfig configures the fixture (drost.sentry.s3kms-fixture.v1).
type ObjectStoreConfig struct {
	Format      string                  `json:"format"`
	Region      string                  `json:"region"`
	Buckets     []ObjectStoreBucket     `json:"buckets"`
	Credentials []ObjectStoreCredential `json:"credentials"`
	KMSKeys     []ObjectStoreKMSKey     `json:"kms_keys"`
	// AdminTokenFile holds the token for /__fixture/ control requests.
	AdminTokenFile string `json:"admin_token_file"`
}

// ObjectStoreBucket is one bucket's configuration.
type ObjectStoreBucket struct {
	Name                   string                       `json:"name"`
	Versioning             string                       `json:"versioning"` // Enabled | Suspended | "" (never enabled)
	ObjectLock             bool                         `json:"object_lock,omitempty"`
	Lifecycle              []ObjectStoreRule            `json:"lifecycle,omitempty"`
	Encryption             string                       `json:"encryption,omitempty"`
	EncryptionKeyID        string                       `json:"encryption_key_id,omitempty"`
	BucketKeyEnabled       bool                         `json:"bucket_key_enabled,omitempty"`
	BlockedEncryptionTypes []string                     `json:"blocked_encryption_types,omitempty"`
	DefaultRetention       *ObjectStoreDefaultRetention `json:"default_retention,omitempty"`
	Extra                  map[string]struct{}          `json:"-"`
}

// ObjectStoreDefaultRetention is fixture configuration, encoded independently
// into the documented S3 wire response rather than using adapter types.
type ObjectStoreDefaultRetention struct {
	Mode      string                `json:"mode,omitempty" xml:"Mode,omitempty"`
	Days      int                   `json:"days,omitempty" xml:"Days,omitempty"`
	Years     int                   `json:"years,omitempty" xml:"Years,omitempty"`
	EventHold *ObjectStoreEventHold `json:"event_hold,omitempty" xml:"DefaultEventHold,omitempty"`
}

type ObjectStoreEventHold struct {
	Days  int `json:"days,omitempty" xml:"Days,omitempty"`
	Years int `json:"years,omitempty" xml:"Years,omitempty"`
}

// ObjectStoreRule is a lifecycle rule (reported, not executed).
type ObjectStoreRule struct {
	ID                 string `json:"id"`
	Prefix             string `json:"prefix"`
	ExpirationDays     int    `json:"expiration_days,omitempty"`
	NoncurrentDays     int    `json:"noncurrent_days,omitempty"`
	AbortIncompleteDay int    `json:"abort_incomplete_days,omitempty"`
}

// ObjectStoreCredential is one access key and what it may do.
type ObjectStoreCredential struct {
	AccessKey string   `json:"access_key"`
	SecretKey string   `json:"secret_key"`
	Allow     []string `json:"allow"`  // e.g. s3:PutObject, kms:Decrypt
	Prefix    string   `json:"prefix"` // object keys and version/object list prefixes; multipart listing is bucket-level
	KMSKeys   []string `json:"kms_keys,omitempty"`
	// RequireContext must be present in every KMS encryption context.
	RequireContext map[string]string `json:"require_context,omitempty"`
	// Resources narrows object actions to object-key patterns, as IAM
	// resource ARNs do: an action listed here is allowed only on a key
	// matching one of its patterns ('*' matches any run of characters,
	// '/' included). Actions not listed are limited by Prefix alone.
	Resources map[string][]string `json:"resources,omitempty"`
}

// resourceMatch reports whether key matches an IAM-style pattern.
func resourceMatch(pattern, key string) bool {
	for {
		star := strings.IndexByte(pattern, '*')
		if star < 0 {
			return pattern == key
		}
		if !strings.HasPrefix(key, pattern[:star]) {
			return false
		}
		key, pattern = key[star:], pattern[star+1:]
		if pattern == "" {
			return true
		}
		for i := 0; i <= len(key); i++ {
			if resourceMatch(pattern, key[i:]) {
				return true
			}
		}
		return false
	}
}

// ObjectStoreKMSKey is one symmetric KMS key.
type ObjectStoreKMSKey struct {
	ARN     string `json:"arn"`
	Enabled bool   `json:"enabled"`
}

// FixtureOp is one served request, for test assertions.
type FixtureOp struct {
	At        time.Time `json:"at"`
	Op        string    `json:"op"`
	AccessKey string    `json:"access_key,omitempty"`
	Bucket    string    `json:"bucket,omitempty"`
	Key       string    `json:"key,omitempty"`
	VersionID string    `json:"version_id,omitempty"`
	Status    int       `json:"status"`
	Fault     string    `json:"fault,omitempty"`
}

type fxVersion struct {
	id          string
	data        []byte
	etag        string
	sha256      string // base64 checksum as S3 reports it (may be composite "-N")
	deleteMark  bool
	modified    time.Time
	lockedUntil time.Time
}

type fxBucket struct {
	cfg      ObjectStoreBucket
	versions map[string][]*fxVersion // key -> oldest..newest
}

type fxPart struct {
	data   []byte
	etag   string
	sha256 []byte
}

type fxUpload struct {
	bucket, key, id string
	parts           map[int]*fxPart
	initiated       time.Time
	ifNoneMatch     bool
}

type fxKMSKey struct {
	cfg ObjectStoreKMSKey
	key []byte
}

type fxFault struct {
	Op      string `json:"op"`
	Mode    string `json:"mode"` // fail | drop_after_commit | delay
	Status  int    `json:"status,omitempty"`
	Code    string `json:"code,omitempty"`
	Count   int    `json:"count"`
	DelayMS int    `json:"delay_ms,omitempty"`
	Prefix  string `json:"prefix,omitempty"`
}

// ObjectStoreFormat identifies the fixture configuration.
const ObjectStoreFormat = "drost.sentry.s3kms-fixture.v1"

// NewObjectStore builds a fixture from cfg.
func NewObjectStore(cfg ObjectStoreConfig) (*ObjectStore, error) {
	if cfg.Format != ObjectStoreFormat || cfg.Region == "" {
		return nil, fmt.Errorf("object store fixture config must be %s with a region", ObjectStoreFormat)
	}
	o := &ObjectStore{cfg: cfg, buckets: map[string]*fxBucket{}, uploads: map[string]*fxUpload{}, kms: map[string]*fxKMSKey{}, creds: map[string]ObjectStoreCredential{}, now: func() time.Time { return time.Now().UTC() }}
	for _, b := range cfg.Buckets {
		o.buckets[b.Name] = &fxBucket{cfg: b, versions: map[string][]*fxVersion{}}
	}
	for _, c := range cfg.Credentials {
		o.creds[c.AccessKey] = c
	}
	for _, k := range cfg.KMSKeys {
		key := make([]byte, 32)
		rand.Read(key)
		o.kms[k.ARN] = &fxKMSKey{cfg: k, key: key}
	}
	if cfg.AdminTokenFile != "" {
		data, err := os.ReadFile(cfg.AdminTokenFile)
		if err != nil {
			return nil, fmt.Errorf("admin token: %w", err)
		}
		o.admin = strings.TrimSpace(string(data))
	}
	return o, nil
}

func (o *ObjectStore) newID(prefix string) string {
	b := make([]byte, 12)
	rand.Read(b)
	return prefix + hex.EncodeToString(b)
}

// s3Error writes an S3 XML error.
func s3Error(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(status)
	fmt.Fprintf(w, `<?xml version="1.0" encoding="UTF-8"?><Error><Code>%s</Code><Message>%s</Message><RequestId>fixture</RequestId></Error>`, code, xmlEscape(msg))
}

func xmlEscape(s string) string {
	var b bytes.Buffer
	xml.EscapeText(&b, []byte(s))
	return b.String()
}

func kmsError(w http.ResponseWriter, status int, typ, msg string) {
	w.Header().Set("Content-Type", "application/x-amz-json-1.1")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]string{"__type": typ, "message": msg})
}

func (o *ObjectStore) record(op FixtureOp) {
	op.At = o.now()
	o.log = append(o.log, op)
	if len(o.log) > 100000 {
		o.log = o.log[len(o.log)-50000:]
	}
}

// takeFault returns the first matching fault and consumes one count.
func (o *ObjectStore) takeFault(op, key string) *fxFault {
	for i, f := range o.faults {
		if f.Op != op && f.Op != "*" {
			continue
		}
		if f.Prefix != "" && !strings.HasPrefix(key, f.Prefix) {
			continue
		}
		f.Count--
		if f.Count <= 0 {
			o.faults = append(o.faults[:i], o.faults[i+1:]...)
		}
		return f
	}
	return nil
}

func dropConnection(w http.ResponseWriter) {
	if hj, ok := w.(http.Hijacker); ok {
		if conn, _, err := hj.Hijack(); err == nil {
			conn.Close()
		}
	}
}

// ServeHTTP routes control, KMS and S3 requests.
func (o *ObjectStore) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/__fixture/") {
		o.serveControl(w, r)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 6<<30))
	if err != nil {
		s3Error(w, 400, "IncompleteBody", "body could not be read")
		return
	}
	auth, err := parseSigV4(r.Header.Get("Authorization"))
	if err != nil {
		s3Error(w, 403, "AccessDenied", err.Error())
		return
	}
	o.mu.Lock()
	cred, ok := o.creds[auth.accessKey]
	o.mu.Unlock()
	if !ok {
		s3Error(w, 403, "InvalidAccessKeyId", "unknown access key")
		return
	}
	sum := sha256.Sum256(body)
	bodyHash := hex.EncodeToString(sum[:])
	if auth.service == "kms" {
		if err := verifySigV4(r, auth, cred.SecretKey, o.cfg.Region, bodyHash, o.now()); err != nil {
			kmsError(w, 400, "InvalidSignatureException", err.Error())
			return
		}
		o.serveKMS(w, r, cred, body)
		return
	}
	declared := r.Header.Get("X-Amz-Content-Sha256")
	switch {
	case declared == "UNSIGNED-PAYLOAD":
	case strings.HasPrefix(declared, "STREAMING-"):
		s3Error(w, 400, "NotImplemented", "aws-chunked payloads are not supported by this fixture")
		return
	case declared != bodyHash:
		s3Error(w, 400, "XAmzContentSHA256Mismatch", "the signed payload hash does not match the body")
		return
	}
	if err := verifySigV4(r, auth, cred.SecretKey, o.cfg.Region, "", o.now()); err != nil {
		s3Error(w, 403, "SignatureDoesNotMatch", err.Error())
		return
	}
	o.serveS3(w, r, cred, body)
}

func allowed(c ObjectStoreCredential, action string) bool {
	for _, a := range c.Allow {
		if a == action || a == "s3:*" && strings.HasPrefix(action, "s3:") {
			return true
		}
	}
	return false
}

func (o *ObjectStore) serveS3(w http.ResponseWriter, r *http.Request, cred ObjectStoreCredential, body []byte) {
	path := strings.TrimPrefix(r.URL.Path, "/")
	bucketName, key, _ := strings.Cut(path, "/")
	q := r.URL.Query()
	op, action := s3Operation(r.Method, key, q)
	o.mu.Lock()
	defer o.mu.Unlock()
	rec := FixtureOp{Op: op, AccessKey: cred.AccessKey, Bucket: bucketName, Key: key, VersionID: q.Get("versionId")}
	status := 200
	defer func() { rec.Status = status; o.record(rec) }()
	fail := func(st int, code, msg string) { status = st; s3Error(w, st, code, msg) }
	b := o.buckets[bucketName]
	if b == nil {
		fail(404, "NoSuchBucket", "no such bucket")
		return
	}
	if !allowed(cred, action) {
		fail(403, "AccessDenied", "credential may not "+action)
		return
	}
	scoped := key
	if key == "" {
		scoped = q.Get("prefix")
	}
	// Bucket configuration reads and multipart-upload listing are bucket-level.
	// AWS does not support s3:prefix on ListBucketMultipartUploads; granting
	// that action discloses upload metadata for the bucket. Object operations
	// and the other list actions still enforce the credential's prefix.
	bucketConfig := op == "GetBucketVersioning" || op == "GetBucketLifecycleConfiguration" || op == "GetObjectLockConfiguration" || op == "GetBucketEncryption"
	if !bucketConfig && op != "ListMultipartUploads" && !strings.HasPrefix(scoped, cred.Prefix) {
		fail(403, "AccessDenied", "outside the credential's prefix")
		return
	}
	if patterns, ok := cred.Resources[action]; ok && key != "" {
		matched := false
		for _, p := range patterns {
			matched = matched || resourceMatch(p, key)
		}
		if !matched {
			fail(403, "AccessDenied", "credential may not "+action+" on this key")
			return
		}
	}
	// Like AWS, a credential without ListBucket cannot distinguish a missing
	// object/version from denied access through HEAD or GET alone. The S3
	// adapter may disambiguate using a separately authorized version listing.
	if (op == "HeadObject" || op == "GetObject") && !allowed(cred, "s3:ListBucket") {
		present := false
		if id := q.Get("versionId"); id != "" {
			for _, v := range b.versions[key] {
				present = present || v.id == id
			}
		} else if v := latest(b.versions[key]); v != nil {
			present = !v.deleteMark
		}
		if !present {
			fail(403, "AccessDenied", "missing object is not disclosed without ListBucket")
			return
		}
	}
	var drop bool
	if f := o.takeFault(op, key); f != nil {
		rec.Fault = f.Mode
		switch f.Mode {
		case "fail":
			st, code := f.Status, f.Code
			if st == 0 {
				st, code = 503, "SlowDown"
			}
			fail(st, code, "injected fault")
			return
		case "delay":
			o.mu.Unlock()
			time.Sleep(time.Duration(f.DelayMS) * time.Millisecond)
			o.mu.Lock()
		case "drop_after_commit":
			drop = true
		}
	}
	if drop {
		// Commit fully, then lose the response.
		o.s3Do(op, b, key, q, r, body, httptestRecorder{})
		status = 0
		dropConnection(w)
		return
	}
	status = o.s3Do(op, b, key, q, r, body, w)
}

// httptestRecorder discards a response (the commit-then-drop fault).
type httptestRecorder struct{}

func (httptestRecorder) Header() http.Header         { return http.Header{} }
func (httptestRecorder) Write(p []byte) (int, error) { return len(p), nil }
func (httptestRecorder) WriteHeader(int)             {}

func s3Operation(method, key string, q url.Values) (op, action string) {
	has := func(k string) bool { _, ok := q[k]; return ok }
	switch {
	case key == "" && method == "GET" && has("versioning"):
		return "GetBucketVersioning", "s3:GetBucketVersioning"
	case key == "" && method == "GET" && has("lifecycle"):
		return "GetBucketLifecycleConfiguration", "s3:GetLifecycleConfiguration"
	case key == "" && method == "GET" && has("object-lock"):
		return "GetObjectLockConfiguration", "s3:GetBucketObjectLockConfiguration"
	case key == "" && method == "GET" && has("encryption"):
		return "GetBucketEncryption", "s3:GetEncryptionConfiguration"
	case key == "" && method == "GET" && has("versions"):
		return "ListObjectVersions", "s3:ListBucketVersions"
	case key == "" && method == "GET" && has("uploads"):
		return "ListMultipartUploads", "s3:ListBucketMultipartUploads"
	case key == "" && method == "GET":
		return "ListObjectsV2", "s3:ListBucket"
	case method == "POST" && has("uploads"):
		return "CreateMultipartUpload", "s3:PutObject"
	case method == "PUT" && has("uploadId"):
		return "UploadPart", "s3:PutObject"
	case method == "POST" && has("uploadId"):
		return "CompleteMultipartUpload", "s3:PutObject"
	case method == "DELETE" && has("uploadId"):
		return "AbortMultipartUpload", "s3:AbortMultipartUpload"
	case method == "GET" && has("uploadId"):
		return "ListParts", "s3:ListMultipartUploadParts"
	case method == "PUT" && has("retention"):
		return "PutObjectRetention", "s3:PutObjectRetention"
	case method == "PUT":
		return "PutObject", "s3:PutObject"
	case (method == "GET" || method == "HEAD") && has("versionId"):
		return map[string]string{"GET": "GetObject", "HEAD": "HeadObject"}[method], "s3:GetObjectVersion"
	case method == "GET" || method == "HEAD":
		return map[string]string{"GET": "GetObject", "HEAD": "HeadObject"}[method], "s3:GetObject"
	case method == "DELETE" && has("versionId"):
		return "DeleteObjectVersion", "s3:DeleteObjectVersion"
	case method == "DELETE":
		return "DeleteObject", "s3:DeleteObject"
	}
	return "Unknown", "s3:Unknown"
}

func latest(vs []*fxVersion) *fxVersion {
	if len(vs) == 0 {
		return nil
	}
	return vs[len(vs)-1]
}

func etagOf(data []byte) string {
	s := md5.Sum(data)
	return `"` + hex.EncodeToString(s[:]) + `"`
}

func versionHeaders(w http.ResponseWriter, v *fxVersion) {
	w.Header().Set("ETag", v.etag)
	w.Header().Set("x-amz-version-id", v.id)
	w.Header().Set("Last-Modified", v.modified.Format(http.TimeFormat))
	if v.sha256 != "" {
		w.Header().Set("x-amz-checksum-sha256", v.sha256)
	}
}

func writeXML(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(200)
	io.WriteString(w, xml.Header)
	xml.NewEncoder(w).Encode(v)
}

// s3Do performs one operation and returns the HTTP status it wrote.
func (o *ObjectStore) s3Do(op string, b *fxBucket, key string, q url.Values, r *http.Request, body []byte, w http.ResponseWriter) int {
	fail := func(st int, code, msg string) int { s3Error(w, st, code, msg); return st }
	now := o.now()
	switch op {
	case "GetBucketVersioning":
		writeXML(w, struct {
			XMLName xml.Name `xml:"VersioningConfiguration"`
			Status  string   `xml:"Status,omitempty"`
		}{Status: b.cfg.Versioning})
	case "GetBucketLifecycleConfiguration":
		if len(b.cfg.Lifecycle) == 0 {
			return fail(404, "NoSuchLifecycleConfiguration", "no lifecycle configuration")
		}
		type exp struct {
			Days int `xml:"Days,omitempty"`
		}
		type nexp struct {
			NoncurrentDays int `xml:"NoncurrentDays,omitempty"`
		}
		type rule struct {
			ID     string `xml:"ID"`
			Filter struct {
				Prefix string `xml:"Prefix"`
			} `xml:"Filter"`
			Status                      string `xml:"Status"`
			Expiration                  *exp   `xml:"Expiration,omitempty"`
			NoncurrentVersionExpiration *nexp  `xml:"NoncurrentVersionExpiration,omitempty"`
		}
		var rules []rule
		for _, lr := range b.cfg.Lifecycle {
			ru := rule{ID: lr.ID, Status: "Enabled"}
			ru.Filter.Prefix = lr.Prefix
			if lr.ExpirationDays > 0 {
				ru.Expiration = &exp{Days: lr.ExpirationDays}
			}
			if lr.NoncurrentDays > 0 {
				ru.NoncurrentVersionExpiration = &nexp{NoncurrentDays: lr.NoncurrentDays}
			}
			rules = append(rules, ru)
		}
		writeXML(w, struct {
			XMLName xml.Name `xml:"LifecycleConfiguration"`
			Rules   []rule   `xml:"Rule"`
		}{Rules: rules})
	case "GetObjectLockConfiguration":
		if !b.cfg.ObjectLock {
			return fail(404, "ObjectLockConfigurationNotFoundError", "object lock is not enabled")
		}
		type lockRule struct {
			Default *ObjectStoreDefaultRetention `xml:"DefaultRetention,omitempty"`
		}
		var rule *lockRule
		if b.cfg.DefaultRetention != nil {
			rule = &lockRule{Default: b.cfg.DefaultRetention}
		}
		writeXML(w, struct {
			XMLName           xml.Name  `xml:"ObjectLockConfiguration"`
			ObjectLockEnabled string    `xml:"ObjectLockEnabled"`
			Rule              *lockRule `xml:"Rule,omitempty"`
		}{ObjectLockEnabled: "Enabled", Rule: rule})
	case "GetBucketEncryption":
		type encryptionDefault struct {
			Algorithm string `xml:"SSEAlgorithm"`
			KMSKeyID  string `xml:"KMSMasterKeyID,omitempty"`
		}
		type encryptionRule struct {
			Default   encryptionDefault `xml:"ApplyServerSideEncryptionByDefault"`
			BucketKey bool              `xml:"BucketKeyEnabled"`
			Blocked   []string          `xml:"BlockedEncryptionTypes>EncryptionType,omitempty"`
		}
		algorithm := b.cfg.Encryption
		if algorithm == "" {
			algorithm = "AES256"
		}
		writeXML(w, struct {
			XMLName xml.Name       `xml:"ServerSideEncryptionConfiguration"`
			Rule    encryptionRule `xml:"Rule"`
		}{Rule: encryptionRule{Default: encryptionDefault{Algorithm: algorithm, KMSKeyID: b.cfg.EncryptionKeyID}, BucketKey: b.cfg.BucketKeyEnabled, Blocked: b.cfg.BlockedEncryptionTypes}})
	case "PutObject":
		if q.Get("x-id") == "CopyObject" || r.Header.Get("X-Amz-Copy-Source") != "" {
			return fail(501, "NotImplemented", "copy is not supported")
		}
		if sum := r.Header.Get("x-amz-checksum-sha256"); sum != "" {
			got := sha256.Sum256(body)
			if base64.StdEncoding.EncodeToString(got[:]) != sum {
				return fail(400, "BadDigest", "x-amz-checksum-sha256 does not match the body")
			}
		}
		if r.Header.Get("If-None-Match") == "*" {
			if l := latest(b.versions[key]); l != nil && !l.deleteMark {
				return fail(412, "PreconditionFailed", "an object already exists at this key")
			}
		}
		v := o.putVersion(b, key, body, r.Header.Get("x-amz-checksum-sha256"), now)
		versionHeaders(w, v)
		w.WriteHeader(200)
	case "GetObject", "HeadObject":
		vs := b.versions[key]
		var v *fxVersion
		if id := q.Get("versionId"); id != "" {
			for _, c := range vs {
				if c.id == id {
					v = c
				}
			}
			if v == nil {
				return fail(404, "NoSuchVersion", "no such version")
			}
		} else if v = latest(vs); v == nil || v.deleteMark {
			return fail(404, "NoSuchKey", "no such key")
		}
		if v.deleteMark {
			w.Header().Set("x-amz-delete-marker", "true")
			return fail(405, "MethodNotAllowed", "the version is a delete marker")
		}
		versionHeaders(w, v)
		data := v.data
		status := 200
		if rg := r.Header.Get("Range"); rg != "" && op == "GetObject" {
			start, end, ok := parseRange(rg, int64(len(data)))
			if !ok {
				return fail(416, "InvalidRange", "range not satisfiable")
			}
			w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, len(data)))
			data = data[start : end+1]
			status = 206
			w.Header().Del("x-amz-checksum-sha256")
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(data)))
		w.Header().Set("Accept-Ranges", "bytes")
		w.WriteHeader(status)
		if op == "GetObject" {
			w.Write(data)
		}
		return status
	case "ListObjectVersions":
		prefix := q.Get("prefix")
		type ver struct {
			Key          string `xml:"Key"`
			VersionID    string `xml:"VersionId"`
			IsLatest     bool   `xml:"IsLatest"`
			LastModified string `xml:"LastModified"`
			ETag         string `xml:"ETag,omitempty"`
			Size         int    `xml:"Size,omitempty"`
		}
		var versions, markers []ver
		keys := make([]string, 0, len(b.versions))
		for k := range b.versions {
			if strings.HasPrefix(k, prefix) {
				keys = append(keys, k)
			}
		}
		sort.Strings(keys)
		for _, k := range keys {
			vs := b.versions[k]
			for i := len(vs) - 1; i >= 0; i-- {
				v := vs[i]
				e := ver{Key: k, VersionID: v.id, IsLatest: i == len(vs)-1, LastModified: v.modified.Format(time.RFC3339Nano)}
				if v.deleteMark {
					markers = append(markers, e)
					continue
				}
				e.ETag, e.Size = v.etag, len(v.data)
				versions = append(versions, e)
			}
		}
		writeXML(w, struct {
			XMLName     xml.Name `xml:"ListVersionsResult"`
			Name        string   `xml:"Name"`
			Prefix      string   `xml:"Prefix"`
			IsTruncated bool     `xml:"IsTruncated"`
			Versions    []ver    `xml:"Version"`
			Markers     []ver    `xml:"DeleteMarker"`
		}{Name: b.cfg.Name, Prefix: prefix, Versions: versions, Markers: markers})
	case "ListObjectsV2":
		prefix := q.Get("prefix")
		type obj struct {
			Key  string `xml:"Key"`
			Size int    `xml:"Size"`
			ETag string `xml:"ETag"`
		}
		var objs []obj
		keys := make([]string, 0, len(b.versions))
		for k, vs := range b.versions {
			if l := latest(vs); strings.HasPrefix(k, prefix) && l != nil && !l.deleteMark {
				keys = append(keys, k)
			}
		}
		sort.Strings(keys)
		for _, k := range keys {
			l := latest(b.versions[k])
			objs = append(objs, obj{Key: k, Size: len(l.data), ETag: l.etag})
		}
		writeXML(w, struct {
			XMLName     xml.Name `xml:"ListBucketResult"`
			Name        string   `xml:"Name"`
			Prefix      string   `xml:"Prefix"`
			KeyCount    int      `xml:"KeyCount"`
			IsTruncated bool     `xml:"IsTruncated"`
			Contents    []obj    `xml:"Contents"`
		}{Name: b.cfg.Name, Prefix: prefix, KeyCount: len(objs), Contents: objs})
	case "DeleteObjectVersion":
		id := q.Get("versionId")
		vs := b.versions[key]
		for i, v := range vs {
			if v.id != id {
				continue
			}
			if now.Before(v.lockedUntil) && r.Header.Get("x-amz-bypass-governance-retention") != "true" {
				return fail(403, "AccessDenied", "the version is locked by its retention")
			}
			b.versions[key] = append(vs[:i], vs[i+1:]...)
			if len(b.versions[key]) == 0 {
				delete(b.versions, key)
			}
			w.Header().Set("x-amz-version-id", id)
			w.WriteHeader(204)
			return 204
		}
		w.Header().Set("x-amz-version-id", id)
		w.WriteHeader(204) // deleting an absent version succeeds in S3
		return 204
	case "DeleteObject":
		if b.cfg.Versioning == "" {
			delete(b.versions, key)
			w.WriteHeader(204)
			return 204
		}
		v := &fxVersion{id: o.newID("v"), deleteMark: true, modified: now}
		b.versions[key] = append(b.versions[key], v)
		w.Header().Set("x-amz-delete-marker", "true")
		w.Header().Set("x-amz-version-id", v.id)
		w.WriteHeader(204)
		return 204
	case "PutObjectRetention":
		return fail(501, "NotImplemented", "set retention through the fixture control API")
	case "CreateMultipartUpload":
		u := &fxUpload{bucket: b.cfg.Name, key: key, id: o.newID("u"), parts: map[int]*fxPart{}, initiated: now}
		o.uploads[u.id] = u
		writeXML(w, struct {
			XMLName  xml.Name `xml:"InitiateMultipartUploadResult"`
			Bucket   string   `xml:"Bucket"`
			Key      string   `xml:"Key"`
			UploadID string   `xml:"UploadId"`
		}{Bucket: u.bucket, Key: key, UploadID: u.id})
	case "UploadPart":
		u := o.uploads[q.Get("uploadId")]
		if u == nil || u.key != key {
			return fail(404, "NoSuchUpload", "no such upload")
		}
		n, err := strconv.Atoi(q.Get("partNumber"))
		if err != nil || n < 1 || n > 10000 {
			return fail(400, "InvalidArgument", "part number")
		}
		sum := sha256.Sum256(body)
		if c := r.Header.Get("x-amz-checksum-sha256"); c != "" && c != base64.StdEncoding.EncodeToString(sum[:]) {
			return fail(400, "BadDigest", "part checksum does not match")
		}
		p := &fxPart{data: body, etag: etagOf(body), sha256: sum[:]}
		u.parts[n] = p
		w.Header().Set("ETag", p.etag)
		w.Header().Set("x-amz-checksum-sha256", base64.StdEncoding.EncodeToString(sum[:]))
		w.WriteHeader(200)
	case "ListParts":
		u := o.uploads[q.Get("uploadId")]
		if u == nil || u.key != key {
			return fail(404, "NoSuchUpload", "no such upload")
		}
		type part struct {
			PartNumber     int    `xml:"PartNumber"`
			ETag           string `xml:"ETag"`
			Size           int    `xml:"Size"`
			ChecksumSHA256 string `xml:"ChecksumSHA256"`
		}
		var parts []part
		var nums []int
		for n := range u.parts {
			nums = append(nums, n)
		}
		sort.Ints(nums)
		for _, n := range nums {
			p := u.parts[n]
			parts = append(parts, part{PartNumber: n, ETag: p.etag, Size: len(p.data), ChecksumSHA256: base64.StdEncoding.EncodeToString(p.sha256)})
		}
		writeXML(w, struct {
			XMLName  xml.Name `xml:"ListPartsResult"`
			Bucket   string   `xml:"Bucket"`
			Key      string   `xml:"Key"`
			UploadID string   `xml:"UploadId"`
			Parts    []part   `xml:"Part"`
		}{Bucket: u.bucket, Key: key, UploadID: u.id, Parts: parts})
	case "CompleteMultipartUpload":
		u := o.uploads[q.Get("uploadId")]
		if u == nil || u.key != key {
			return fail(404, "NoSuchUpload", "no such upload")
		}
		var req struct {
			Parts []struct {
				PartNumber     int    `xml:"PartNumber"`
				ETag           string `xml:"ETag"`
				ChecksumSHA256 string `xml:"ChecksumSHA256"`
			} `xml:"Part"`
		}
		if err := xml.Unmarshal(body, &req); err != nil || len(req.Parts) == 0 {
			return fail(400, "MalformedXML", "complete request")
		}
		var data []byte
		var sums []byte
		last := 0
		for i, p := range req.Parts {
			part := u.parts[p.PartNumber]
			if part == nil || p.PartNumber <= last || part.etag != p.ETag {
				return fail(400, "InvalidPart", "part missing, out of order or changed")
			}
			if p.ChecksumSHA256 != "" && p.ChecksumSHA256 != base64.StdEncoding.EncodeToString(part.sha256) {
				return fail(400, "InvalidPart", "part checksum differs")
			}
			if i < len(req.Parts)-1 && len(part.data) < 5<<20 {
				return fail(400, "EntityTooSmall", "parts other than the last must be at least 5 MiB")
			}
			last = p.PartNumber
			data = append(data, part.data...)
			sums = append(sums, part.sha256...)
		}
		if r.Header.Get("If-None-Match") == "*" {
			if l := latest(b.versions[key]); l != nil && !l.deleteMark {
				return fail(412, "PreconditionFailed", "an object already exists at this key")
			}
		}
		composite := sha256.Sum256(sums)
		checksum := base64.StdEncoding.EncodeToString(composite[:]) + "-" + strconv.Itoa(len(req.Parts))
		v := o.putVersion(b, key, data, checksum, now)
		v.etag = multipartETag(req.Parts, u)
		delete(o.uploads, u.id)
		w.Header().Set("x-amz-version-id", v.id)
		writeXML(w, struct {
			XMLName        xml.Name `xml:"CompleteMultipartUploadResult"`
			Bucket         string   `xml:"Bucket"`
			Key            string   `xml:"Key"`
			ETag           string   `xml:"ETag"`
			ChecksumSHA256 string   `xml:"ChecksumSHA256"`
		}{Bucket: b.cfg.Name, Key: key, ETag: v.etag, ChecksumSHA256: checksum})
	case "AbortMultipartUpload":
		u := o.uploads[q.Get("uploadId")]
		if u == nil || u.key != key {
			return fail(404, "NoSuchUpload", "no such upload")
		}
		delete(o.uploads, u.id)
		w.WriteHeader(204)
		return 204
	case "ListMultipartUploads":
		prefix := q.Get("prefix")
		type up struct {
			Key       string `xml:"Key"`
			UploadID  string `xml:"UploadId"`
			Initiated string `xml:"Initiated"`
		}
		var ups []up
		for _, u := range o.uploads {
			if u.bucket == b.cfg.Name && strings.HasPrefix(u.key, prefix) {
				ups = append(ups, up{Key: u.key, UploadID: u.id, Initiated: u.initiated.Format(time.RFC3339Nano)})
			}
		}
		sort.Slice(ups, func(i, j int) bool { return ups[i].Key+ups[i].UploadID < ups[j].Key+ups[j].UploadID })
		writeXML(w, struct {
			XMLName     xml.Name `xml:"ListMultipartUploadsResult"`
			Bucket      string   `xml:"Bucket"`
			Prefix      string   `xml:"Prefix"`
			IsTruncated bool     `xml:"IsTruncated"`
			Uploads     []up     `xml:"Upload"`
		}{Bucket: b.cfg.Name, Prefix: prefix, Uploads: ups})
	default:
		return fail(501, "NotImplemented", "operation not supported by the fixture")
	}
	return 200
}

func multipartETag(parts []struct {
	PartNumber     int    `xml:"PartNumber"`
	ETag           string `xml:"ETag"`
	ChecksumSHA256 string `xml:"ChecksumSHA256"`
}, u *fxUpload) string {
	h := md5.New()
	for _, p := range parts {
		d := md5.Sum(u.parts[p.PartNumber].data)
		h.Write(d[:])
	}
	return `"` + hex.EncodeToString(h.Sum(nil)) + "-" + strconv.Itoa(len(parts)) + `"`
}

func (o *ObjectStore) putVersion(b *fxBucket, key string, data []byte, checksum string, now time.Time) *fxVersion {
	if checksum == "" {
		s := sha256.Sum256(data)
		checksum = base64.StdEncoding.EncodeToString(s[:])
	}
	v := &fxVersion{id: o.newID("v"), data: append([]byte(nil), data...), etag: etagOf(data), sha256: checksum, modified: now}
	if b.cfg.Versioning != "Enabled" {
		v.id = "null"
		b.versions[key] = []*fxVersion{v}
		return v
	}
	b.versions[key] = append(b.versions[key], v)
	return v
}

func parseRange(h string, size int64) (int64, int64, bool) {
	spec, ok := strings.CutPrefix(h, "bytes=")
	if !ok {
		return 0, 0, false
	}
	a, b, ok := strings.Cut(spec, "-")
	if !ok {
		return 0, 0, false
	}
	start, err1 := strconv.ParseInt(a, 10, 64)
	end, err2 := strconv.ParseInt(b, 10, 64)
	if b == "" {
		end, err2 = size-1, nil
	}
	if err1 != nil || err2 != nil || start < 0 || start > end || start >= size {
		return 0, 0, false
	}
	if end >= size {
		end = size - 1
	}
	return start, end, true
}

// KMS: the JSON 1.1 protocol (X-Amz-Target: TrentService.<Operation>).

func (o *ObjectStore) serveKMS(w http.ResponseWriter, r *http.Request, cred ObjectStoreCredential, body []byte) {
	op := strings.TrimPrefix(r.Header.Get("X-Amz-Target"), "TrentService.")
	var req struct {
		KeyID             string            `json:"KeyId"`
		KeySpec           string            `json:"KeySpec"`
		NumberOfBytes     int               `json:"NumberOfBytes"`
		EncryptionContext map[string]string `json:"EncryptionContext"`
		CiphertextBlob    []byte            `json:"CiphertextBlob"`
	}
	json.Unmarshal(body, &req)
	o.mu.Lock()
	defer o.mu.Unlock()
	rec := FixtureOp{Op: "kms:" + op, AccessKey: cred.AccessKey, Key: req.KeyID}
	status := 200
	defer func() { rec.Status = status; o.record(rec) }()
	fail := func(st int, typ, msg string) { status = st; kmsError(w, st, typ, msg) }
	if f := o.takeFault("kms:"+op, req.KeyID); f != nil {
		rec.Fault = f.Mode
		code := f.Code
		if code == "" {
			code = "KMSInternalException"
		}
		st := f.Status
		if st == 0 {
			st = 500
		}
		fail(st, code, "injected fault")
		return
	}
	keyID := req.KeyID
	if op == "Decrypt" && len(req.CiphertextBlob) > 0 {
		arn, _, ok := splitBlob(req.CiphertextBlob)
		if !ok {
			fail(400, "InvalidCiphertextException", "ciphertext is not from this fixture")
			return
		}
		if keyID != "" && keyID != arn {
			fail(400, "IncorrectKeyException", "ciphertext was encrypted under another key")
			return
		}
		keyID = arn
	}
	k := o.kms[keyID]
	if k == nil {
		fail(400, "NotFoundException", "key not found")
		return
	}
	action := "kms:" + op
	ok := false
	for _, a := range cred.Allow {
		if a == action {
			ok = true
		}
	}
	permitted := false
	for _, a := range cred.KMSKeys {
		if a == keyID {
			permitted = true
		}
	}
	for ck, cv := range cred.RequireContext {
		if req.EncryptionContext[ck] != cv && op != "DescribeKey" {
			permitted = false
		}
	}
	if !ok || !permitted {
		fail(400, "AccessDeniedException", "credential may not "+action+" with this key and context")
		return
	}
	if !k.cfg.Enabled && op != "DescribeKey" {
		fail(400, "DisabledException", "key is disabled")
		return
	}
	w.Header().Set("Content-Type", "application/x-amz-json-1.1")
	switch op {
	case "DescribeKey":
		state := "Enabled"
		if !k.cfg.Enabled {
			state = "Disabled"
		}
		json.NewEncoder(w).Encode(map[string]any{"KeyMetadata": map[string]any{"KeyId": keyID, "Arn": keyID, "Enabled": k.cfg.Enabled, "KeyState": state, "KeyUsage": "ENCRYPT_DECRYPT", "KeySpec": "SYMMETRIC_DEFAULT"}})
	case "GenerateDataKey":
		n := 32
		if req.KeySpec == "AES_128" {
			n = 16
		} else if req.NumberOfBytes > 0 {
			n = req.NumberOfBytes
		}
		plain := make([]byte, n)
		rand.Read(plain)
		blob, err := k.seal(keyID, plain, req.EncryptionContext)
		if err != nil {
			fail(500, "KMSInternalException", err.Error())
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"KeyId": keyID, "Plaintext": plain, "CiphertextBlob": blob})
	case "Decrypt":
		plain, err := k.open(req.CiphertextBlob, req.EncryptionContext)
		if err != nil {
			fail(400, "InvalidCiphertextException", "ciphertext or encryption context does not authenticate")
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"KeyId": keyID, "Plaintext": plain, "EncryptionAlgorithm": "SYMMETRIC_DEFAULT"})
	default:
		fail(400, "UnsupportedOperationException", "operation not supported by the fixture")
	}
}

func contextAAD(ctx map[string]string) []byte {
	keys := make([]string, 0, len(ctx))
	for k := range ctx {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b bytes.Buffer
	for _, k := range keys {
		fmt.Fprintf(&b, "%d:%s=%d:%s;", len(k), k, len(ctx[k]), ctx[k])
	}
	return b.Bytes()
}

// A fixture ciphertext blob: "fxkms1" | len(arn) | arn | nonce | sealed.
func (k *fxKMSKey) seal(arn string, plain []byte, ctx map[string]string) ([]byte, error) {
	block, _ := aes.NewCipher(k.key)
	aead, _ := cipher.NewGCM(block)
	nonce := make([]byte, aead.NonceSize())
	rand.Read(nonce)
	blob := []byte("fxkms1")
	blob = append(blob, byte(len(arn)>>8), byte(len(arn)))
	blob = append(blob, arn...)
	blob = append(blob, nonce...)
	return aead.Seal(blob, nonce, plain, append([]byte(arn+"\x00"), contextAAD(ctx)...)), nil
}

func splitBlob(blob []byte) (arn string, rest []byte, ok bool) {
	if len(blob) < 8 || string(blob[:6]) != "fxkms1" {
		return "", nil, false
	}
	n := int(blob[6])<<8 | int(blob[7])
	if len(blob) < 8+n {
		return "", nil, false
	}
	return string(blob[8 : 8+n]), blob[8+n:], true
}

func (k *fxKMSKey) open(blob []byte, ctx map[string]string) ([]byte, error) {
	arn, rest, ok := splitBlob(blob)
	if !ok {
		return nil, errors.New("blob")
	}
	block, _ := aes.NewCipher(k.key)
	aead, _ := cipher.NewGCM(block)
	if len(rest) < aead.NonceSize() {
		return nil, errors.New("blob")
	}
	return aead.Open(nil, rest[:aead.NonceSize()], rest[aead.NonceSize():], append([]byte(arn+"\x00"), contextAAD(ctx)...))
}

// Control API (/__fixture/, bearer admin token): faults, key state,
// versioning, retention locks, the operation log and object listings.

func (o *ObjectStore) serveControl(w http.ResponseWriter, r *http.Request) {
	tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if o.admin == "" || subtle.ConstantTimeCompare([]byte(tok), []byte(o.admin)) != 1 {
		http.Error(w, "forbidden", 403)
		return
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	switch r.URL.Path {
	case "/__fixture/faults":
		if r.Method == http.MethodDelete {
			o.faults = nil
			break
		}
		var f fxFault
		if err := json.NewDecoder(r.Body).Decode(&f); err != nil || f.Op == "" || f.Count < 1 {
			http.Error(w, "fault needs op, mode and count", 400)
			return
		}
		o.faults = append(o.faults, &f)
	case "/__fixture/kms-key":
		var req struct {
			ARN     string `json:"arn"`
			Enabled bool   `json:"enabled"`
		}
		json.NewDecoder(r.Body).Decode(&req)
		k := o.kms[req.ARN]
		if k == nil {
			http.Error(w, "unknown key", 404)
			return
		}
		k.cfg.Enabled = req.Enabled
	case "/__fixture/versioning":
		var req struct {
			Bucket, Status string
		}
		json.NewDecoder(r.Body).Decode(&req)
		if b := o.buckets[req.Bucket]; b != nil {
			b.cfg.Versioning = req.Status
		}
	case "/__fixture/lifecycle":
		var req struct {
			Bucket string            `json:"bucket"`
			Rules  []ObjectStoreRule `json:"rules"`
		}
		json.NewDecoder(r.Body).Decode(&req)
		if b := o.buckets[req.Bucket]; b != nil {
			b.cfg.Lifecycle = req.Rules
		}
	case "/__fixture/lock":
		var req struct {
			Bucket, Key, Version string
			Until                time.Time
		}
		json.NewDecoder(r.Body).Decode(&req)
		b := o.buckets[req.Bucket]
		if b == nil || !b.cfg.ObjectLock {
			http.Error(w, "bucket has no object lock", 400)
			return
		}
		for _, v := range b.versions[req.Key] {
			if v.id == req.Version {
				v.lockedUntil = req.Until
			}
		}
	case "/__fixture/log":
		json.NewEncoder(w).Encode(o.log)
	case "/__fixture/objects":
		type ver struct {
			Key, VersionID, SHA256 string
			Size                   int
			DeleteMarker, Latest   bool
		}
		b := o.buckets[r.URL.Query().Get("bucket")]
		var out []ver
		if b != nil {
			for k, vs := range b.versions {
				for i, v := range vs {
					out = append(out, ver{Key: k, VersionID: v.id, SHA256: v.sha256, Size: len(v.data), DeleteMarker: v.deleteMark, Latest: i == len(vs)-1})
				}
			}
		}
		sort.Slice(out, func(i, j int) bool { return out[i].Key+out[i].VersionID < out[j].Key+out[j].VersionID })
		var uploads []string
		for _, u := range o.uploads {
			uploads = append(uploads, u.key+" "+u.id)
		}
		sort.Strings(uploads)
		json.NewEncoder(w).Encode(map[string]any{"versions": out, "uploads": uploads})
	case "/__fixture/tamper":
		var req struct {
			Bucket, Key, Version string
			Offset               int
		}
		json.NewDecoder(r.Body).Decode(&req)
		if b := o.buckets[req.Bucket]; b != nil {
			for _, v := range b.versions[req.Key] {
				if v.id == req.Version && req.Offset < len(v.data) {
					v.data[req.Offset] ^= 1
				}
			}
		}
	default:
		http.Error(w, "unknown control path", 404)
		return
	}
}

// Serve listens on addr until the listener closes.
func (o *ObjectStore) Serve(ln net.Listener) error {
	srv := &http.Server{Handler: o, ReadHeaderTimeout: 10 * time.Second}
	return srv.Serve(ln)
}

// Control is a client for the fixture's /__fixture/ control API.
type Control struct {
	URL, Token string
}

// Do sends a control request and decodes the JSON answer into out.
func (c Control) Do(method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		data, _ := json.Marshal(in)
		body = bytes.NewReader(data)
	}
	req, err := http.NewRequest(method, c.URL+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		msg, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("fixture control %s: %d %s", path, resp.StatusCode, msg)
	}
	if out != nil {
		return json.NewDecoder(resp.Body).Decode(out)
	}
	return nil
}

// Fault injects count failures of op ("PutObject", "kms:Decrypt", "*"):
// mode fail (status/code), drop_after_commit or delay.
func (c Control) Fault(op, mode string, count, status int, code string) error {
	return c.Do("POST", "/__fixture/faults", fxFault{Op: op, Mode: mode, Count: count, Status: status, Code: code}, nil)
}

// ClearFaults removes every injected fault not yet consumed.
func (c Control) ClearFaults() error { return c.Do("DELETE", "/__fixture/faults", nil, nil) }

// SetKMSKey enables or disables a KMS key.
func (c Control) SetKMSKey(arn string, enabled bool) error {
	return c.Do("POST", "/__fixture/kms-key", map[string]any{"arn": arn, "enabled": enabled}, nil)
}

// Log returns the served operations.
func (c Control) Log() ([]FixtureOp, error) {
	var ops []FixtureOp
	return ops, c.Do("GET", "/__fixture/log", nil, &ops)
}

// FixtureVersion is one stored object version as the control API lists it.
type FixtureVersion struct {
	Key, VersionID, SHA256 string
	Size                   int
	DeleteMarker, Latest   bool
}

// Objects lists every version and incomplete upload in a bucket.
func (c Control) Objects(bucket string) (versions []FixtureVersion, uploads []string, err error) {
	var out struct {
		Versions []FixtureVersion `json:"versions"`
		Uploads  []string         `json:"uploads"`
	}
	err = c.Do("GET", "/__fixture/objects?bucket="+url.QueryEscape(bucket), nil, &out)
	return out.Versions, out.Uploads, err
}
