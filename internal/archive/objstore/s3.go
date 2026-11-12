package objstore

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"
)

// S3 is the Amazon S3 adapter (AWS SDK for Go v2). Each role uses its own
// credentials; the prefix scopes every key. Objects are created only with
// If-None-Match: * and a full-object or per-part SHA-256 checksum, read by
// exact version, and deleted only by version (retention role). Provider
// qualification against AWS is E03 SC-17.
type S3 struct {
	client *s3.Client
	bucket string
	prefix string
}

// NewS3 creates the adapter. endpoint (optional) points at a test-only
// protocol fixture (path-style addressing); empty uses AWS.
func NewS3(cfg aws.Config, bucket, prefix, endpoint string) *S3 {
	client := s3.NewFromConfig(cfg, func(o *s3.Options) {
		if endpoint != "" {
			o.BaseEndpoint = aws.String(endpoint)
			o.UsePathStyle = true
		}
		// Checksums are supplied explicitly (SHA-256 per object or part), so
		// the SDK adds none of its own and sends no chunked trailers.
		o.RequestChecksumCalculation = aws.RequestChecksumCalculationWhenRequired
		o.ResponseChecksumValidation = aws.ResponseChecksumValidationWhenRequired
	})
	return &S3{client: client, bucket: bucket, prefix: prefix}
}

func (s *S3) Kind() string { return "s3" }

func (s *S3) full(key string) string { return s.prefix + key }

func (s *S3) rel(key string) string { return strings.TrimPrefix(key, s.prefix) }

// classify maps S3 errors to the contract's errors.
func classify(op string, err error) error {
	var apiErr smithy.APIError
	if errors.As(err, &apiErr) {
		switch apiErr.ErrorCode() {
		case "PreconditionFailed":
			return ErrExists
		case "NoSuchKey", "NoSuchVersion", "NoSuchUpload", "NotFound", "MethodNotAllowed":
			return ErrNotFound
		case "AccessDenied", "Forbidden", "InvalidAccessKeyId", "SignatureDoesNotMatch":
			if strings.Contains(apiErr.ErrorMessage(), "locked") {
				return ErrLocked
			}
			return fmt.Errorf("%w: %s: %s", ErrDenied, op, apiErr.ErrorCode())
		}
		return fmt.Errorf("s3 %s: %s: %s", op, apiErr.ErrorCode(), apiErr.ErrorMessage())
	}
	return fmt.Errorf("s3 %s: %w", op, err)
}

func str(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func (s *S3) PutIfAbsent(ctx context.Context, key string, body io.ReadSeeker, size int64, checksum string) (Version, error) {
	out, err := s.client.PutObject(ctx, &s3.PutObjectInput{Bucket: aws.String(s.bucket), Key: aws.String(s.full(key)), Body: body, ContentLength: aws.Int64(size),
		ChecksumSHA256: aws.String(checksum), IfNoneMatch: aws.String("*")})
	if err != nil {
		return Version{}, classify("PutObject", err)
	}
	return Version{Key: key, VersionID: str(out.VersionId), Size: size, Checksum: str(out.ChecksumSHA256), ETag: str(out.ETag), Latest: true}, nil
}

func (s *S3) CreateUpload(ctx context.Context, key string) (string, error) {
	out, err := s.client.CreateMultipartUpload(ctx, &s3.CreateMultipartUploadInput{Bucket: aws.String(s.bucket), Key: aws.String(s.full(key)), ChecksumAlgorithm: types.ChecksumAlgorithmSha256})
	if err != nil {
		return "", classify("CreateMultipartUpload", err)
	}
	return str(out.UploadId), nil
}

func (s *S3) UploadPart(ctx context.Context, key, uploadID string, number int, body io.ReadSeeker, size int64, checksum string) (Part, error) {
	out, err := s.client.UploadPart(ctx, &s3.UploadPartInput{Bucket: aws.String(s.bucket), Key: aws.String(s.full(key)), UploadId: aws.String(uploadID),
		PartNumber: aws.Int32(int32(number)), Body: body, ContentLength: aws.Int64(size), ChecksumSHA256: aws.String(checksum)})
	if err != nil {
		return Part{}, classify("UploadPart", err)
	}
	return Part{Number: number, ETag: str(out.ETag), Size: size, Checksum: checksum}, nil
}

func (s *S3) ListParts(ctx context.Context, key, uploadID string) ([]Part, error) {
	var parts []Part
	p := s3.NewListPartsPaginator(s.client, &s3.ListPartsInput{Bucket: aws.String(s.bucket), Key: aws.String(s.full(key)), UploadId: aws.String(uploadID)})
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return nil, classify("ListParts", err)
		}
		for _, pt := range page.Parts {
			parts = append(parts, Part{Number: int(aws.ToInt32(pt.PartNumber)), ETag: str(pt.ETag), Size: aws.ToInt64(pt.Size), Checksum: str(pt.ChecksumSHA256)})
		}
	}
	return parts, nil
}

func (s *S3) CompleteUpload(ctx context.Context, key, uploadID string, parts []Part) (Version, error) {
	completed := make([]types.CompletedPart, len(parts))
	var size int64
	for i, p := range parts {
		completed[i] = types.CompletedPart{PartNumber: aws.Int32(int32(p.Number)), ETag: aws.String(p.ETag), ChecksumSHA256: aws.String(p.Checksum)}
		size += p.Size
	}
	out, err := s.client.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{Bucket: aws.String(s.bucket), Key: aws.String(s.full(key)), UploadId: aws.String(uploadID),
		MultipartUpload: &types.CompletedMultipartUpload{Parts: completed}, IfNoneMatch: aws.String("*")})
	if err != nil {
		return Version{}, classify("CompleteMultipartUpload", err)
	}
	return Version{Key: key, VersionID: str(out.VersionId), Size: size, Checksum: str(out.ChecksumSHA256), ETag: str(out.ETag), Latest: true}, nil
}

func (s *S3) AbortUpload(ctx context.Context, key, uploadID string) error {
	_, err := s.client.AbortMultipartUpload(ctx, &s3.AbortMultipartUploadInput{Bucket: aws.String(s.bucket), Key: aws.String(s.full(key)), UploadId: aws.String(uploadID)})
	if err != nil {
		return classify("AbortMultipartUpload", err)
	}
	return nil
}

func (s *S3) ListUploads(ctx context.Context, prefix string) ([]Upload, error) {
	var out []Upload
	p := s3.NewListMultipartUploadsPaginator(s.client, &s3.ListMultipartUploadsInput{Bucket: aws.String(s.bucket), Prefix: aws.String(s.full(prefix))})
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return nil, classify("ListMultipartUploads", err)
		}
		for _, u := range page.Uploads {
			out = append(out, Upload{Key: s.rel(str(u.Key)), UploadID: str(u.UploadId)})
		}
	}
	return out, nil
}

func (s *S3) Head(ctx context.Context, key, versionID string) (Version, error) {
	in := &s3.HeadObjectInput{Bucket: aws.String(s.bucket), Key: aws.String(s.full(key)), ChecksumMode: types.ChecksumModeEnabled}
	if versionID != "" {
		in.VersionId = aws.String(versionID)
	}
	out, err := s.client.HeadObject(ctx, in)
	if err != nil {
		return Version{}, s.readError(ctx, "HeadObject", key, versionID, err)
	}
	return Version{Key: key, VersionID: str(out.VersionId), Size: aws.ToInt64(out.ContentLength), Checksum: str(out.ChecksumSHA256), ETag: str(out.ETag)}, nil
}

func (s *S3) GetRange(ctx context.Context, key, versionID string, off, n int64) (io.ReadCloser, error) {
	if n <= 0 {
		return io.NopCloser(strings.NewReader("")), nil
	}
	in := &s3.GetObjectInput{Bucket: aws.String(s.bucket), Key: aws.String(s.full(key)), Range: aws.String(fmt.Sprintf("bytes=%d-%d", off, off+n-1))}
	if versionID != "" {
		in.VersionId = aws.String(versionID)
	}
	out, err := s.client.GetObject(ctx, in)
	if err != nil {
		return nil, s.readError(ctx, "GetObject", key, versionID, err)
	}
	return out.Body, nil
}

// S3 can hide absence behind 403 when a reader lacks ListBucket. Do not
// treat denial itself as absence: the separately authorized, prefix-scoped
// version listing must confirm it. Existing but unreadable versions, failed
// listings and invalid credentials keep the original denial. Pagination is
// streamed, so historical versions do not accumulate in memory here.
func (s *S3) readError(ctx context.Context, op, key, versionID string, err error) error {
	denied := classify(op, err)
	if !errors.Is(denied, ErrDenied) {
		return denied
	}
	full := s.full(key)
	p := s3.NewListObjectVersionsPaginator(s.client, &s3.ListObjectVersionsInput{
		Bucket: aws.String(s.bucket), Prefix: aws.String(full),
	})
	sawKey, currentDeleted := false, false
	for p.HasMorePages() {
		page, listErr := p.NextPage(ctx)
		if listErr != nil {
			return fmt.Errorf("%w (version absence check: %w)", denied, classify("ListObjectVersions", listErr))
		}
		if page.IsTruncated == nil || aws.ToBool(page.IsTruncated) && (str(page.NextKeyMarker) == "" || str(page.NextVersionIdMarker) == "") {
			return fmt.Errorf("%w (version absence check: incomplete pagination metadata)", denied)
		}
		for _, v := range page.Versions {
			if str(v.Key) != full {
				continue
			}
			sawKey = true
			if versionID != "" && str(v.VersionId) == versionID || versionID == "" && aws.ToBool(v.IsLatest) {
				return denied
			}
		}
		for _, v := range page.DeleteMarkers {
			if str(v.Key) != full {
				continue
			}
			sawKey = true
			if versionID != "" && str(v.VersionId) == versionID {
				return denied
			}
			currentDeleted = currentDeleted || aws.ToBool(v.IsLatest)
		}
	}
	if versionID != "" || !sawKey || currentDeleted {
		return ErrNotFound
	}
	return denied
}

func (s *S3) ListVersions(ctx context.Context, prefix string) ([]Version, error) {
	var out []Version
	p := s3.NewListObjectVersionsPaginator(s.client, &s3.ListObjectVersionsInput{Bucket: aws.String(s.bucket), Prefix: aws.String(s.full(prefix))})
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return nil, classify("ListObjectVersions", err)
		}
		for _, v := range page.Versions {
			out = append(out, Version{Key: s.rel(str(v.Key)), VersionID: str(v.VersionId), Size: aws.ToInt64(v.Size), ETag: str(v.ETag), Latest: aws.ToBool(v.IsLatest)})
		}
		for _, m := range page.DeleteMarkers {
			out = append(out, Version{Key: s.rel(str(m.Key)), VersionID: str(m.VersionId), Latest: aws.ToBool(m.IsLatest), DeleteMarker: true})
		}
	}
	return out, nil
}

func (s *S3) DeleteVersion(ctx context.Context, key, versionID string) error {
	if versionID == "" {
		return errors.New("objstore: deletion needs an exact version")
	}
	_, err := s.client.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: aws.String(s.bucket), Key: aws.String(s.full(key)), VersionId: aws.String(versionID)})
	if err != nil {
		return classify("DeleteObject", err)
	}
	return nil
}

// Preflight reads versioning, lifecycle, Object Lock defaults and encryption
// configuration (read-only; it changes nothing).
func (s *S3) Preflight(ctx context.Context) (BucketReport, error) {
	var rep BucketReport
	v, err := s.client.GetBucketVersioning(ctx, &s3.GetBucketVersioningInput{Bucket: aws.String(s.bucket)})
	if err != nil {
		return rep, classify("GetBucketVersioning", err)
	}
	rep.Versioning = string(v.Status)
	if rep.Versioning == "" {
		rep.Versioning = "Disabled"
	}
	lc, err := s.client.GetBucketLifecycleConfiguration(ctx, &s3.GetBucketLifecycleConfigurationInput{Bucket: aws.String(s.bucket)})
	var apiErr smithy.APIError
	switch {
	case err == nil:
		rep.LifecycleKnown = true
		for _, r := range lc.Rules {
			if r.Status != types.ExpirationStatusEnabled {
				continue
			}
			rule := LifecycleRule{ID: str(r.ID)}
			if r.Filter != nil {
				rule.Prefix = str(r.Filter.Prefix)
			}
			if r.Expiration != nil {
				rule.ExpirationDays = int(aws.ToInt32(r.Expiration.Days))
			}
			if r.NoncurrentVersionExpiration != nil {
				rule.NoncurrentDays = int(aws.ToInt32(r.NoncurrentVersionExpiration.NoncurrentDays))
			}
			rep.Lifecycle = append(rep.Lifecycle, rule)
		}
	case errors.As(err, &apiErr) && apiErr.ErrorCode() == "NoSuchLifecycleConfiguration":
		rep.LifecycleKnown = true
	default:
		return rep, classify("GetBucketLifecycleConfiguration", err)
	}
	ol, err := s.client.GetObjectLockConfiguration(ctx, &s3.GetObjectLockConfigurationInput{Bucket: aws.String(s.bucket)})
	switch {
	case err == nil:
		if ol.ObjectLockConfiguration == nil || ol.ObjectLockConfiguration.ObjectLockEnabled != types.ObjectLockEnabledEnabled {
			return rep, errors.New("s3 GetObjectLockConfiguration: missing or invalid Object Lock configuration")
		}
		rep.ObjectLock = ol.ObjectLockConfiguration != nil && ol.ObjectLockConfiguration.ObjectLockEnabled == types.ObjectLockEnabledEnabled
		if c := ol.ObjectLockConfiguration; c != nil && c.Rule != nil && c.Rule.DefaultRetention != nil {
			d := c.Rule.DefaultRetention
			rep.DefaultRetention = &DefaultRetention{Mode: string(d.Mode), Days: int(aws.ToInt32(d.Days)), Years: int(aws.ToInt32(d.Years))}
			if d.DefaultEventHold != nil {
				rep.DefaultRetention.EventHold = &EventHoldDuration{Days: int(aws.ToInt32(d.DefaultEventHold.Days)), Years: int(aws.ToInt32(d.DefaultEventHold.Years))}
			}
		}
	case errors.As(err, &apiErr) && apiErr.ErrorCode() == "ObjectLockConfigurationNotFoundError":
	default:
		return rep, classify("GetObjectLockConfiguration", err)
	}
	enc, err := s.client.GetBucketEncryption(ctx, &s3.GetBucketEncryptionInput{Bucket: aws.String(s.bucket)})
	if err != nil {
		return rep, classify("GetBucketEncryption", err)
	}
	if enc.ServerSideEncryptionConfiguration == nil || len(enc.ServerSideEncryptionConfiguration.Rules) == 0 {
		return rep, errors.New("s3 GetBucketEncryption: missing encryption configuration")
	}
	for _, rule := range enc.ServerSideEncryptionConfiguration.Rules {
		d := rule.ApplyServerSideEncryptionByDefault
		if d == nil || d.SSEAlgorithm == "" {
			return rep, errors.New("s3 GetBucketEncryption: missing default encryption algorithm")
		}
		r := BucketEncryption{Algorithm: string(d.SSEAlgorithm), KMSKeyID: str(d.KMSMasterKeyID), BucketKey: aws.ToBool(rule.BucketKeyEnabled)}
		if rule.BlockedEncryptionTypes != nil {
			for _, blocked := range rule.BlockedEncryptionTypes.EncryptionType {
				r.BlockedTypes = append(r.BlockedTypes, string(blocked))
			}
		}
		rep.Encryption = append(rep.Encryption, r)
	}
	rep.EncryptionKnown = true
	return rep, nil
}
