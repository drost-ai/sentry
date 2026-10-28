// Package awsconf builds AWS SDK configurations for Sentry's S3 archive and
// KMS key adapters from explicit profile settings. Credentials come from a
// named source; nothing is discovered implicitly beyond what the operator
// selects, and secret values are read from owner-only files, never from
// configuration documents.
package awsconf

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/credentials/stscreds"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

// Credentials sources.
const (
	// SourceDefault uses the AWS SDK default chain (environment, shared
	// files, web identity, container and instance roles).
	SourceDefault = "default"
	// SourceStaticFile reads an owner-only JSON file
	// {"access_key_id","secret_access_key","session_token"}.
	SourceStaticFile = "static_file"
)

// Settings select a region, an optional endpoint (a test-only protocol
// fixture; AWS when empty), and credentials. RoleARN, when set, is assumed
// on top of the selected source (one role per Sentry component).
type Settings struct {
	Region          string `json:"region"`
	Endpoint        string `json:"endpoint,omitempty"`
	CredentialsFrom string `json:"credentials"`
	CredentialsFile string `json:"credentials_file,omitempty"`
	RoleARN         string `json:"role_arn,omitempty"`
	ExternalID      string `json:"external_id,omitempty"`
}

// Validate checks the settings without contacting AWS.
func (s Settings) Validate() error {
	if s.Region == "" {
		return errors.New("aws: region is required")
	}
	switch s.CredentialsFrom {
	case SourceDefault:
	case SourceStaticFile:
		if s.CredentialsFile == "" {
			return errors.New("aws: credentials_file is required with credentials static_file")
		}
	default:
		return errors.New("aws: credentials must be default or static_file")
	}
	return nil
}

type staticFile struct {
	AccessKeyID     string `json:"access_key_id"`
	SecretAccessKey string `json:"secret_access_key"`
	SessionToken    string `json:"session_token,omitempty"`
}

// Load builds an aws.Config.
func Load(ctx context.Context, s Settings, httpClient *http.Client) (aws.Config, error) {
	if err := s.Validate(); err != nil {
		return aws.Config{}, err
	}
	opts := []func(*config.LoadOptions) error{config.WithRegion(s.Region)}
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 5 * time.Minute}
	}
	opts = append(opts, config.WithHTTPClient(httpClient))
	if s.CredentialsFrom == SourceStaticFile {
		info, err := os.Stat(s.CredentialsFile)
		if err != nil {
			return aws.Config{}, fmt.Errorf("aws credentials file: %w", err)
		}
		if info.Mode().Perm()&0o077 != 0 {
			return aws.Config{}, errors.New("aws credentials file must be readable only by its owner (mode 0600)")
		}
		data, err := os.ReadFile(s.CredentialsFile)
		if err != nil {
			return aws.Config{}, err
		}
		var c staticFile
		if err := json.Unmarshal(data, &c); err != nil || c.AccessKeyID == "" || c.SecretAccessKey == "" {
			return aws.Config{}, errors.New("aws credentials file is not a valid credentials document (its content is not shown)")
		}
		opts = append(opts, config.WithCredentialsProvider(credentials.NewStaticCredentialsProvider(c.AccessKeyID, c.SecretAccessKey, c.SessionToken)))
	}
	cfg, err := config.LoadDefaultConfig(ctx, opts...)
	if err != nil {
		return aws.Config{}, fmt.Errorf("aws configuration: %w", err)
	}
	if s.RoleARN != "" {
		client := sts.NewFromConfig(cfg, func(o *sts.Options) {
			if s.Endpoint != "" {
				o.BaseEndpoint = aws.String(s.Endpoint)
			}
		})
		cfg.Credentials = aws.NewCredentialsCache(stscreds.NewAssumeRoleProvider(client, s.RoleARN, func(o *stscreds.AssumeRoleOptions) {
			if s.ExternalID != "" {
				o.ExternalID = aws.String(s.ExternalID)
			}
			o.RoleSessionName = "drost-sentry"
		}))
	}
	return cfg, nil
}
