// Package awskms is the AWS KMS key provider (envelope encryption): each
// archive unit's payload key comes from kms:GenerateDataKey (AES_256) under
// the configured customer key, with the unit's binding as the encryption
// context, and is unwrapped with kms:Decrypt under the same context. The
// key ARN is configured, never discovered. Provider qualification against
// real AWS KMS is E03 SC-17; without it this adapter is unqualified.
package awskms

import (
	"context"
	"errors"
	"fmt"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	kmstypes "github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/aws/smithy-go"

	"github.com/drost-ai/sentry/internal/keys"
)

// Provider is the AWS KMS key provider.
type Provider struct {
	client *kms.Client
	keyARN string
}

// New creates the provider for keyARN. endpoint (optional) points the
// client at a test-only protocol fixture instead of AWS.
func New(cfg aws.Config, keyARN, endpoint string) (*Provider, error) {
	if keyARN == "" {
		return nil, errors.New("aws-kms: key ARN is required")
	}
	client := kms.NewFromConfig(cfg, func(o *kms.Options) {
		if endpoint != "" {
			o.BaseEndpoint = aws.String(endpoint)
		}
	})
	return &Provider{client: client, keyARN: keyARN}, nil
}

func (p *Provider) Kind() string   { return keys.ProviderAWSKMS }
func (p *Provider) KeyRef() string { return p.keyARN }

// classify maps KMS failures to the provider contract: a ciphertext or
// context that does not authenticate is a mismatch; everything else that
// prevents a key (denied, disabled, missing, throttled, unreachable) is
// unavailable, with the service's error code as the reason.
func classify(op string, err error) error {
	var apiErr smithy.APIError
	if errors.As(err, &apiErr) {
		switch apiErr.ErrorCode() {
		case "InvalidCiphertextException", "IncorrectKeyException":
			return keys.ErrMismatch
		}
		return &keys.ErrKeyUnavailable{Provider: keys.ProviderAWSKMS, Reason: op + ": " + apiErr.ErrorCode(), Cause: err}
	}
	return &keys.ErrKeyUnavailable{Provider: keys.ProviderAWSKMS, Reason: op + ": request failed (unreachable or interrupted)", Cause: err}
}

// GenerateDataKey returns a fresh payload key and its KMS ciphertext blob.
func (p *Provider) GenerateDataKey(ctx context.Context, b keys.Binding) ([]byte, keys.WrappedKey, error) {
	if err := b.Validate(); err != nil {
		return nil, keys.WrappedKey{}, err
	}
	out, err := p.client.GenerateDataKey(ctx, &kms.GenerateDataKeyInput{KeyId: aws.String(p.keyARN), KeySpec: kmstypes.DataKeySpecAes256, EncryptionContext: b.Map()})
	if err != nil {
		return nil, keys.WrappedKey{}, classify("GenerateDataKey", err)
	}
	if len(out.Plaintext) != 32 || len(out.CiphertextBlob) == 0 {
		return nil, keys.WrappedKey{}, fmt.Errorf("aws-kms: GenerateDataKey returned a %d-byte key", len(out.Plaintext))
	}
	return out.Plaintext, keys.WrappedKey{Provider: keys.ProviderAWSKMS, KeyRef: p.keyARN, Ciphertext: out.CiphertextBlob}, nil
}

// Unwrap decrypts a payload key under its binding.
func (p *Provider) Unwrap(ctx context.Context, w keys.WrappedKey, b keys.Binding) ([]byte, error) {
	if w.Provider != keys.ProviderAWSKMS {
		return nil, &keys.ErrKeyUnavailable{Provider: keys.ProviderAWSKMS, Reason: "the unit was wrapped by another key provider"}
	}
	out, err := p.client.Decrypt(ctx, &kms.DecryptInput{CiphertextBlob: w.Ciphertext, KeyId: aws.String(w.KeyRef), EncryptionContext: b.Map()})
	if err != nil {
		return nil, classify("Decrypt", err)
	}
	if len(out.Plaintext) != 32 {
		return nil, keys.ErrMismatch
	}
	return out.Plaintext, nil
}

// Preflight checks the key is enabled for encryption (kms:DescribeKey).
func (p *Provider) Preflight(ctx context.Context) error {
	out, err := p.client.DescribeKey(ctx, &kms.DescribeKeyInput{KeyId: aws.String(p.keyARN)})
	if err != nil {
		return classify("DescribeKey", err)
	}
	m := out.KeyMetadata
	if m == nil || !m.Enabled || m.KeyUsage != kmstypes.KeyUsageTypeEncryptDecrypt {
		return &keys.ErrKeyUnavailable{Provider: keys.ProviderAWSKMS, Reason: "key is not an enabled ENCRYPT_DECRYPT key"}
	}
	return nil
}
