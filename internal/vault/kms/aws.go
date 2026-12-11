package kms

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/kms"
)

// AWSSettings configures AWS KMS. Credentials come from the standard AWS
// chain: an EC2 instance profile, ECS task role, EKS IRSA / Pod Identity,
// AWS_* environment variables, or AWS_SHARED_CREDENTIALS_FILE pointing at a
// Docker secret.
type AWSSettings struct {
	KeyID    string `yaml:"key_id"`   // PATCHWRIGHT_KMS_AWS_KEY_ID: key ARN, key id or alias/name
	Region   string `yaml:"region"`   // PATCHWRIGHT_KMS_AWS_REGION, default from the AWS chain (or taken from an ARN)
	Endpoint string `yaml:"endpoint"` // PATCHWRIGHT_KMS_AWS_ENDPOINT: VPC endpoint or test endpoint
}

// awsKMS is the slice of the KMS client we use (a fake in tests).
type awsKMS interface {
	Encrypt(ctx context.Context, in *kms.EncryptInput, opts ...func(*kms.Options)) (*kms.EncryptOutput, error)
	Decrypt(ctx context.Context, in *kms.DecryptInput, opts ...func(*kms.Options)) (*kms.DecryptOutput, error)
}

// AWS is a vault.Remote backed by a symmetric KMS key. Refs are
// "awskms:<key ARN>", the ARN KMS reports for each Encrypt, so an alias
// moved to another key still leaves old blobs pointing at the right one.
//
// Every call carries the encryption context below. KMS binds it into the
// ciphertext and writes it to CloudTrail, and a key policy can require it
// (kms:EncryptionContext:app = patchwright), so the key cannot be used to
// decrypt Patchwright blobs out of context.
//
// AWS's automatic key rotation keeps the same ARN and keeps old key
// material for decryption, so it needs no action here at all.
type AWS struct {
	client awsKMS
	keyID  string
	mu     sync.Mutex
	arn    string // learned from Encrypt
}

var awsContext = map[string]string{"app": "patchwright", "purpose": "vault-data-key"}

// NewAWS builds the client from the default AWS configuration.
func NewAWS(ctx context.Context, s AWSSettings) (*AWS, error) {
	if s.KeyID == "" {
		return nil, errors.New("kms awskms: set PATCHWRIGHT_KMS_AWS_KEY_ID (key ARN or alias/name)")
	}
	region := s.Region
	if region == "" && strings.HasPrefix(s.KeyID, "arn:") {
		if p := strings.Split(s.KeyID, ":"); len(p) > 3 {
			region = p[3]
		}
	}
	var opts []func(*config.LoadOptions) error
	if region != "" {
		opts = append(opts, config.WithRegion(region))
	}
	cfg, err := config.LoadDefaultConfig(ctx, opts...)
	if err != nil {
		return nil, fmt.Errorf("kms awskms: %w", err)
	}
	c := kms.NewFromConfig(cfg, func(o *kms.Options) {
		if s.Endpoint != "" {
			o.BaseEndpoint = awssdk.String(s.Endpoint)
		}
	})
	return &AWS{client: c, keyID: s.KeyID}, nil
}

func (a *AWS) Kind() string { return KindAWS }

func (a *AWS) CurrentRef() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.arn != "" {
		return KindAWS + ":" + a.arn
	}
	return KindAWS + ":" + a.keyID
}

func (a *AWS) Wrap(ctx context.Context, dataKey []byte) (string, []byte, error) {
	out, err := a.client.Encrypt(ctx, &kms.EncryptInput{
		KeyId:             awssdk.String(a.keyID),
		Plaintext:         dataKey,
		EncryptionContext: awsContext,
	})
	if err != nil {
		return "", nil, err
	}
	arn := awssdk.ToString(out.KeyId)
	if arn == "" {
		return "", nil, errors.New("KMS returned no key id")
	}
	a.mu.Lock()
	a.arn = arn
	a.mu.Unlock()
	return KindAWS + ":" + arn, out.CiphertextBlob, nil
}

func (a *AWS) Unwrap(ctx context.Context, ref string, ct []byte) ([]byte, error) {
	arn, ok := strings.CutPrefix(ref, KindAWS+":")
	if !ok || arn == "" {
		return nil, fmt.Errorf("bad awskms ref %q", ref)
	}
	// Naming the key makes KMS refuse a blob from any other key, as AWS
	// recommends.
	out, err := a.client.Decrypt(ctx, &kms.DecryptInput{
		KeyId:             awssdk.String(arn),
		CiphertextBlob:    ct,
		EncryptionContext: awsContext,
	})
	if err != nil {
		return nil, err
	}
	return out.Plaintext, nil
}

func (a *AWS) IsCurrent(ref string, _ []byte) bool { return ref == a.CurrentRef() }
