package backup

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/url"
	"os"
	"path"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"

	"github.com/DidrikSorensen/stabbur/internal/config"
)

// maxPutSize is the largest object a single PUT can store.
const maxPutSize = 5 << 30

// S3 is a bucket stabbur writes backups to.
type S3 struct {
	client *s3.Client
	Bucket string
	Prefix string
}

// NewS3 creates a client for the configured bucket with the given key.
func NewS3(b config.Backup, cred config.Credentials) *S3 {
	cfg := aws.Config{
		Region:      b.Region,
		Credentials: credentials.NewStaticCredentialsProvider(cred.KeyID, cred.Secret, cred.SessionToken),
		// Plain requests work with every S3-compatible service.
		RequestChecksumCalculation: aws.RequestChecksumCalculationWhenRequired,
		ResponseChecksumValidation: aws.ResponseChecksumValidationWhenRequired,
	}
	client := s3.NewFromConfig(cfg, func(o *s3.Options) {
		if b.Endpoint != "" {
			o.BaseEndpoint = aws.String(b.Endpoint)
		}
		o.UsePathStyle = b.PathStyle
	})
	return &S3{client: client, Bucket: b.Bucket, Prefix: strings.Trim(b.Prefix, "/")}
}

// Key returns the object key for an archive created at t.
func (s *S3) Key(t time.Time) string {
	return path.Join(s.Prefix, "stabbur-"+t.UTC().Format("2006-01-02T150405Z")+".tar.gz")
}

// Upload stores the archive file under key, plus key.sha256 with its checksum.
// It only needs s3:PutObject.
func (s *S3) Upload(ctx context.Context, key, file string) (sum string, err error) {
	f, err := os.Open(file)
	if err != nil {
		return "", err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return "", err
	}
	if fi.Size() > maxPutSize {
		return "", fmt.Errorf("archive is %d bytes; uploads above 5 GiB are not supported yet", fi.Size())
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	sum = hex.EncodeToString(h.Sum(nil))
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return "", err
	}
	if err := s.put(ctx, key, f, fi.Size(), "application/gzip"); err != nil {
		return "", err
	}
	line := sum + "  " + path.Base(key) + "\n"
	return sum, s.put(ctx, key+".sha256", strings.NewReader(line), int64(len(line)), "text/plain")
}

func (s *S3) put(ctx context.Context, key string, body io.Reader, size int64, ctype string) error {
	_, err := s.client.PutObject(ctx, &s3.PutObjectInput{
		Bucket:        aws.String(s.Bucket),
		Key:           aws.String(key),
		Body:          body,
		ContentLength: aws.Int64(size),
		ContentType:   aws.String(ctype),
	})
	if err != nil {
		return fmt.Errorf("upload s3://%s/%s: %w", s.Bucket, key, err)
	}
	return nil
}

// Test writes a small object to check that the key works.
func (s *S3) Test(ctx context.Context) (string, error) {
	key := path.Join(s.Prefix, "stabbur-setup-test.txt")
	body := "Written by stabbur setup to check the backup key. Safe to delete.\n"
	return key, s.put(ctx, key, strings.NewReader(body), int64(len(body)), "text/plain")
}

// Download fetches s3://bucket/key into file and checks key.sha256 when present.
func Download(ctx context.Context, b config.Backup, cred config.Credentials, rawURL, file string) error {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "s3" || u.Host == "" || len(u.Path) < 2 {
		return fmt.Errorf("%q is not an s3://bucket/key URL", rawURL)
	}
	b.Bucket = u.Host
	s := NewS3(b, cred)
	key := strings.TrimPrefix(u.Path, "/")
	out, err := s.client.GetObject(ctx, &s3.GetObjectInput{Bucket: aws.String(s.Bucket), Key: aws.String(key)})
	if err != nil {
		return fmt.Errorf("download %s: %w", rawURL, err)
	}
	defer out.Body.Close()
	f, err := os.OpenFile(file, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(f, h), out.Body); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	sumObj, err := s.client.GetObject(ctx, &s3.GetObjectInput{Bucket: aws.String(s.Bucket), Key: aws.String(key + ".sha256")})
	if err != nil {
		return nil // no checksum file (or no permission to read it): gzip's CRC still guards the content
	}
	defer sumObj.Body.Close()
	line, _ := io.ReadAll(io.LimitReader(sumObj.Body, 1024))
	want, _, _ := strings.Cut(strings.TrimSpace(string(line)), " ")
	if got := hex.EncodeToString(h.Sum(nil)); want != got {
		return fmt.Errorf("checksum mismatch for %s: archive %s, .sha256 says %s", rawURL, got, want)
	}
	return nil
}
