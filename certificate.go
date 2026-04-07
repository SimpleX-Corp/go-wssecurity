package wssecurity

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"os"
	"time"

	"software.sslmate.com/src/go-pkcs12"
)

// Certificate holds an X.509 certificate and its private key for signing.
type Certificate struct {
	cert       *x509.Certificate
	privateKey *rsa.PrivateKey
	derEncoded []byte // DER-encoded certificate for BinarySecurityToken
	b64Encoded string // Base64-encoded certificate (cached)
}

// LoadP12 loads a PKCS#12 certificate from a file.
func LoadP12(path, password string) (*Certificate, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return LoadP12Bytes(data, password)
}

// LoadP12Bytes loads a PKCS#12 certificate from bytes.
func LoadP12Bytes(data []byte, password string) (*Certificate, error) {
	privateKey, cert, err := pkcs12.Decode(data, password)
	if err != nil {
		return nil, ErrInvalidP12
	}

	rsaKey, ok := privateKey.(*rsa.PrivateKey)
	if !ok {
		return nil, ErrUnsupportedKeyType
	}

	return &Certificate{
		cert:       cert,
		privateKey: rsaKey,
		derEncoded: cert.Raw,
		b64Encoded: base64.StdEncoding.EncodeToString(cert.Raw),
	}, nil
}

// IsValid checks if the certificate is currently valid.
func (c *Certificate) IsValid() bool {
	if c == nil || c.cert == nil {
		return false
	}
	now := time.Now()
	return now.After(c.cert.NotBefore) && now.Before(c.cert.NotAfter)
}

// IsExpired checks if the certificate has expired.
func (c *Certificate) IsExpired() bool {
	if c == nil || c.cert == nil {
		return true
	}
	return time.Now().After(c.cert.NotAfter)
}

// NotBefore returns the certificate's validity start time.
func (c *Certificate) NotBefore() time.Time {
	if c == nil || c.cert == nil {
		return time.Time{}
	}
	return c.cert.NotBefore
}

// NotAfter returns the certificate's validity end time.
func (c *Certificate) NotAfter() time.Time {
	if c == nil || c.cert == nil {
		return time.Time{}
	}
	return c.cert.NotAfter
}

// Subject returns the certificate subject's common name.
func (c *Certificate) Subject() string {
	if c == nil || c.cert == nil {
		return ""
	}
	return c.cert.Subject.CommonName
}

// SerialNumber returns the certificate serial number as hex string.
func (c *Certificate) SerialNumber() string {
	if c == nil || c.cert == nil {
		return ""
	}
	return c.cert.SerialNumber.Text(16)
}

// Base64 returns the base64-encoded certificate for BinarySecurityToken.
func (c *Certificate) Base64() string {
	return c.b64Encoded
}

// PrivateKey returns the RSA private key.
func (c *Certificate) PrivateKey() *rsa.PrivateKey {
	return c.privateKey
}

// X509 returns the underlying X.509 certificate.
func (c *Certificate) X509() *x509.Certificate {
	return c.cert
}
