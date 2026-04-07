package wssecurity

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"math/big"
	"regexp"
	"strings"
	"testing"
	"time"

	"software.sslmate.com/src/go-pkcs12"
)

// generateTestCertificate creates a self-signed certificate for testing.
func generateTestCertificate() (*Certificate, error) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName:   "Test Certificate",
			Organization: []string{"Test Org"},
		},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &privateKey.PublicKey, privateKey)
	if err != nil {
		return nil, err
	}

	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return nil, err
	}

	return &Certificate{
		cert:       cert,
		privateKey: privateKey,
		derEncoded: certDER,
		b64Encoded: base64.StdEncoding.EncodeToString(certDER),
	}, nil
}

// generateExpiredCertificate creates an expired certificate for testing.
func generateExpiredCertificate() (*Certificate, error) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName: "Expired Certificate",
		},
		NotBefore: time.Now().Add(-48 * time.Hour),
		NotAfter:  time.Now().Add(-24 * time.Hour),
		KeyUsage:  x509.KeyUsageDigitalSignature,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &privateKey.PublicKey, privateKey)
	if err != nil {
		return nil, err
	}

	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return nil, err
	}

	return &Certificate{
		cert:       cert,
		privateKey: privateKey,
		derEncoded: certDER,
		b64Encoded: base64.StdEncoding.EncodeToString(certDER),
	}, nil
}

// Sample SOAP envelope from go-soap-builder
const sampleEnvelope = `<?xml version="1.0" encoding="UTF-8"?>
<soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope" xmlns:wcf="http://wcf.dian.colombia" xmlns:wsa="http://www.w3.org/2005/08/addressing" xmlns:wsu="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd">
  <soap:Header>
    <wsa:Action soap:mustUnderstand="1">http://wcf.dian.colombia/IWcfDianCustomerServices/GetStatus</wsa:Action>
    <wsa:To soap:mustUnderstand="1" wsu:Id="id-to-12345678-1234-1234-1234-123456789012">https://vpfe-hab.dian.gov.co/WcfDianCustomerServices.svc</wsa:To>
    <wsa:MessageID>urn:uuid:12345678-1234-1234-1234-123456789012</wsa:MessageID>
    <wsa:ReplyTo>
      <wsa:Address>http://www.w3.org/2005/08/addressing/anonymous</wsa:Address>
    </wsa:ReplyTo>
  </soap:Header>
  <soap:Body wsu:Id="id-body-12345678-1234-1234-1234-123456789012">
    <wcf:GetStatus>
      <wcf:trackId>test-track-id</wcf:trackId>
    </wcf:GetStatus>
  </soap:Body>
</soap:Envelope>`

func TestNewSigner(t *testing.T) {
	cert, err := generateTestCertificate()
	if err != nil {
		t.Fatalf("failed to generate test certificate: %v", err)
	}

	signer := NewSigner(cert)
	if signer == nil {
		t.Fatal("NewSigner returned nil")
	}
	if signer.cert != cert {
		t.Error("signer certificate mismatch")
	}
}

func TestSignNilCertificate(t *testing.T) {
	signer := NewSigner(nil)
	_, err := signer.Sign([]byte(sampleEnvelope), "id-body-123", "id-to-123")
	if err != ErrNilCertificate {
		t.Errorf("expected ErrNilCertificate, got %v", err)
	}
}

func TestSignExpiredCertificate(t *testing.T) {
	cert, err := generateExpiredCertificate()
	if err != nil {
		t.Fatalf("failed to generate expired certificate: %v", err)
	}

	signer := NewSigner(cert)
	_, err = signer.Sign([]byte(sampleEnvelope), "id-body-12345678-1234-1234-1234-123456789012", "id-to-12345678-1234-1234-1234-123456789012")
	if err != ErrCertificateExpired {
		t.Errorf("expected ErrCertificateExpired, got %v", err)
	}
}

func TestSignBodyNotFound(t *testing.T) {
	cert, err := generateTestCertificate()
	if err != nil {
		t.Fatalf("failed to generate test certificate: %v", err)
	}

	signer := NewSigner(cert)
	_, err = signer.Sign([]byte(sampleEnvelope), "nonexistent-body-id", "id-to-12345678-1234-1234-1234-123456789012")
	if err != ErrBodyNotFound {
		t.Errorf("expected ErrBodyNotFound, got %v", err)
	}
}

func TestSignToNotFound(t *testing.T) {
	cert, err := generateTestCertificate()
	if err != nil {
		t.Fatalf("failed to generate test certificate: %v", err)
	}

	signer := NewSigner(cert)
	_, err = signer.Sign([]byte(sampleEnvelope), "id-body-12345678-1234-1234-1234-123456789012", "nonexistent-to-id")
	if err != ErrToNotFound {
		t.Errorf("expected ErrToNotFound, got %v", err)
	}
}

func TestSignSuccess(t *testing.T) {
	cert, err := generateTestCertificate()
	if err != nil {
		t.Fatalf("failed to generate test certificate: %v", err)
	}

	signer := NewSigner(cert)
	signed, err := signer.Sign(
		[]byte(sampleEnvelope),
		"id-body-12345678-1234-1234-1234-123456789012",
		"id-to-12345678-1234-1234-1234-123456789012",
	)
	if err != nil {
		t.Fatalf("Sign failed: %v", err)
	}

	signedStr := string(signed)

	// Verify Security header is present
	if !strings.Contains(signedStr, "wsse:Security") {
		t.Error("Security header not found")
	}

	// Verify Timestamp is present
	if !strings.Contains(signedStr, "wsu:Timestamp") {
		t.Error("Timestamp not found")
	}

	// Verify BinarySecurityToken is present
	if !strings.Contains(signedStr, "wsse:BinarySecurityToken") {
		t.Error("BinarySecurityToken not found")
	}

	// Verify Signature is present
	if !strings.Contains(signedStr, "ds:Signature") {
		t.Error("Signature not found")
	}

	// Verify SignedInfo is present
	if !strings.Contains(signedStr, "ds:SignedInfo") {
		t.Error("SignedInfo not found")
	}

	// Verify SignatureValue is present
	if !strings.Contains(signedStr, "ds:SignatureValue") {
		t.Error("SignatureValue not found")
	}

	// Verify KeyInfo is present
	if !strings.Contains(signedStr, "ds:KeyInfo") {
		t.Error("KeyInfo not found")
	}

	// Verify References (should be 3: body, to, timestamp)
	refCount := strings.Count(signedStr, "<ds:Reference ")
	if refCount != 3 {
		t.Errorf("expected 3 References, got %d", refCount)
	}

	// Verify mustUnderstand on Security
	if !strings.Contains(signedStr, `soap:mustUnderstand="1"`) {
		t.Error("mustUnderstand not found on Security header")
	}
}

func TestSignedEnvelopeStructure(t *testing.T) {
	cert, err := generateTestCertificate()
	if err != nil {
		t.Fatalf("failed to generate test certificate: %v", err)
	}

	signer := NewSigner(cert)
	signed, err := signer.Sign(
		[]byte(sampleEnvelope),
		"id-body-12345678-1234-1234-1234-123456789012",
		"id-to-12345678-1234-1234-1234-123456789012",
	)
	if err != nil {
		t.Fatalf("Sign failed: %v", err)
	}

	// Verify the structure: Security should be inside Header
	headerStart := bytes.Index(signed, []byte("<soap:Header>"))
	headerEnd := bytes.Index(signed, []byte("</soap:Header>"))
	securityStart := bytes.Index(signed, []byte("<wsse:Security"))
	securityEnd := bytes.Index(signed, []byte("</wsse:Security>"))

	if headerStart < 0 || headerEnd < 0 {
		t.Fatal("Header not found")
	}
	if securityStart < 0 || securityEnd < 0 {
		t.Fatal("Security not found")
	}

	if securityStart < headerStart || securityEnd > headerEnd {
		t.Error("Security header is not inside soap:Header")
	}
}

func TestTimestampFormat(t *testing.T) {
	cert, err := generateTestCertificate()
	if err != nil {
		t.Fatalf("failed to generate test certificate: %v", err)
	}

	signer := NewSigner(cert)
	signed, err := signer.Sign(
		[]byte(sampleEnvelope),
		"id-body-12345678-1234-1234-1234-123456789012",
		"id-to-12345678-1234-1234-1234-123456789012",
	)
	if err != nil {
		t.Fatalf("Sign failed: %v", err)
	}

	// Check timestamp format: 2006-01-02T15:04:05.000Z
	timestampPattern := regexp.MustCompile(`<wsu:Created>(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z)</wsu:Created>`)
	match := timestampPattern.FindSubmatch(signed)
	if match == nil {
		t.Error("Created timestamp not found or invalid format")
	}

	expiresPattern := regexp.MustCompile(`<wsu:Expires>(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z)</wsu:Expires>`)
	match = expiresPattern.FindSubmatch(signed)
	if match == nil {
		t.Error("Expires timestamp not found or invalid format")
	}
}

func TestReferenceURIs(t *testing.T) {
	cert, err := generateTestCertificate()
	if err != nil {
		t.Fatalf("failed to generate test certificate: %v", err)
	}

	signer := NewSigner(cert)
	signed, err := signer.Sign(
		[]byte(sampleEnvelope),
		"id-body-12345678-1234-1234-1234-123456789012",
		"id-to-12345678-1234-1234-1234-123456789012",
	)
	if err != nil {
		t.Fatalf("Sign failed: %v", err)
	}

	signedStr := string(signed)

	// Verify body reference
	if !strings.Contains(signedStr, `URI="#id-body-12345678-1234-1234-1234-123456789012"`) {
		t.Error("Body reference URI not found")
	}

	// Verify to reference
	if !strings.Contains(signedStr, `URI="#id-to-12345678-1234-1234-1234-123456789012"`) {
		t.Error("To reference URI not found")
	}

	// Verify timestamp reference (TS-{uuid})
	tsRefPattern := regexp.MustCompile(`URI="#TS-[a-f0-9-]+"`)
	if !tsRefPattern.Match(signed) {
		t.Error("Timestamp reference URI not found")
	}
}

func TestAlgorithmURIs(t *testing.T) {
	cert, err := generateTestCertificate()
	if err != nil {
		t.Fatalf("failed to generate test certificate: %v", err)
	}

	signer := NewSigner(cert)
	signed, err := signer.Sign(
		[]byte(sampleEnvelope),
		"id-body-12345678-1234-1234-1234-123456789012",
		"id-to-12345678-1234-1234-1234-123456789012",
	)
	if err != nil {
		t.Fatalf("Sign failed: %v", err)
	}

	signedStr := string(signed)

	// Verify canonicalization algorithm
	if !strings.Contains(signedStr, AlgExcC14N) {
		t.Error("Exclusive C14N algorithm not found")
	}

	// Verify signature algorithm
	if !strings.Contains(signedStr, AlgRsaSha256) {
		t.Error("RSA-SHA256 signature algorithm not found")
	}

	// Verify digest algorithm
	if !strings.Contains(signedStr, AlgSha256) {
		t.Error("SHA256 digest algorithm not found")
	}
}

func TestSecurityTokenReference(t *testing.T) {
	cert, err := generateTestCertificate()
	if err != nil {
		t.Fatalf("failed to generate test certificate: %v", err)
	}

	signer := NewSigner(cert)
	signed, err := signer.Sign(
		[]byte(sampleEnvelope),
		"id-body-12345678-1234-1234-1234-123456789012",
		"id-to-12345678-1234-1234-1234-123456789012",
	)
	if err != nil {
		t.Fatalf("Sign failed: %v", err)
	}

	signedStr := string(signed)

	// Verify SecurityTokenReference
	if !strings.Contains(signedStr, "wsse:SecurityTokenReference") {
		t.Error("SecurityTokenReference not found")
	}

	// Verify it references the BinarySecurityToken
	tokenIDPattern := regexp.MustCompile(`wsu:Id="(X509-[a-f0-9-]+)"`)
	tokenMatch := tokenIDPattern.FindStringSubmatch(signedStr)
	if tokenMatch == nil {
		t.Fatal("BinarySecurityToken ID not found")
	}
	tokenID := tokenMatch[1]

	if !strings.Contains(signedStr, `URI="#`+tokenID+`"`) {
		t.Error("SecurityTokenReference does not reference BinarySecurityToken")
	}
}

func TestConcurrentSigning(t *testing.T) {
	cert, err := generateTestCertificate()
	if err != nil {
		t.Fatalf("failed to generate test certificate: %v", err)
	}

	signer := NewSigner(cert)
	envelope := []byte(sampleEnvelope)

	const goroutines = 50
	const iterations = 100

	errCh := make(chan error, goroutines*iterations)

	for g := 0; g < goroutines; g++ {
		go func() {
			for i := 0; i < iterations; i++ {
				_, err := signer.Sign(
					envelope,
					"id-body-12345678-1234-1234-1234-123456789012",
					"id-to-12345678-1234-1234-1234-123456789012",
				)
				if err != nil {
					errCh <- err
				}
			}
		}()
	}

	// Wait a bit for goroutines to finish
	time.Sleep(2 * time.Second)

	close(errCh)
	for err := range errCh {
		t.Errorf("concurrent signing error: %v", err)
	}
}

func TestLoadP12Bytes(t *testing.T) {
	// Create a test P12 file
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName: "Test",
		},
		NotBefore: time.Now().Add(-time.Hour),
		NotAfter:  time.Now().Add(24 * time.Hour),
		KeyUsage:  x509.KeyUsageDigitalSignature,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &privateKey.PublicKey, privateKey)
	if err != nil {
		t.Fatalf("failed to create certificate: %v", err)
	}

	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		t.Fatalf("failed to parse certificate: %v", err)
	}

	p12Data, err := pkcs12.Encode(rand.Reader, privateKey, cert, nil, "test123")
	if err != nil {
		t.Fatalf("failed to encode P12: %v", err)
	}

	// Test loading
	loadedCert, err := LoadP12Bytes(p12Data, "test123")
	if err != nil {
		t.Fatalf("LoadP12Bytes failed: %v", err)
	}

	if loadedCert.Subject() != "Test" {
		t.Errorf("expected subject 'Test', got '%s'", loadedCert.Subject())
	}

	if !loadedCert.IsValid() {
		t.Error("loaded certificate should be valid")
	}
}

func TestCertificateIsValid(t *testing.T) {
	cert, err := generateTestCertificate()
	if err != nil {
		t.Fatalf("failed to generate test certificate: %v", err)
	}

	if !cert.IsValid() {
		t.Error("fresh certificate should be valid")
	}

	if cert.IsExpired() {
		t.Error("fresh certificate should not be expired")
	}
}

func TestCertificateIsExpired(t *testing.T) {
	cert, err := generateExpiredCertificate()
	if err != nil {
		t.Fatalf("failed to generate expired certificate: %v", err)
	}

	if cert.IsValid() {
		t.Error("expired certificate should not be valid")
	}

	if !cert.IsExpired() {
		t.Error("expired certificate should be expired")
	}
}
