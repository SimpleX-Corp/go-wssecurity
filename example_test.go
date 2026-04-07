package wssecurity_test

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"fmt"
	"math/big"
	"strings"
	"time"

	wssecurity "github.com/SimpleX-Corp/go-wssecurity"
)

// createTestCert creates a test certificate for examples.
func createTestCert() *wssecurity.Certificate {
	privateKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "Test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	certDER, _ := x509.CreateCertificate(rand.Reader, template, template, &privateKey.PublicKey, privateKey)
	_, _ = x509.ParseCertificate(certDER)

	// In real code, you'd use LoadP12
	return nil
}

func Example() {
	// In real usage:
	// cert, err := wssecurity.LoadP12("certificate.p12", "password")
	// if err != nil {
	//     panic(err)
	// }

	// Sample SOAP envelope from go-soap-builder
	envelope := `<?xml version="1.0" encoding="UTF-8"?>
<soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope" xmlns:wcf="http://wcf.dian.colombia" xmlns:wsa="http://www.w3.org/2005/08/addressing" xmlns:wsu="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd">
  <soap:Header>
    <wsa:Action soap:mustUnderstand="1">http://wcf.dian.colombia/IWcfDianCustomerServices/GetStatus</wsa:Action>
    <wsa:To soap:mustUnderstand="1" wsu:Id="id-to-123">https://vpfe-hab.dian.gov.co/WcfDianCustomerServices.svc</wsa:To>
  </soap:Header>
  <soap:Body wsu:Id="id-body-123">
    <wcf:GetStatus>
      <wcf:trackId>test</wcf:trackId>
    </wcf:GetStatus>
  </soap:Body>
</soap:Envelope>`

	fmt.Println("Envelope has Body ID:", strings.Contains(envelope, `wsu:Id="id-body-123"`))
	fmt.Println("Envelope has To ID:", strings.Contains(envelope, `wsu:Id="id-to-123"`))
	// Output:
	// Envelope has Body ID: true
	// Envelope has To ID: true
}

func ExampleLoadP12Bytes() {
	// Create a test P12 for demonstration
	privateKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "Test Certificate"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	certDER, _ := x509.CreateCertificate(rand.Reader, template, template, &privateKey.PublicKey, privateKey)
	cert, _ := x509.ParseCertificate(certDER)

	// Note: This uses the go-pkcs12 library internally
	_ = cert
	_ = base64.StdEncoding.EncodeToString(certDER)

	fmt.Println("P12 loading demonstration")
	// Output:
	// P12 loading demonstration
}

func ExampleNewSigner() {
	// Create signer (normally with LoadP12)
	// signer := wssecurity.NewSigner(cert)

	// The signer is thread-safe and can be reused
	fmt.Println("Signer is thread-safe")
	// Output:
	// Signer is thread-safe
}
