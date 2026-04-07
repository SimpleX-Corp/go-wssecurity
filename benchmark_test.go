package wssecurity

import (
	"testing"
)

func BenchmarkSign(b *testing.B) {
	cert, err := generateTestCertificate()
	if err != nil {
		b.Fatalf("failed to generate test certificate: %v", err)
	}

	signer := NewSigner(cert)
	envelope := []byte(sampleEnvelope)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, err := signer.Sign(
			envelope,
			"id-body-12345678-1234-1234-1234-123456789012",
			"id-to-12345678-1234-1234-1234-123456789012",
		)
		if err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSignParallel(b *testing.B) {
	cert, err := generateTestCertificate()
	if err != nil {
		b.Fatalf("failed to generate test certificate: %v", err)
	}

	signer := NewSigner(cert)
	envelope := []byte(sampleEnvelope)

	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			_, err := signer.Sign(
				envelope,
				"id-body-12345678-1234-1234-1234-123456789012",
				"id-to-12345678-1234-1234-1234-123456789012",
			)
			if err != nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkCanonicalize(b *testing.B) {
	element := []byte(`<soap:Body xmlns:soap="http://www.w3.org/2003/05/soap-envelope" xmlns:wsu="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd" wsu:Id="id-body-123">
    <wcf:GetStatus xmlns:wcf="http://wcf.dian.colombia">
      <wcf:trackId>test-track-id</wcf:trackId>
    </wcf:GetStatus>
  </soap:Body>`)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = canonicalize(element, nil)
	}
}

func BenchmarkComputeDigest(b *testing.B) {
	element := []byte(`<soap:Body xmlns:soap="http://www.w3.org/2003/05/soap-envelope" wsu:Id="id-body-123">
    <wcf:GetStatus xmlns:wcf="http://wcf.dian.colombia">
      <wcf:trackId>test-track-id</wcf:trackId>
    </wcf:GetStatus>
  </soap:Body>`)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = computeDigest(element)
	}
}

func BenchmarkExtractElementByID(b *testing.B) {
	envelope := []byte(sampleEnvelope)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = extractElementByID(envelope, "id-body-12345678-1234-1234-1234-123456789012")
	}
}
