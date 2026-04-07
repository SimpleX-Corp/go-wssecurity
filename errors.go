package wssecurity

import "errors"

// Sentinel errors for WS-Security operations.
var (
	// ErrNilCertificate indicates no certificate was provided.
	ErrNilCertificate = errors.New("wssecurity: certificate is nil")

	// ErrNilPrivateKey indicates no private key was provided.
	ErrNilPrivateKey = errors.New("wssecurity: private key is nil")

	// ErrCertificateExpired indicates the certificate has expired.
	ErrCertificateExpired = errors.New("wssecurity: certificate has expired")

	// ErrCertificateNotYetValid indicates the certificate is not yet valid.
	ErrCertificateNotYetValid = errors.New("wssecurity: certificate is not yet valid")

	// ErrInvalidP12 indicates the P12 file could not be parsed.
	ErrInvalidP12 = errors.New("wssecurity: invalid P12 file")

	// ErrBodyNotFound indicates the soap:Body element was not found.
	ErrBodyNotFound = errors.New("wssecurity: soap:Body not found in envelope")

	// ErrToNotFound indicates the wsa:To element was not found.
	ErrToNotFound = errors.New("wssecurity: wsa:To not found in envelope")

	// ErrHeaderNotFound indicates the soap:Header element was not found.
	ErrHeaderNotFound = errors.New("wssecurity: soap:Header not found in envelope")

	// ErrElementNotFound indicates a referenced element was not found.
	ErrElementNotFound = errors.New("wssecurity: referenced element not found")

	// ErrUnsupportedKeyType indicates the private key type is not supported.
	ErrUnsupportedKeyType = errors.New("wssecurity: unsupported private key type (only RSA supported)")
)
