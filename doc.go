// Package wssecurity provides WS-Security signing for SOAP envelopes targeting DIAN Colombia.
//
// This package signs SOAP envelopes built by go-soap-builder, adding the required
// WS-Security header with BinarySecurityToken, Timestamp, and XML Signature.
//
// # Architecture
//
// The DIAN integration stack is layered:
//
//	go-ubl21          -> UBL 2.1 invoice XML
//	go-xades-dian     -> XAdES-EPES signature on invoice
//	go-soap-builder   -> SOAP envelope with WS-Addressing
//	go-wssecurity     -> WS-Security header and signature (this package)
//	go-dian-client    -> HTTP transport and response handling
//
// # Usage
//
//	// Load certificate
//	cert, err := wssecurity.LoadP12("cert.p12", "password")
//
//	// Create signer
//	signer := wssecurity.NewSigner(cert)
//
//	// Sign the SOAP envelope from go-soap-builder
//	signed, err := signer.Sign(envelope.XML, envelope.BodyID, envelope.ToID)
//
// # What Gets Signed
//
// The signer creates References for three elements:
//   - soap:Body (identified by BodyID from go-soap-builder)
//   - wsa:To (identified by ToID from go-soap-builder)
//   - wsu:Timestamp (created by this package)
//
// # Security Header Structure
//
// The Security header includes:
//   - wsu:Timestamp with Created and Expires (5 minute validity)
//   - wsse:BinarySecurityToken with the X.509 certificate
//   - ds:Signature with SignedInfo, SignatureValue, and KeyInfo
package wssecurity
