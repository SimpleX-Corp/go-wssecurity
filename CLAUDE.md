# CLAUDE.md - Development Guidelines for go-wssecurity

## Project Overview

**go-wssecurity** is a Go library for WS-Security signing of SOAP envelopes for DIAN Colombia web services.

### Key Requirements

| Requirement | Value |
|-------------|-------|
| WS-Security | 1.1 |
| Signature Algorithm | RSA-SHA256 (default), RSA-SHA384, RSA-SHA512 |
| Digest Algorithm | SHA-256 (default), SHA-384, SHA-512 |
| Canonicalization | Exclusive XML Canonicalization 1.0 |
| Certificate Format | PKCS#12 (.p12/.pfx) |
| Token Type | X509v3 BinarySecurityToken |

### Project Structure

```
go-wssecurity/
├── doc.go              # Package documentation
├── signer.go           # Main signing logic
├── canonicalize.go     # Exclusive C14N implementation
├── certificate.go      # Certificate loading
├── errors.go           # Error definitions
└── *_test.go           # Tests
```

## Architecture

### Stack Position

```
go-ubl21          -> UBL 2.1 invoice XML
go-xades-dian     -> XAdES-EPES signature on invoice
go-soap-builder   -> SOAP envelope with WS-Addressing
go-wssecurity     -> WS-Security header and signature (THIS)
go-dian-client    -> HTTP transport
```

### Responsibilities

This package ONLY:
- Signs SOAP envelopes with WS-Security
- Adds Security header with Timestamp
- Includes BinarySecurityToken
- Signs Body, To, and Timestamp elements

This package does NOT:
- Build SOAP envelopes (go-soap-builder)
- Handle HTTP transport (go-dian-client)
- Sign UBL documents (go-xades-dian)

## WS-Security Structure (DIAN)

```xml
<wsse:Security soap:mustUnderstand="1">
  <wsu:Timestamp wsu:Id="TS-{uuid}">
    <wsu:Created>2024-01-01T00:00:00.000Z</wsu:Created>
    <wsu:Expires>2024-01-01T00:05:00.000Z</wsu:Expires>
  </wsu:Timestamp>
  <wsse:BinarySecurityToken 
    EncodingType="...#Base64Binary"
    ValueType="...#X509v3"
    wsu:Id="X509-{uuid}">{base64-cert}</wsse:BinarySecurityToken>
  <ds:Signature>
    <ds:SignedInfo>
      <ds:CanonicalizationMethod Algorithm="exc-c14n"/>
      <ds:SignatureMethod Algorithm="rsa-sha256"/>
      <ds:Reference URI="#id-body-{uuid}">...</ds:Reference>
      <ds:Reference URI="#id-to-{uuid}">...</ds:Reference>
      <ds:Reference URI="#TS-{uuid}">...</ds:Reference>
    </ds:SignedInfo>
    <ds:SignatureValue>...</ds:SignatureValue>
    <ds:KeyInfo>
      <wsse:SecurityTokenReference>
        <wsse:Reference URI="#X509-{uuid}"/>
      </wsse:SecurityTokenReference>
    </ds:KeyInfo>
  </ds:Signature>
</wsse:Security>
```

## Namespaces

| Prefix | URI |
|--------|-----|
| wsse | http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd |
| wsu | http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd |
| ds | http://www.w3.org/2000/09/xmldsig# |

## Coding Standards

### Canonicalization

Must implement Exclusive XML Canonicalization 1.0:
- Process only the subtree being canonicalized
- Include visibly utilized namespaces
- Sort namespace declarations
- Sort attributes lexicographically
- Use InclusiveNamespaces PrefixList when needed

### Signing Process

1. Extract elements by wsu:Id from envelope
2. Canonicalize each element with Exclusive C14N
3. Compute digest (SHA-256)
4. Build SignedInfo with References
5. Canonicalize SignedInfo
6. Sign with RSA private key
7. Build complete Security header
8. Insert into soap:Header

### Performance

- Use sync.Pool for buffers
- Pre-compute static XML fragments
- Minimize allocations in hot paths
- Support concurrent signing

## Testing Requirements

- Test signature generation
- Test canonicalization correctness
- Verify against known DIAN signatures
- Benchmark signing performance
- Test certificate loading
