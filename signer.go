package wssecurity

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"sync"
	"time"
)

// Namespaces used in WS-Security.
const (
	NSWsse   = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd"
	NSWsu    = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd"
	NSDs     = "http://www.w3.org/2000/09/xmldsig#"
	NSExcC14 = "http://www.w3.org/2001/10/xml-exc-c14n#"
	NSSoap   = "http://www.w3.org/2003/05/soap-envelope"

	// Algorithm URIs
	AlgRsaSha256 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
	AlgSha256    = "http://www.w3.org/2001/04/xmlenc#sha256"
	AlgExcC14N   = "http://www.w3.org/2001/10/xml-exc-c14n#"

	// Token types
	TokenTypeX509  = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-x509-token-profile-1.0#X509v3"
	EncodingBase64 = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-soap-message-security-1.0#Base64Binary"
)

// Timestamp validity duration.
const TimestampValidity = 5 * time.Minute

// Pre-computed byte patterns for fast matching.
var (
	headerEndBytes = []byte("</soap:Header>")
	wsuIdPrefix    = []byte(`wsu:Id="`)
	xmlnsDs        = []byte(` xmlns:ds="`)
)

// Buffer pool for building security headers.
var signerBufferPool = sync.Pool{
	New: func() any {
		return bytes.NewBuffer(make([]byte, 0, 8192))
	},
}

// Signer signs SOAP envelopes with WS-Security.
type Signer struct {
	cert *Certificate
}

// NewSigner creates a new WS-Security signer with the given certificate.
func NewSigner(cert *Certificate) *Signer {
	return &Signer{cert: cert}
}

// Sign signs a SOAP envelope, adding the WS-Security header.
// The bodyID and toID must match the wsu:Id attributes from go-soap-builder.
func (s *Signer) Sign(envelope []byte, bodyID, toID string) ([]byte, error) {
	if s.cert == nil {
		return nil, ErrNilCertificate
	}
	if s.cert.privateKey == nil {
		return nil, ErrNilPrivateKey
	}
	if !s.cert.IsValid() {
		if s.cert.IsExpired() {
			return nil, ErrCertificateExpired
		}
		return nil, ErrCertificateNotYetValid
	}

	// Generate unique IDs using fast UUID generator
	timestampID := fastUUIDWithPrefix("TS-")
	tokenID := fastUUIDWithPrefix("X509-")
	sigID := fastUUIDWithPrefix("SIG-")

	// Create timestamp
	now := time.Now().UTC()
	created := now.Format("2006-01-02T15:04:05.000Z")
	expires := now.Add(TimestampValidity).Format("2006-01-02T15:04:05.000Z")

	// Extract elements to sign
	bodyElem := extractElementByID(envelope, bodyID)
	if bodyElem == nil {
		return nil, ErrBodyNotFound
	}

	toElem := extractElementByID(envelope, toID)
	if toElem == nil {
		return nil, ErrToNotFound
	}

	// Build timestamp element (we'll sign it too)
	timestampXML := buildTimestamp(timestampID, created, expires)

	// Compute digests using Exclusive C14N
	bodyDigest := computeDigest(bodyElem)
	toDigest := computeDigest(toElem)
	timestampDigest := computeDigest(timestampXML)

	// Build SignedInfo
	signedInfo := buildSignedInfo(bodyID, bodyDigest, toID, toDigest, timestampID, timestampDigest)

	// Canonicalize SignedInfo and sign it
	canonicalSignedInfo := canonicalize(signedInfo, nil)
	signature, err := s.signData(canonicalSignedInfo)
	if err != nil {
		return nil, err
	}

	// Build complete Security header
	securityHeader := buildSecurityHeader(
		timestampID, created, expires,
		tokenID, s.cert.Base64(),
		sigID, signedInfo, signature, tokenID,
	)

	// Insert Security header into envelope
	return insertSecurityHeader(envelope, securityHeader), nil
}

// signData signs data with RSA-SHA256.
func (s *Signer) signData(data []byte) (string, error) {
	hash := sha256.Sum256(data)
	sig, err := rsa.SignPKCS1v15(rand.Reader, s.cert.privateKey, crypto.SHA256, hash[:])
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(sig), nil
}

// extractElementByID extracts an element with the given wsu:Id from the envelope.
func extractElementByID(envelope []byte, id string) []byte {
	// Build search pattern: wsu:Id="<id>"
	searchPattern := append(wsuIdPrefix, id...)
	searchPattern = append(searchPattern, '"')

	// Find the wsu:Id attribute
	idPos := bytes.Index(envelope, searchPattern)
	if idPos < 0 {
		return nil
	}

	// Find the start of this element (scan backwards for <)
	startPos := idPos
	for startPos > 0 && envelope[startPos] != '<' {
		startPos--
	}
	if startPos < 0 || envelope[startPos] != '<' {
		return nil
	}

	// Extract tag name
	tagStart := startPos + 1
	tagEnd := tagStart
	for tagEnd < len(envelope) {
		b := envelope[tagEnd]
		if b == ' ' || b == '\t' || b == '\n' || b == '\r' || b == '>' || b == '/' {
			break
		}
		tagEnd++
	}
	tagName := envelope[tagStart:tagEnd]

	// Find end of opening tag
	openTagEnd := bytes.IndexByte(envelope[startPos:], '>')
	if openTagEnd < 0 {
		return nil
	}
	openTagEnd += startPos

	// Check if self-closing
	if envelope[openTagEnd-1] == '/' {
		return envelope[startPos : openTagEnd+1]
	}

	// Find matching closing tag
	closeTag := append([]byte("</"), tagName...)
	remaining := envelope[openTagEnd+1:]
	depth := 1
	pos := 0

	openTag := append([]byte("<"), tagName...)

	for depth > 0 && pos < len(remaining) {
		// Find next tag
		nextLT := bytes.IndexByte(remaining[pos:], '<')
		if nextLT < 0 {
			return nil
		}
		pos += nextLT

		// Check for closing tag
		if bytes.HasPrefix(remaining[pos:], closeTag) {
			afterTag := remaining[pos+len(closeTag):]
			if len(afterTag) > 0 && (afterTag[0] == '>' || afterTag[0] == ' ' || afterTag[0] == '\t' || afterTag[0] == '\n' || afterTag[0] == '\r') {
				depth--
				if depth == 0 {
					// Find end of closing tag
					closeEnd := bytes.IndexByte(remaining[pos:], '>')
					if closeEnd < 0 {
						return nil
					}
					endPos := openTagEnd + 1 + pos + closeEnd + 1
					return envelope[startPos:endPos]
				}
				closeEnd := bytes.IndexByte(remaining[pos:], '>')
				if closeEnd < 0 {
					return nil
				}
				pos += closeEnd + 1
				continue
			}
		}

		// Check for opening tag of same name
		if bytes.HasPrefix(remaining[pos:], openTag) {
			afterName := remaining[pos+len(openTag):]
			if len(afterName) > 0 && (afterName[0] == '>' || afterName[0] == ' ' || afterName[0] == '\t' || afterName[0] == '/' || afterName[0] == '\n' || afterName[0] == '\r') {
				// Find end of this tag
				tagEndPos := bytes.IndexByte(remaining[pos:], '>')
				if tagEndPos < 0 {
					return nil
				}
				// Check if self-closing
				if remaining[pos+tagEndPos-1] != '/' {
					depth++
				}
				pos += tagEndPos + 1
				continue
			}
		}

		pos++
	}

	return nil
}

// computeDigest computes SHA-256 digest of canonicalized element.
func computeDigest(element []byte) string {
	canonical := canonicalize(element, nil)
	hash := sha256.Sum256(canonical)
	return base64.StdEncoding.EncodeToString(hash[:])
}

// buildTimestamp builds the wsu:Timestamp element.
func buildTimestamp(id, created, expires string) []byte {
	buf := signerBufferPool.Get().(*bytes.Buffer)
	buf.Reset()
	defer func() {
		if buf.Cap() <= 1<<20 {
			signerBufferPool.Put(buf)
		}
	}()

	buf.WriteString(`<wsu:Timestamp xmlns:wsu="`)
	buf.WriteString(NSWsu)
	buf.WriteString(`" wsu:Id="`)
	buf.WriteString(id)
	buf.WriteString(`"><wsu:Created>`)
	buf.WriteString(created)
	buf.WriteString(`</wsu:Created><wsu:Expires>`)
	buf.WriteString(expires)
	buf.WriteString(`</wsu:Expires></wsu:Timestamp>`)

	result := make([]byte, buf.Len())
	copy(result, buf.Bytes())
	return result
}

// buildSignedInfo builds the ds:SignedInfo element.
func buildSignedInfo(bodyID, bodyDigest, toID, toDigest, tsID, tsDigest string) []byte {
	buf := signerBufferPool.Get().(*bytes.Buffer)
	buf.Reset()
	defer func() {
		if buf.Cap() <= 1<<20 {
			signerBufferPool.Put(buf)
		}
	}()

	buf.WriteString(`<ds:SignedInfo xmlns:ds="`)
	buf.WriteString(NSDs)
	buf.WriteString(`"><ds:CanonicalizationMethod Algorithm="`)
	buf.WriteString(AlgExcC14N)
	buf.WriteString(`"/><ds:SignatureMethod Algorithm="`)
	buf.WriteString(AlgRsaSha256)
	buf.WriteString(`"/>`)

	// Reference to Body
	writeReference(buf, "#"+bodyID, bodyDigest)
	// Reference to To
	writeReference(buf, "#"+toID, toDigest)
	// Reference to Timestamp
	writeReference(buf, "#"+tsID, tsDigest)

	buf.WriteString(`</ds:SignedInfo>`)

	result := make([]byte, buf.Len())
	copy(result, buf.Bytes())
	return result
}

// writeReference writes a ds:Reference element to the buffer.
func writeReference(buf *bytes.Buffer, uri, digest string) {
	buf.WriteString(`<ds:Reference URI="`)
	buf.WriteString(uri)
	buf.WriteString(`"><ds:Transforms><ds:Transform Algorithm="`)
	buf.WriteString(AlgExcC14N)
	buf.WriteString(`"/></ds:Transforms><ds:DigestMethod Algorithm="`)
	buf.WriteString(AlgSha256)
	buf.WriteString(`"/><ds:DigestValue>`)
	buf.WriteString(digest)
	buf.WriteString(`</ds:DigestValue></ds:Reference>`)
}

// buildSecurityHeader builds the complete wsse:Security header.
func buildSecurityHeader(tsID, created, expires, tokenID, certB64, sigID string, signedInfo []byte, sigValue, tokenRef string) []byte {
	buf := signerBufferPool.Get().(*bytes.Buffer)
	buf.Reset()
	defer func() {
		if buf.Cap() <= 1<<20 {
			signerBufferPool.Put(buf)
		}
	}()

	buf.WriteString(`<wsse:Security xmlns:wsse="`)
	buf.WriteString(NSWsse)
	buf.WriteString(`" xmlns:wsu="`)
	buf.WriteString(NSWsu)
	buf.WriteString(`" soap:mustUnderstand="1">`)

	// Timestamp
	buf.WriteString(`<wsu:Timestamp wsu:Id="`)
	buf.WriteString(tsID)
	buf.WriteString(`"><wsu:Created>`)
	buf.WriteString(created)
	buf.WriteString(`</wsu:Created><wsu:Expires>`)
	buf.WriteString(expires)
	buf.WriteString(`</wsu:Expires></wsu:Timestamp>`)

	// BinarySecurityToken
	buf.WriteString(`<wsse:BinarySecurityToken EncodingType="`)
	buf.WriteString(EncodingBase64)
	buf.WriteString(`" ValueType="`)
	buf.WriteString(TokenTypeX509)
	buf.WriteString(`" wsu:Id="`)
	buf.WriteString(tokenID)
	buf.WriteString(`">`)
	buf.WriteString(certB64)
	buf.WriteString(`</wsse:BinarySecurityToken>`)

	// Signature
	buf.WriteString(`<ds:Signature xmlns:ds="`)
	buf.WriteString(NSDs)
	buf.WriteString(`" Id="`)
	buf.WriteString(sigID)
	buf.WriteString(`">`)

	// Write SignedInfo (remove xmlns:ds since parent declares it)
	signedInfoClean := removeXmlnsDs(signedInfo)
	buf.Write(signedInfoClean)

	// SignatureValue
	buf.WriteString(`<ds:SignatureValue>`)
	buf.WriteString(sigValue)
	buf.WriteString(`</ds:SignatureValue>`)

	// KeyInfo with SecurityTokenReference
	buf.WriteString(`<ds:KeyInfo><wsse:SecurityTokenReference><wsse:Reference URI="#`)
	buf.WriteString(tokenRef)
	buf.WriteString(`" ValueType="`)
	buf.WriteString(TokenTypeX509)
	buf.WriteString(`"/></wsse:SecurityTokenReference></ds:KeyInfo>`)

	buf.WriteString(`</ds:Signature>`)
	buf.WriteString(`</wsse:Security>`)

	result := make([]byte, buf.Len())
	copy(result, buf.Bytes())
	return result
}

// removeXmlnsDs removes xmlns:ds="..." from SignedInfo without regex.
func removeXmlnsDs(data []byte) []byte {
	idx := bytes.Index(data, xmlnsDs)
	if idx < 0 {
		return data
	}

	// Find end of attribute (closing quote)
	endQuote := idx + len(xmlnsDs)
	for endQuote < len(data) && data[endQuote] != '"' {
		endQuote++
	}
	if endQuote >= len(data) {
		return data
	}
	endQuote++ // include the closing quote

	// Build result without the xmlns:ds attribute
	result := make([]byte, 0, len(data)-(endQuote-idx))
	result = append(result, data[:idx]...)
	result = append(result, data[endQuote:]...)
	return result
}

// insertSecurityHeader inserts the Security header before </soap:Header>.
func insertSecurityHeader(envelope, securityHeader []byte) []byte {
	loc := bytes.Index(envelope, headerEndBytes)
	if loc < 0 {
		return envelope
	}

	result := make([]byte, 0, len(envelope)+len(securityHeader)+4)
	result = append(result, envelope[:loc]...)
	result = append(result, '\n', ' ', ' ')
	result = append(result, securityHeader...)
	result = append(result, '\n')
	result = append(result, envelope[loc:]...)
	return result
}
