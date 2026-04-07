package wssecurity

import (
	"bytes"
	"sort"
	"strings"
	"sync"
)

// Exclusive C14N implementation for WS-Security.
// Follows http://www.w3.org/2001/10/xml-exc-c14n#

var (
	// Pool for canonicalization buffers
	c14nBufferPool = sync.Pool{
		New: func() any {
			return bytes.NewBuffer(make([]byte, 0, 4096))
		},
	}

	// Pre-computed byte sequences
	xmlDeclStart = []byte("<?xml")
	xmlDeclEnd   = []byte("?>")
	commentStart = []byte("<!--")
	commentEnd   = []byte("-->")
)

// attr represents an XML attribute for sorting.
type attr struct {
	prefix string
	local  string
	value  string
	isNS   bool
}

// canonicalize performs Exclusive XML Canonicalization on an element.
func canonicalize(element []byte, inclusiveNS []string) []byte {
	buf := c14nBufferPool.Get().(*bytes.Buffer)
	buf.Reset()
	defer func() {
		if buf.Cap() <= 1<<20 {
			c14nBufferPool.Put(buf)
		}
	}()

	// Remove XML declaration
	cleaned := element
	if idx := bytes.Index(cleaned, xmlDeclStart); idx >= 0 {
		if end := bytes.Index(cleaned[idx:], xmlDeclEnd); end >= 0 {
			cleaned = append(cleaned[:idx], cleaned[idx+end+2:]...)
		}
	}

	// Remove comments
	for {
		start := bytes.Index(cleaned, commentStart)
		if start < 0 {
			break
		}
		end := bytes.Index(cleaned[start:], commentEnd)
		if end < 0 {
			break
		}
		cleaned = append(cleaned[:start], cleaned[start+end+3:]...)
	}

	// Process the element
	canonicalizeElement(buf, cleaned, inclusiveNS, nil)

	result := make([]byte, buf.Len())
	copy(result, buf.Bytes())
	return result
}

// canonicalizeElement processes a single element and its children.
func canonicalizeElement(buf *bytes.Buffer, data []byte, inclusiveNS []string, parentNS map[string]string) {
	// Find opening tag start
	tagStart := bytes.IndexByte(data, '<')
	if tagStart < 0 || tagStart >= len(data)-1 {
		buf.Write(data)
		return
	}

	// Skip if it's a closing tag, comment, or declaration
	if data[tagStart+1] == '/' || data[tagStart+1] == '!' || data[tagStart+1] == '?' {
		buf.Write(data)
		return
	}

	// Find tag name end
	tagData := data[tagStart+1:]
	tagNameEnd := 0
	for i, b := range tagData {
		if b == ' ' || b == '\t' || b == '\n' || b == '\r' || b == '>' || b == '/' {
			tagNameEnd = i
			break
		}
	}
	if tagNameEnd == 0 {
		tagNameEnd = bytes.IndexAny(tagData, " \t\n\r>/")
		if tagNameEnd < 0 {
			buf.Write(data)
			return
		}
	}

	tagName := string(tagData[:tagNameEnd])

	// Find end of opening tag
	tagEnd := bytes.IndexByte(tagData, '>')
	if tagEnd < 0 {
		buf.Write(data)
		return
	}

	selfClosing := tagData[tagEnd-1] == '/'
	attrData := tagData[tagNameEnd:tagEnd]
	if selfClosing && len(attrData) > 0 {
		attrData = attrData[:len(attrData)-1]
	}

	// Parse attributes using fast scanner
	attrs := parseAttributesFast(attrData)

	// Build namespace context
	visibleNS := make(map[string]string, len(parentNS)+4)
	for k, v := range parentNS {
		visibleNS[k] = v
	}

	// Separate namespace and regular attributes
	nsAttrs := make([]attr, 0, 4)
	regularAttrs := make([]attr, 0, len(attrs))

	for _, a := range attrs {
		if a.isNS {
			visibleNS[a.local] = a.value
			parentVal, inParent := parentNS[a.local]
			if !inParent || parentVal != a.value || containsStr(inclusiveNS, a.local) {
				nsAttrs = append(nsAttrs, a)
			}
		} else {
			regularAttrs = append(regularAttrs, a)
		}
	}

	// Check element prefix
	if idx := strings.IndexByte(tagName, ':'); idx > 0 {
		prefix := tagName[:idx]
		if nsVal, ok := visibleNS[prefix]; ok {
			parentVal, inParent := parentNS[prefix]
			if !inParent || parentVal != nsVal {
				found := false
				for _, ns := range nsAttrs {
					if ns.local == prefix {
						found = true
						break
					}
				}
				if !found {
					nsAttrs = append(nsAttrs, attr{local: prefix, value: nsVal, isNS: true})
				}
			}
		}
	}

	// Check attribute prefixes
	for _, a := range regularAttrs {
		if a.prefix != "" {
			if nsVal, ok := visibleNS[a.prefix]; ok {
				parentVal, inParent := parentNS[a.prefix]
				if !inParent || parentVal != nsVal {
					found := false
					for _, ns := range nsAttrs {
						if ns.local == a.prefix {
							found = true
							break
						}
					}
					if !found {
						nsAttrs = append(nsAttrs, attr{local: a.prefix, value: nsVal, isNS: true})
					}
				}
			}
		}
	}

	// Sort namespaces (default first, then alphabetically)
	if len(nsAttrs) > 1 {
		sort.Slice(nsAttrs, func(i, j int) bool {
			if nsAttrs[i].local == "" {
				return true
			}
			if nsAttrs[j].local == "" {
				return false
			}
			return nsAttrs[i].local < nsAttrs[j].local
		})
	}

	// Sort regular attributes
	if len(regularAttrs) > 1 {
		sort.Slice(regularAttrs, func(i, j int) bool {
			nsI := visibleNS[regularAttrs[i].prefix]
			nsJ := visibleNS[regularAttrs[j].prefix]
			if nsI != nsJ {
				return nsI < nsJ
			}
			return regularAttrs[i].local < regularAttrs[j].local
		})
	}

	// Write opening tag
	buf.WriteByte('<')
	buf.WriteString(tagName)

	// Write namespace declarations
	for _, ns := range nsAttrs {
		buf.WriteString(" xmlns")
		if ns.local != "" {
			buf.WriteByte(':')
			buf.WriteString(ns.local)
		}
		buf.WriteString(`="`)
		escapeAttrValueTo(buf, ns.value)
		buf.WriteByte('"')
	}

	// Write regular attributes
	for _, a := range regularAttrs {
		buf.WriteByte(' ')
		if a.prefix != "" {
			buf.WriteString(a.prefix)
			buf.WriteByte(':')
		}
		buf.WriteString(a.local)
		buf.WriteString(`="`)
		escapeAttrValueTo(buf, a.value)
		buf.WriteByte('"')
	}

	buf.WriteByte('>')

	if selfClosing {
		buf.WriteString("</")
		buf.WriteString(tagName)
		buf.WriteByte('>')
		return
	}

	// Find closing tag and process content
	contentStart := tagStart + 1 + tagEnd + 1
	closePos := findCloseTagFast(data[contentStart:], tagName)
	if closePos < 0 {
		return
	}

	content := data[contentStart : contentStart+closePos]
	processContentFast(buf, content, inclusiveNS, visibleNS)

	buf.WriteString("</")
	buf.WriteString(tagName)
	buf.WriteByte('>')
}

// parseAttributesFast parses attributes without regex.
func parseAttributesFast(data []byte) []attr {
	if len(data) == 0 {
		return nil
	}

	attrs := make([]attr, 0, 8)
	i := 0

	for i < len(data) {
		// Skip whitespace
		for i < len(data) && (data[i] == ' ' || data[i] == '\t' || data[i] == '\n' || data[i] == '\r') {
			i++
		}
		if i >= len(data) {
			break
		}

		// Read attribute name
		nameStart := i
		for i < len(data) && data[i] != '=' && data[i] != ' ' && data[i] != '\t' {
			i++
		}
		if i >= len(data) || nameStart == i {
			break
		}
		name := string(data[nameStart:i])

		// Skip to =
		for i < len(data) && data[i] != '=' {
			i++
		}
		if i >= len(data) {
			break
		}
		i++ // skip =

		// Skip whitespace
		for i < len(data) && (data[i] == ' ' || data[i] == '\t') {
			i++
		}
		if i >= len(data) {
			break
		}

		// Read value
		quote := data[i]
		if quote != '"' && quote != '\'' {
			break
		}
		i++ // skip opening quote

		valueStart := i
		for i < len(data) && data[i] != quote {
			i++
		}
		if i >= len(data) {
			break
		}
		value := string(data[valueStart:i])
		i++ // skip closing quote

		// Build attr
		a := attr{value: value}
		if strings.HasPrefix(name, "xmlns:") {
			a.local = name[6:]
			a.isNS = true
		} else if name == "xmlns" {
			a.local = ""
			a.isNS = true
		} else if idx := strings.IndexByte(name, ':'); idx > 0 {
			a.prefix = name[:idx]
			a.local = name[idx+1:]
		} else {
			a.local = name
		}
		attrs = append(attrs, a)
	}

	return attrs
}

// findCloseTagFast finds closing tag position without regex.
func findCloseTagFast(data []byte, tagName string) int {
	depth := 1
	pos := 0
	tagBytes := []byte(tagName)
	openTag := []byte("<" + tagName)
	closeTag := []byte("</" + tagName)

	for pos < len(data) && depth > 0 {
		// Find next < character
		nextTag := bytes.IndexByte(data[pos:], '<')
		if nextTag < 0 {
			return -1
		}
		pos += nextTag

		remaining := data[pos:]

		// Check for closing tag
		if bytes.HasPrefix(remaining, closeTag) {
			afterTag := remaining[len(closeTag):]
			// Verify it's actually the close (whitespace or >)
			if len(afterTag) > 0 && (afterTag[0] == '>' || afterTag[0] == ' ' || afterTag[0] == '\t') {
				depth--
				if depth == 0 {
					return pos
				}
				// Skip past this tag
				end := bytes.IndexByte(remaining, '>')
				if end < 0 {
					return -1
				}
				pos += end + 1
				continue
			}
		}

		// Check for opening tag
		if bytes.HasPrefix(remaining, openTag) {
			afterName := remaining[len(openTag):]
			// Verify it's actually a tag start (whitespace, >, or /)
			if len(afterName) > 0 && (afterName[0] == '>' || afterName[0] == ' ' || afterName[0] == '\t' || afterName[0] == '/' || afterName[0] == '\n' || afterName[0] == '\r') {
				// Check if self-closing
				tagEnd := bytes.IndexByte(remaining, '>')
				if tagEnd < 0 {
					return -1
				}
				if remaining[tagEnd-1] != '/' {
					depth++
				}
				pos += tagEnd + 1
				continue
			}
		}

		// Not a matching tag, skip this <
		_ = tagBytes // suppress unused warning
		pos++
	}

	return -1
}

// processContentFast processes content between tags.
func processContentFast(buf *bytes.Buffer, content []byte, inclusiveNS []string, currentNS map[string]string) {
	pos := 0
	for pos < len(content) {
		// Find next <
		nextTag := bytes.IndexByte(content[pos:], '<')
		if nextTag < 0 {
			writeTextTo(buf, content[pos:])
			return
		}

		// Write text before tag
		if nextTag > 0 {
			writeTextTo(buf, content[pos:pos+nextTag])
		}

		pos += nextTag

		// Check if it's an element (not comment, CDATA, etc)
		if pos+1 >= len(content) {
			break
		}

		if content[pos+1] == '!' || content[pos+1] == '?' {
			// Skip comment/CDATA/PI
			end := bytes.Index(content[pos:], []byte(">"))
			if end < 0 {
				break
			}
			pos += end + 1
			continue
		}

		if content[pos+1] == '/' {
			// Closing tag - shouldn't happen at top level
			break
		}

		// Find tag name
		tagStart := pos + 1
		tagNameEnd := tagStart
		for tagNameEnd < len(content) {
			b := content[tagNameEnd]
			if b == ' ' || b == '\t' || b == '\n' || b == '\r' || b == '>' || b == '/' {
				break
			}
			tagNameEnd++
		}

		tagName := string(content[tagStart:tagNameEnd])

		// Find end of opening tag
		tagEnd := bytes.IndexByte(content[pos:], '>')
		if tagEnd < 0 {
			break
		}

		selfClosing := content[pos+tagEnd-1] == '/'

		var elemEnd int
		if selfClosing {
			elemEnd = pos + tagEnd + 1
		} else {
			closePos := findCloseTagFast(content[pos+tagEnd+1:], tagName)
			if closePos < 0 {
				elemEnd = len(content)
			} else {
				// Find actual end of closing tag
				closeStart := pos + tagEnd + 1 + closePos
				closeEnd := bytes.IndexByte(content[closeStart:], '>')
				if closeEnd < 0 {
					elemEnd = len(content)
				} else {
					elemEnd = closeStart + closeEnd + 1
				}
			}
		}

		// Recursively process child element
		canonicalizeElement(buf, content[pos:elemEnd], inclusiveNS, currentNS)
		pos = elemEnd
	}
}

// writeTextTo writes text with escaping directly to buffer.
func writeTextTo(buf *bytes.Buffer, text []byte) {
	for _, b := range text {
		switch b {
		case '&':
			buf.WriteString("&amp;")
		case '<':
			buf.WriteString("&lt;")
		case '>':
			buf.WriteString("&gt;")
		case '\r':
			buf.WriteString("&#xD;")
		default:
			buf.WriteByte(b)
		}
	}
}

// escapeAttrValueTo writes escaped attribute value to buffer.
func escapeAttrValueTo(buf *bytes.Buffer, s string) {
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '&':
			buf.WriteString("&amp;")
		case '<':
			buf.WriteString("&lt;")
		case '"':
			buf.WriteString("&quot;")
		case '\t':
			buf.WriteString("&#x9;")
		case '\n':
			buf.WriteString("&#xA;")
		case '\r':
			buf.WriteString("&#xD;")
		default:
			buf.WriteByte(s[i])
		}
	}
}

// containsStr checks if slice contains string.
func containsStr(slice []string, val string) bool {
	for _, s := range slice {
		if s == val {
			return true
		}
	}
	return false
}

// Keep old function for compatibility with tests
func escapeAttrValue(s string) string {
	var buf strings.Builder
	buf.Grow(len(s) + 10)
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '&':
			buf.WriteString("&amp;")
		case '<':
			buf.WriteString("&lt;")
		case '"':
			buf.WriteString("&quot;")
		case '\t':
			buf.WriteString("&#x9;")
		case '\n':
			buf.WriteString("&#xA;")
		case '\r':
			buf.WriteString("&#xD;")
		default:
			buf.WriteByte(s[i])
		}
	}
	return buf.String()
}

// Keep old function for test compatibility
func contains(slice []string, val string) bool {
	return containsStr(slice, val)
}
