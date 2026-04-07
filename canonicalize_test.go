package wssecurity

import (
	"strings"
	"testing"
)

func TestCanonicalizeSimpleElement(t *testing.T) {
	input := []byte(`<root attr2="b" attr1="a">content</root>`)
	result := canonicalize(input, nil)

	// Attributes should be sorted
	resultStr := string(result)
	if !strings.Contains(resultStr, `attr1="a"`) || !strings.Contains(resultStr, `attr2="b"`) {
		t.Errorf("unexpected result: %s", resultStr)
	}

	// Attribute order should be: attr1 before attr2
	attr1Pos := strings.Index(resultStr, "attr1")
	attr2Pos := strings.Index(resultStr, "attr2")
	if attr1Pos > attr2Pos {
		t.Error("attributes not sorted lexicographically")
	}
}

func TestCanonicalizeRemovesXMLDeclaration(t *testing.T) {
	input := []byte(`<?xml version="1.0" encoding="UTF-8"?><root>content</root>`)
	result := canonicalize(input, nil)

	if strings.Contains(string(result), "<?xml") {
		t.Error("XML declaration should be removed")
	}
}

func TestCanonicalizeRemovesComments(t *testing.T) {
	input := []byte(`<root><!-- comment -->content</root>`)
	result := canonicalize(input, nil)

	if strings.Contains(string(result), "<!--") {
		t.Error("comments should be removed")
	}
}

func TestCanonicalizeEscapesSpecialChars(t *testing.T) {
	input := []byte(`<root>a &amp; b &lt; c</root>`)
	result := canonicalize(input, nil)

	resultStr := string(result)
	// The & in &amp; should stay as &amp;
	if !strings.Contains(resultStr, "&amp;") {
		t.Errorf("& should be escaped as &amp;, got: %s", resultStr)
	}
}

func TestCanonicalizeNamespaceDeclarations(t *testing.T) {
	input := []byte(`<root xmlns:b="http://b" xmlns:a="http://a"><child/></root>`)
	result := canonicalize(input, nil)

	resultStr := string(result)
	// Namespace declarations should be sorted
	aPos := strings.Index(resultStr, `xmlns:a`)
	bPos := strings.Index(resultStr, `xmlns:b`)
	if aPos > bPos {
		t.Error("namespace declarations not sorted")
	}
}

func TestCanonicalizeNestedElements(t *testing.T) {
	input := []byte(`<root><child1><nested>content</nested></child1><child2/></root>`)
	result := canonicalize(input, nil)

	// Should have proper structure
	if !strings.Contains(string(result), "<child1><nested>content</nested></child1>") {
		t.Errorf("nested structure incorrect: %s", string(result))
	}
}

func TestCanonicalizeSelfClosingTags(t *testing.T) {
	input := []byte(`<root><empty/></root>`)
	result := canonicalize(input, nil)

	// Self-closing tags should be expanded
	if !strings.Contains(string(result), "</empty>") {
		t.Errorf("self-closing tag not expanded: %s", string(result))
	}
}

func TestCanonicalizeSOAPBody(t *testing.T) {
	input := []byte(`<soap:Body xmlns:soap="http://www.w3.org/2003/05/soap-envelope" xmlns:wsu="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd" wsu:Id="id-body-123">
    <wcf:GetStatus xmlns:wcf="http://wcf.dian.colombia">
      <wcf:trackId>test</wcf:trackId>
    </wcf:GetStatus>
  </soap:Body>`)

	result := canonicalize(input, nil)

	// Should contain required namespaces
	resultStr := string(result)
	if !strings.Contains(resultStr, "xmlns:soap") {
		t.Error("soap namespace missing")
	}
	if !strings.Contains(resultStr, "xmlns:wsu") {
		t.Error("wsu namespace missing")
	}
}

func TestCanonicalizeTimestamp(t *testing.T) {
	input := []byte(`<wsu:Timestamp xmlns:wsu="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd" wsu:Id="TS-123"><wsu:Created>2024-01-01T00:00:00.000Z</wsu:Created><wsu:Expires>2024-01-01T00:05:00.000Z</wsu:Expires></wsu:Timestamp>`)

	result := canonicalize(input, nil)

	resultStr := string(result)
	if !strings.Contains(resultStr, "wsu:Timestamp") {
		t.Error("Timestamp element missing")
	}
	if !strings.Contains(resultStr, "wsu:Created") {
		t.Error("Created element missing")
	}
	if !strings.Contains(resultStr, "wsu:Expires") {
		t.Error("Expires element missing")
	}
}

func TestCanonicalizeAttributeEscaping(t *testing.T) {
	// Test that existing escaped entities are preserved correctly
	input := []byte(`<root attr="a&amp;b">content</root>`)
	result := canonicalize(input, nil)

	// The & entity should remain escaped
	resultStr := string(result)
	if !strings.Contains(resultStr, "attr=") {
		t.Errorf("attribute missing: %s", resultStr)
	}
}

func TestCanonicalizeWhitespace(t *testing.T) {
	input := []byte(`<root>  content  with  spaces  </root>`)
	result := canonicalize(input, nil)

	// Whitespace in content should be preserved
	if !strings.Contains(string(result), "content  with  spaces") {
		t.Errorf("whitespace not preserved: %s", string(result))
	}
}

func TestEscapeAttrValue(t *testing.T) {
	tests := []struct {
		input    string
		expected string
	}{
		{"simple", "simple"},
		{"a&b", "a&amp;b"},
		{"a<b", "a&lt;b"},
		{`a"b`, "a&quot;b"},
		{"a\tb", "a&#x9;b"},
		{"a\nb", "a&#xA;b"},
		{"a\rb", "a&#xD;b"},
	}

	for _, tt := range tests {
		result := escapeAttrValue(tt.input)
		if result != tt.expected {
			t.Errorf("escapeAttrValue(%q) = %q, want %q", tt.input, result, tt.expected)
		}
	}
}

func TestContains(t *testing.T) {
	slice := []string{"a", "b", "c"}

	if !contains(slice, "a") {
		t.Error("contains should find 'a'")
	}
	if !contains(slice, "c") {
		t.Error("contains should find 'c'")
	}
	if contains(slice, "d") {
		t.Error("contains should not find 'd'")
	}
	if contains(nil, "a") {
		t.Error("contains should return false for nil slice")
	}
}
