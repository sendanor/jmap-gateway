package gateway

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func TestDraftValidation(t *testing.T) {
	for _, test := range []struct {
		name, part, value, recipient, keywords string
		want                                   string
	}{
		{"valid", `{"partId":"1","type":"text/plain"}`, `"hello"`, `{"email":"to@example.test"}`, `{"$seen":true}`, ""},
		{"bad charset", `{"partId":"1","type":"text/plain","charset":"unknown"}`, `"hello"`, `{"email":"to@example.test"}`, `{}`, "invalidProperties"},
		{"missing value", `{"partId":"1","type":"text/plain"}`, `null`, `{"email":"to@example.test"}`, `{}`, "invalidProperties"},
		{"invalid recipient", `{"partId":"1","type":"text/plain"}`, `"hello"`, `{"email":"to@example.test\r\n"}`, `{}`, "invalidProperties"},
		{"invalid name", `{"partId":"1","type":"text/plain"}`, `"hello"`, `{"email":"to@example.test","name":"name\nwrong"}`, `{}`, "invalidProperties"},
	} {
		t.Run(test.name, func(t *testing.T) {
			input := fmt.Sprintf(`{"mailboxIds":{"drafts":true},"from":[{"email":"from@example.test"}],
				"to":[%s],"keywords":%s,"textBody":[%s],"bodyValues":{"1":{"value":%s}}}`,
				test.recipient, test.keywords, test.part, test.value)
			draft, result := makeDraft(json.RawMessage(input), time.Now(), func(value string) bool { return value == "from@example.test" }, nil)
			body, seen := draft.raw, draft.keywords["$seen"]
			code, _ := result["type"].(string)
			if code != test.want || (result == nil && (len(body) == 0 || !seen)) {
				t.Fatalf("unexpected draft result %v, bytes %d, seen %t", result, len(body), seen)
			}
		})
	}
}

func TestSubmissionEnvelopeRestrictions(t *testing.T) {
	const base = "From: from@example.test\r\nTo: to@example.test\r\nMessage-ID: <0123456789abcdef0123456789abcdef@jmap.invalid>\r\nContent-Type: text/plain\r\n"
	for _, test := range []struct{ input, want string }{
		{"invalid header\r\n\r\n", "invalidEmail"},
		{base + "Resent-From: someone@example.test\r\n\r\n", "invalidEmail"},
		{strings.Replace(base, "from@example.test", "other@example.test", 1) + "\r\n", "forbiddenFrom"},
		{base + "Cc: not-an-address\r\n\r\n", "invalidEmail"},
		{strings.Replace(base, "text/plain", "text/html", 1) + "\r\n", "invalidEmail"},
	} {
		if _, got := prepareSubmission([]byte(test.input), "from@example.test", nil); got["type"] != test.want {
			t.Errorf("got %v, want %s", got, test.want)
		}
	}
}

func TestMIMEStructureAndAttachments(t *testing.T) {
	raw := []byte(strings.Join([]string{
		"Subject: =?x-unsupported?Q?Unable_to_decode?=",
		"Message-ID: <from-example@example.test>",
		"References: <earlier@example.test> <second@example.test>",
		"Content-Type: multipart/mixed; boundary=parts",
		"",
		"--parts",
		"Content-Type: text/plain; charset=utf-8",
		"Content-Language: en, fi",
		"",
		"plain",
		"--parts",
		"Content-Type: text/html; charset=utf-8",
		"",
		"<p>HTML</p>",
		"--parts",
		"Content-Type: application/pdf",
		"Content-Disposition: attachment; filename=example.pdf",
		"Content-Transfer-Encoding: base64",
		"",
		"UEZERGF0YQ==",
		"--parts",
		"Content-Type: invalid value",
		"",
		"other",
		"--parts--",
		"",
	}, "\r\n"))
	meta := emailMeta{ID: emailID("drafts", 1, 1)}
	parsed, failure := parseMIME(raw, meta.ID)
	if failure != "" {
		t.Fatal(failure)
	}
	if len(parsed.textBody) != 2 || len(parsed.htmlBody) != 2 || len(parsed.attachments) != 2 {
		t.Fatalf("unexpected MIME parts: text=%d, HTML=%d, attachments=%d", len(parsed.textBody), len(parsed.htmlBody), len(parsed.attachments))
	}
	if got := parsed.attachments[0]; string(got.Value) != "PFDData" || got.Data["name"] != "example.pdf" {
		t.Fatalf("wrong attachment: %v", got.Data)
	}
	fields := getArgs{
		Properties:     []string{"headers", "bodyValues", "bodyStructure", "subject", "references"},
		BodyProperties: []string{"partId", "type"}, FetchAllBodyValues: true,
	}
	record := parsed.emailRecord(&meta, fields)
	first := record["bodyStructure"].(object)["subParts"].([]object)[0]
	values := record["bodyValues"].(object)
	if first["type"] != "text/plain" || len(values) != 2 || len(record["headers"].([]object)) != 4 ||
		record["subject"] != "\uFFFD" || len(record["references"].([]string)) != 2 {
		t.Fatalf("unexpected MIME projection: %v", record)
	}
	fields.FetchAllBodyValues = false
	fields.FetchHTMLBodyValues = true
	values = parsed.emailRecord(&meta, fields)["bodyValues"].(object)
	if len(values) != 2 || values["1_1"].(object)["value"] != "plain" || values["1_2"].(object)["value"] != "<p>HTML</p>" {
		t.Fatalf("unexpected HTML body: %v", values)
	}
}

func TestMIMELimits(t *testing.T) {
	var nested strings.Builder
	for depth := range 14 {
		fmt.Fprintf(&nested, "Content-Type: multipart/mixed; boundary=x%d\r\n\r\n--x%d\r\n", depth, depth)
	}
	nested.WriteString("Content-Type: text/plain\r\n\r\nhello\r\n")
	for depth := 13; depth >= 0; depth-- {
		fmt.Fprintf(&nested, "--x%d--\r\n", depth)
	}
	for _, raw := range []string{
		"bad header\r\n\r\n",
		"Subject: " + strings.Repeat("x", 129<<10) + "\r\n\r\n",
		"Content-Type: multipart/mixed; boundary=parts\r\n\r\n--parts\r\ninvalid header\r\n\r\n",
		"Content-Type: text/plain\r\n\r\n" + strings.Repeat("x", 4*maxRaw+1),
		nested.String(),
	} {
		if _, failure := parseMIME([]byte(raw), emailID("drafts", 1, 1)); failure != "serverFail" {
			t.Fatalf("unacceptable MIME of size %d returned %q", len(raw), failure)
		}
	}
}

func TestMimeEncodedOctetsAndRawHeaders(t *testing.T) {
	id := emailID("fixture", 1, 1)
	raw := []byte("sUBJect: Original\r\nX-Order: one\r\nX-Fold: a\r\n\t b\r\nX-Order: two\r\n" +
		"Content-Type: text/plain; charset=iso-8859-1\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n=E9")
	message, failure := parseMIME(raw, id)
	if failure != "" || len(message.textBody) != 1 {
		t.Fatalf("MIME parse failed: %q", failure)
	}
	part := message.textBody[0]
	if string(part.Octets) != "\xe9" || string(part.Value) != "é" || part.Data["size"] != 1 ||
		part.Data["charset"] != "iso-8859-1" || part.Problem {
		t.Fatalf("transfer bytes %x, display bytes %x, attributes %v", part.Octets, part.Value, part.Data)
	}
	a := getArgs{Properties: []string{"headers", "textBody", "bodyValues"}, BodyProperties: []string{"headers"}, FetchTextBodyValues: true}
	record := message.messageRecord(a)
	headers := record["headers"].([]object)
	if headers[0]["name"] != "sUBJect" || headers[0]["value"] != " Original" ||
		headers[1]["value"] != " one" || headers[2]["value"] != " a\r\n\t b" || headers[3]["value"] != " two" {
		t.Fatalf("incorrect header order, case or original folding: %v", headers)
	}
	p := record["textBody"].([]object)[0]
	if len(p) != 1 || len(p["headers"].([]object)) != len(headers) {
		t.Fatal("part header projection differs from the root header")
	}

	digest := "Subject: Digest\r\nContent-Type: multipart/digest; boundary=fixture\r\n\r\n" +
		"--fixture\r\n\r\nSubject: Attached\r\n\r\nhello\r\n--fixture--\r\n"
	parsed, failure := parseMIME([]byte(digest), id)
	if failure != "" || len(parsed.attachments) != 1 || parsed.attachments[0].Data["type"] != "message/rfc822" ||
		!strings.HasPrefix(string(parsed.attachments[0].Octets), "Subject: Attached") {
		t.Fatalf("default MIME type in multipart/digest: %q", failure)
	}
}

func TestCharsetDecodeFailuresAndLimit(t *testing.T) {
	id := emailID("fixture", 1, 1)
	failed := "Subject: Unknown charset\r\nContent-Type: text/plain; charset=not-a-valid-encoding\r\n\r\nvalue"
	m, failure := parseMIME([]byte(failed), id)
	if failure != "" || !m.textBody[0].Problem || string(m.textBody[0].Octets) != "value" {
		t.Fatalf("unknown charset did not preserve source bytes: %q", failure)
	}
	massive := "Subject: Too large\r\nContent-Type: text/plain; charset=iso-8859-1\r\n\r\n" +
		strings.Repeat("\xe9", 3*maxRaw/2)
	if _, failure := parseMIME([]byte(massive), id); failure != "serverFail" {
		t.Fatalf("character-set expansion exceeded the limit: %q", failure)
	}
}

func TestMIMERelatedRootAndDownloadableAttachments(t *testing.T) {
	first := "Content-Type: text/plain\r\nContent-ID: <help@example.test>\r\n\r\nA related resource"
	root := "Content-Type: text/html\r\nContent-Disposition: attachment; filename=root.htmlBody\r\n" +
		"Content-ID: <root@example.test>\r\n\r\n<p>Root HTML</p>"
	image := "Content-Type: image/png\r\nContent-ID: <image@example.test>\r\n\r\nImage resource"
	file := "Content-Type: application/octet-stream\r\nContent-Disposition: attachment\r\n\r\nDownloadable file"
	wrapped := "Content-Type: multipart/mixed; boundary=file\r\nContent-Disposition: attachment\r\n\r\n" +
		"--file\r\nContent-Type: application/octet-stream\r\n\r\nDownloadable component\r\n--file--"
	inline := "Content-Type: image/png\r\nContent-Disposition: inline\r\n\r\nImage inline"
	for _, test := range []struct {
		name, media, start string
		parts              []string
		plain, html, files int
		downloadable       bool
	}{
		{"start", "related", `; start="<root@example.test>"`, []string{first, image, root}, 1, 1, 2, false},
		{"default", "related", "", []string{first, image}, 1, 1, 1, false},
		{"missing start", "related", `; start="<missing@example.test>"`, []string{first, image}, 1, 1, 1, false},
		{"download", "related", "", []string{first, image, file}, 1, 1, 2, true},
		{"download wrapper", "related", "", []string{first, wrapped}, 1, 1, 1, true},
		{"inline in mixed", "mixed", "", []string{first, inline}, 2, 2, 0, false},
		{"unmarked in mixed", "mixed", "", []string{first, image}, 1, 1, 1, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			raw := "MIME-Version: 1.0\r\nContent-Type: multipart/" + test.media + "; boundary=parts" + test.start + "\r\n\r\n" +
				"--parts\r\n" + strings.Join(test.parts, "\r\n--parts\r\n") + "\r\n--parts--\r\n"
			model, failure := parseMIME([]byte(raw), "e-test")
			if failure != "" {
				t.Fatalf("MIME parse failed: %s", failure)
			}
			if len(model.textBody) != test.plain || len(model.htmlBody) != test.html || len(model.attachments) != test.files ||
				model.messageRecord(getArgs{})["hasAttachment"] != test.downloadable {
				t.Fatalf("unexpected MIME projection: %v", model.messageRecord(getArgs{}))
			}
			if test.name == "start" && (model.htmlBody[0].Data["partId"] != "1_3" || model.attachments[0].Data["partId"] != "1_1" ||
				model.attachments[1].Data["partId"] != "1_2" || string(model.attachments[1].Octets) != "Image resource") {
				t.Fatal("presentation changed MIME order, IDs or file bytes")
			}
		})
	}
}

func TestMIMEAlternativeBodyProjection(t *testing.T) {
	part := func(kind, content string) string {
		return "Content-Type: " + kind + "\r\n\r\n" + content
	}
	multipart := func(kind, boundary string, parts ...string) string {
		return part("multipart/"+kind+"; boundary="+boundary, "--"+boundary+"\r\n"+
			strings.Join(parts, "\r\n--"+boundary+"\r\n")+"\r\n--"+boundary+"--")
	}
	inline := "Content-Type: image/png\r\nContent-Disposition: inline\r\n\r\ninline image"
	raw := multipart("mixed", "outer", inline, part("text/plain", "Header"),
		multipart("alternative", "alt",
			part("text/plain", "Older plain"),
			multipart("mixed", "plain", part("text/plain", "Preferred plain"), inline, part("text/plain", "Plain tail")),
			multipart("related", "rich", part("text/html", "<p>Preferred HTML</p>"), part("image/png", "inline related"))),
		part("text/plain", "Footer"))
	mime, failure := parseMIME([]byte(raw+"\r\n"), "e-fixture")
	if failure != "" {
		t.Fatalf("parse MIME: %s", failure)
	}
	ids := func(parts []*bodyPart) []string {
		out := make([]string, 0, len(parts))
		for _, part := range parts {
			out = append(out, part.Data["partId"].(string))
		}
		return out
	}
	if got := ids(mime.textBody); !reflect.DeepEqual(got, []string{"1_1", "1_2", "1_3_2_1", "1_3_2_2", "1_3_2_3", "1_4"}) {
		t.Fatalf("plain presentation: %v", got)
	}
	if got := ids(mime.htmlBody); !reflect.DeepEqual(got, []string{"1_1", "1_2", "1_3_3_1", "1_4"}) {
		t.Fatalf("HTML presentation: %v", got)
	}
	if got := ids(mime.attachments); !reflect.DeepEqual(got, []string{"1_3_1", "1_3_2_2", "1_3_3_2"}) {
		t.Fatalf("attachments: %v", got)
	}
	record := mime.messageRecord(getArgs{Properties: []string{"bodyValues"}, FetchTextBodyValues: true})
	values := record["bodyValues"].(object)
	if record["hasAttachment"] != false || record["preview"] != "Header" || len(values) != 4 ||
		values["1_3_2_1"].(object)["value"] != "Preferred plain" {
		t.Fatalf("incorrect text projection: %v", record)
	}
	all := mime.messageRecord(getArgs{Properties: []string{"bodyValues"}, FetchAllBodyValues: true})["bodyValues"].(object)
	if len(all) != 6 || all["1_3_1"].(object)["value"] != "Older plain" {
		t.Fatalf("unselected alternative unavailable: %v", all)
	}
	onlyHTML := multipart("alternative", "richonly", part("text/html", "<b>Old</b>"), part("text/html", "<p>Visible <b>fallback</b></p>"))
	fallback, failure := parseMIME([]byte(onlyHTML+"\r\n"), "e-fixture")
	if failure != "" || !reflect.DeepEqual(ids(fallback.textBody), []string{"1_2"}) || !reflect.DeepEqual(ids(fallback.htmlBody), []string{"1_2"}) ||
		fallback.messageRecord(getArgs{})["preview"] != "Visible fallback" {
		t.Fatalf("incorrect HTML-only fallback: %s %v", failure, fallback)
	}
}

func TestTruncateBodyValuePreservesHTMLTagBoundaries(t *testing.T) {
	const anchor = `ä<a title="1 > 0">Ω</a>`
	for _, test := range []struct {
		name, mediaType, value string
		limit                  int
		want                   string
		truncated              bool
	}{
		{"unlimited", "text/html", anchor, 0, anchor, false},
		{"exact size", "text/html", anchor, len(anchor), anchor, false},
		{"plain octets", "text/plain", "A😀B", 4, "A", true},
		{"quoted angle bracket", "text/html", anchor, len(`ä<a title="1 >`), "ä", true},
		{"after start tag", "text/html", anchor, len(`ä<a title="1 > 0">`), `ä<a title="1 > 0">`, true},
		{"within closing tag", "text/html", anchor, len(`ä<a title="1 > 0">Ω</a`), `ä<a title="1 > 0">Ω`, true},
		{"HTML text octets", "text/html", "<b>A😀B</b>", 6, "<b>A", true},
		{"cut before first tag", "text/html", "<strong>Hello</strong>", 2, "", true},
		{"comment", "text/html", "One<!-- <tag> -->Two", 11, "One", true},
		{"raw text", "text/html", "<script>a < b</script>", len("<script>a <"), "<script>a <", true},
		{"malformed tail", "text/html", `before<a title="unterminated`, 12, "before", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, truncated := truncateBodyValue(test.value, test.mediaType, test.limit)
			if got != test.want || truncated != test.truncated || !utf8.ValidString(got) ||
				test.limit > 0 && len(got) > test.limit {
				t.Fatalf("got %q and truncated=%v, expected %q and %v", got, truncated, test.want, test.truncated)
			}
		})
	}
}
