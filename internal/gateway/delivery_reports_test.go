package gateway

import (
	"encoding/base64"
	"io"
	"mime/quotedprintable"
	"net/mail"
	"os"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapserver"
	"github.com/emersion/go-imap/v2/imapserver/imapmemserver"
)

const reportRecipient = "to+dsn@example.test"

func reportFixture(envid, recipients string) string {
	return "From: relay@example.test\r\nSubject: Delivery report\r\n" +
		"MIME-Version: 1.0\r\nContent-Type: multipart/report; report-type=delivery-status; boundary=test\r\n\r\n" +
		"--test\r\nContent-Type: text/plain\r\n\r\nStatus report\r\n" +
		"--test\r\nContent-Type: message/delivery-status\r\n\r\n" +
		"Original-Envelope-Id: " + envid + "\r\nReporting-MTA: dns; relay.example.test\r\n\r\n" +
		recipients + "\r\n--test--\r\n"
}

func parseDeliveryReport(raw []byte) (string, map[string]reportOutcome) {
	_, body := readReport(raw)
	return parseDeliveryFields(body)
}

func TestDeliveryReportParsing(t *testing.T) {
	recipients := "Original-Recipient: rfc822; " + reportRecipient + "\r\n" +
		"Final-Recipient: rfc822; forwarded@example.test\r\nAction: delivered\r\nStatus: 2.0.0\r\n" +
		"Diagnostic-Code: smtp; 250 2.0.0 Delivered\r\n\r\n" +
		"Final-Recipient: rfc822; second@example.test\r\nAction: failed\r\nStatus: 5.1.1\r\n" +
		"Diagnostic-Code: smtp; 550 5.1.1 Missing\r\n\r\n" +
		"Final-Recipient: rfc822; third@example.test\r\nAction: delayed\r\nStatus: 4.1.1\r\n\r\n" +
		"Final-Recipient: rfc822; mismatch@example.test\r\nAction: delivered\r\nStatus: 5.1.1\r\n\r\n" +
		"Final-Recipient: rfc822; bad@example.test\r\nAction: failed\r\nStatus: invalid\r\n"
	raw := reportFixture("track", recipients)
	envid, outcomes := parseDeliveryReport([]byte(raw))
	if envid != "track" || !reflect.DeepEqual(outcomes, map[string]reportOutcome{
		reportRecipient:       {Delivered: "yes", Reply: "250 2.0.0 Delivered"},
		"second@example.test": {Delivered: "no", Reply: "550 5.1.1 Missing"},
		"third@example.test":  {},
	}) {
		t.Fatalf("unexpected report result: %s %v", envid, outcomes)
	}
	for _, tc := range []struct{ name, raw string }{
		{"bad message", "not a message"},
		{"wrong MIME", strings.Replace(raw, "multipart/report", "multipart/mixed", 1)},
		{"no delivery part", strings.Replace(raw, "message/delivery-status", "text/plain", 1)},
		{"truncated", strings.TrimSuffix(raw, "\r\n--test--\r\n")},
		{"no ENVID", reportFixture("", recipients)},
		{"malformed recipient block", reportFixture("track", "invalid field\r\n")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if key, outcomes := parseDeliveryReport([]byte(tc.raw)); key != "" || outcomes != nil {
				t.Fatalf("parsed invalid report: %s %v", key, outcomes)
			}
		})
	}
}

type reportFolderSession struct {
	imapserver.Session
	readOnly *atomic.Bool
}

func (s reportFolderSession) Select(name string, options *imap.SelectOptions) (*imap.SelectData, error) {
	selected, err := s.Session.Select(name, options)
	if err == nil && name == "Plain" && s.readOnly.Load() {
		selected.ReadOnly = true
	}
	return selected, err
}

type reportLiteral struct{ *strings.Reader }

func (r reportLiteral) Size() int64 { return r.Reader.Size() }

func mdnFixture(id, recipient, disposition string) string {
	fields := "Final-Recipient: rfc822; " + recipient + "\r\nOriginal-Message-ID: " + id +
		"\r\nDisposition: manual-action/MDN-sent-manually; " + disposition + "\r\n"
	return strings.ReplaceAll(strings.Replace(reportFixture("unused", fields),
		"Original-Envelope-Id: unused\r\nReporting-MTA: dns; relay.example.test\r\n\r\n", "", 1),
		"delivery-status", "disposition-notification")
}

func TestMDNFields(t *testing.T) {
	const id = "<sample@example.test>"
	raw := mdnFixture(id, reportRecipient, "DISPLAYED")
	for _, test := range []string{
		strings.Replace(raw, "Final-Recipient:", "X-Missing-Recipient:", 1),
		strings.Replace(raw, "Final-Recipient: rfc822;", "Final-Recipient: unknown;", 1),
		mdnFixture(id, "ääni@example.test", "displayed"),
		strings.Replace(mdnFixture(id, `\x{D800}@example.test`, "displayed"), "rfc822;", "utf-8;", 1),
		strings.Replace(raw, id, "sample@example.test", 1),
		strings.Replace(raw, id, "<invalid>", 1),
		strings.Replace(raw, "manual-action", "invalid-action", 1),
		strings.Replace(raw, "MDN-sent-manually", "invalid-mode", 1),
		strings.Replace(raw, "DISPLAYED", "invalid-disposition", 1),
		strings.Replace(raw, "DISPLAYED", "DISPLAYED\r\nDisposition: manual-action/MDN-sent-manually; deleted", 1),
	} {
		_, fields := readReport([]byte(test))
		if key, outcomes := parseDispositionFields(fields); key != "" || outcomes != nil {
			t.Fatalf("malformed MDN produced an outcome: %v", outcomes)
		}
	}
	for _, disposition := range []string{"displayed", "deleted", "dispatched", "processed"} {
		kind, fields := readReport([]byte(mdnFixture(id, reportRecipient, disposition)))
		key, outcomes := parseDispositionFields(fields)
		if kind != "disposition-notification" || key != reportMessageIDKey(id) ||
			!reflect.DeepEqual(outcomes, map[string]reportOutcome{reportRecipient: {Displayed: disposition == "displayed"}}) {
			t.Fatalf("unexpected MDN outcome: %s %s %v", kind, key, outcomes)
		}
	}
}

func TestDeliveryReportCorrelation(t *testing.T) {
	cfg := testConfig(t)
	cfg.SMTPDeliveryNotifications, cfg.SMTPDeliveryReportMailbox = true, "Plain"
	cert, ca := testTLS(t)
	var readOnly atomic.Bool
	address, user := serveTestIMAP(t, cfg.IMAP, cert, imap.CapSet{imap.CapIMAP4rev1: {}, imap.CapUIDPlus: {}},
		func(s imapserver.Session) imapserver.Session { return reportFolderSession{s, &readOnly} })
	cfg.IMAP.Address, cfg.IMAP.CAFile, cfg.SMTP.CAFile = address, ca, ca
	address, relay := serveTestSMTP(t, cfg.SMTP, cert, "dsn")
	cfg.SMTP.Address = address
	g, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = g.Close() }()
	call := func(method string, args object) object {
		t.Helper()
		args["accountId"] = cfg.AccountID
		result := gatewayCalls(t, g, cfg.Token, [3]any{method, args, "report"})[0]
		if result.Name != method {
			t.Fatalf("%s returned %v", method, result)
		}
		return result.Args
	}
	draft := draftFixture(mailboxID(cfg.AccountID, "Drafts"), cfg.IdentityEmail)
	email := call("Email/set", object{"create": object{"draft": draft}})["created"].(map[string]any)["draft"].(map[string]any)["id"]
	envid := "client-id"
	envelope := testEnvelope(cfg.IdentityEmail, reportRecipient)
	envelope.From.Parameters = map[string]*string{"ENVID": &envid}
	submit := func() object {
		return call("EmailSubmission/set", object{"create": object{
			"send": object{"emailId": email, "identityId": identityID, "envelope": envelope},
		}})["created"].(map[string]any)["send"].(map[string]any)
	}
	submission := submit()["id"]
	if err := <-relay.done; err != nil {
		t.Fatal(err)
	}
	wire, err := mail.ReadMessage(strings.NewReader(<-relay.received))
	if err != nil {
		t.Fatal(err)
	}
	messageID := wire.Header.Get("Message-Id")
	prefix := "FROM:<" + cfg.IdentityEmail + "> ENVID="
	key, ok := strings.CutPrefix(<-relay.mailFrom, prefix)
	if !ok || !strings.HasPrefix(key, "jmap-") {
		t.Fatalf("missing gateway report key: %q", key)
	}
	if submit()["id"] != submission {
		t.Fatal("replay with original envelope created a new submission")
	}
	envid = key
	if submit()["id"] != submission {
		t.Fatal("replay with effective envelope created a new submission")
	}
	get := func() (any, map[string]any) {
		t.Helper()
		result := call("EmailSubmission/get", object{"ids": []any{submission}})
		return result["state"], result["list"].([]any)[0].(map[string]any)
	}
	initial, _ := get()
	newReport := func(recipient, action, status, diagnostic string) string {
		return "Final-Recipient: rfc822; " + recipient + "\r\nAction: " + action + "\r\nStatus: " + status +
			"\r\n" + diagnostic
	}
	now := time.Now().UTC()
	appendReport := func(path, content string, received time.Time) {
		t.Helper()
		if _, err := user.Append(path, reportLiteral{strings.NewReader(content)}, &imap.AppendOptions{Time: received}); err != nil {
			t.Fatal(err)
		}
	}
	appendReport("INBOX", reportFixture(key, newReport(reportRecipient, "delivered", "2.0.0", "")), now)
	appendReport("Plain", reportFixture("wrong", newReport(reportRecipient, "delivered", "2.0.0", "")), now)
	appendReport("Plain", reportFixture(key, newReport("other@example.test", "delivered", "2.0.0", "")), now)
	appendReport("Plain", reportFixture(key, newReport(reportRecipient, "delayed", "4.0.0", "")), now)
	failed := reportFixture(key, newReport(reportRecipient, "failed", "5.1.1", "Diagnostic-Code: smtp; 550 5.1.1 Missing\r\n"))
	appendReport("Plain", failed, now.Add(time.Minute))
	appendReport("Plain", reportFixture(key, newReport(reportRecipient, "delivered", "2.0.0", "")), now.Add(2*time.Minute))
	if state, row := get(); state != initial || len(row["dsnBlobIds"].([]any)) != 0 {
		t.Fatalf("writable IMAP folder affected delivery status: %v", row)
	}
	readOnly.Store(true)

	// A failed ledger write must not publish a state the next process cannot read.
	g.ledger.files.rename = func(string, string) error { return os.ErrPermission }
	if state, row := get(); state != initial || len(row["dsnBlobIds"].([]any)) != 0 {
		t.Fatalf("an uncommitted report affected delivery status: %v", row)
	}
	reopen := func() {
		t.Helper()
		if err := g.Close(); err != nil {
			t.Fatal(err)
		}
		g, err = New(cfg)
		if err != nil {
			t.Fatal(err)
		}
	}
	reopen()
	changes := call("EmailSubmission/changes", object{"sinceState": initial})
	if !reflect.DeepEqual(changes["updated"], []any{submission}) {
		t.Fatalf("missing submission change: %v", changes)
	}
	state, row := get()
	got := row["deliveryStatus"].(map[string]any)[reportRecipient]
	want := map[string]any{"delivered": "no", "displayed": "unknown", "smtpReply": "550 5.1.1 Missing"}
	ids := row["dsnBlobIds"].([]any)
	if !reflect.DeepEqual(got, want) || len(ids) != 3 {
		t.Fatalf("unexpected delivery result: %v %v", got, ids)
	}
	response := gatewayRequest(g, "GET", "/download/"+cfg.AccountID+"/"+ids[1].(string)+"/report.eml", cfg.Token, nil)
	if response.Code != 200 || response.Body.String() != failed {
		t.Fatalf("delivery report download returned %d", response.Code)
	}
	suppressed := mdnFixture(messageID, reportRecipient, "displayed")
	ambiguous := mdnFixture("<duplicate@example.test>", reportRecipient, "displayed")
	g.ledger.records["other"] = submissionRecord{Status: "pending", MessageIDKey: reportMessageIDKey("<duplicate@example.test>")}
	g.ledger.records["duplicate"] = submissionRecord{Status: "accepted", MessageIDKey: reportMessageIDKey("<duplicate@example.test>")}
	appendReport("Plain", ambiguous, now.Add(3*time.Minute))
	if _, current := get(); !reflect.DeepEqual(current, row) {
		t.Fatal("an ambiguous Message-ID changed submission state")
	}
	// The duplicate reservation was rejected before delivery.
	delete(g.ledger.records, "other")
	delete(g.ledger.records, "duplicate")
	appendReport("INBOX", suppressed, now)
	appendReport("Plain", mdnFixture(messageID, "other@example.test", "displayed"), now.Add(4*time.Minute))
	deleted := mdnFixture(messageID, reportRecipient, "deleted")
	appendReport("Plain", deleted, now.Add(5*time.Minute))
	displayState, deletedRow := get()
	if len(deletedRow["mdnBlobIds"].([]any)) != 1 || deletedRow["deliveryStatus"].(map[string]any)[reportRecipient].(map[string]any)["displayed"] != "unknown" {
		t.Fatalf("unexpected deleted disposition: %v", deletedRow)
	}
	appendReport("Plain", suppressed, now.Add(6*time.Minute))
	delta := call("EmailSubmission/changes", object{"sinceState": displayState})
	if !reflect.DeepEqual(delta["updated"], []any{submission}) {
		t.Fatalf("missing MDN submission delta: %v", delta)
	}
	state, row = get()
	status := row["deliveryStatus"].(map[string]any)[reportRecipient].(map[string]any)
	mdnIDs := row["mdnBlobIds"].([]any)
	if len(mdnIDs) != 2 || status["displayed"] != "yes" || status["delivered"] != "no" {
		t.Fatalf("unexpected MDN submission result: %v", row)
	}
	response = gatewayRequest(g, "GET", "/download/"+cfg.AccountID+"/"+mdnIDs[1].(string)+"/report.eml", cfg.Token, nil)
	if response.Code != 200 || response.Body.String() != suppressed {
		t.Fatalf("disposition report download returned %d", response.Code)
	}
	reopen()
	after, saved := get()
	if after != state || !reflect.DeepEqual(saved, row) {
		t.Fatal("report outcome changed on restart")
	}
}

func TestDeliveryReportMissingSourceOrBudget(t *testing.T) {
	g := &Gateway{
		config: Config{SMTPDeliveryReportMailbox: "reports"},
		ledger: &ledger{records: map[string]submissionRecord{"key": {Status: "accepted", ReportKey: "track"}}},
	}
	for _, op := range []*operation{
		{g: g, snapshotFailure: "serverUnavailable"},
		{g: g, snapshot: &snapshot{}},
		{g: g, snapshot: &snapshot{boxes: []*box{{Path: "reports", ACL: &mailboxACL{}}}}},
		{g: g, rawBytes: 12 * maxRaw, snapshot: &snapshot{
			boxes:  []*box{{Path: "reports", ID: "box"}},
			emails: map[string]*emailMeta{"e-a": {ID: "e-a", MailboxID: "box", Size: 1}},
		}},
	} {
		op.refreshDeliveryReports()
		if len(g.ledger.records["key"].DeliveryReports) != 0 {
			t.Fatal("recorded an unavailable delivery report")
		}
	}
}

func TestMDNWithoutStoredReply(t *testing.T) {
	entry := submissionRecord{DeliveryReports: []submissionReport{{
		MDN: true, BlobID: "b-report", Outcomes: map[string]reportOutcome{reportRecipient: {Displayed: true}},
	}}}
	row := submissionObject(entry)
	if !reflect.DeepEqual(row["mdnBlobIds"], []string{"b-report"}) || row["deliveryStatus"].(object) != nil {
		t.Fatalf("report fabricated SMTP reply evidence: %v", row)
	}
}

func TestInternationalReportParts(t *testing.T) {
	const recipient = "ää+to@bücher.example"
	const recipientKey = "ää+to@xn--bcher-kva.example"
	const id = "<lähetys@example.test>"
	mdn := mdnFixture(id, recipient, "displayed")
	mdn = strings.Replace(mdn, "message/disposition-notification", "message/global-disposition-notification", 1)
	mdn = strings.Replace(mdn, "Final-Recipient: rfc822;", "Final-Recipient: utf-8;", 1)
	prefix, fields, _ := strings.Cut(mdn, "message/global-disposition-notification\r\n\r\n")
	fields, _, _ = strings.Cut(fields, "\r\n--test--")
	prefix += "message/global-disposition-notification\r\n"
	qp := new(strings.Builder)
	writer := quotedprintable.NewWriter(qp)
	_, _ = writer.Write([]byte(fields))
	_ = writer.Close()
	for _, test := range []struct{ transfer, encoded string }{
		{"8bit", fields},
		{"base64", base64.StdEncoding.EncodeToString([]byte(fields))},
		{"quoted-printable", qp.String()},
	} {
		raw := prefix + "Content-Transfer-Encoding: " + test.transfer + "\r\n\r\n" + test.encoded + "\r\n--test--\r\n"
		kind, body := readReport([]byte(raw))
		message, outcomes := parseDispositionFields(body)
		if kind != "disposition-notification" || message != reportMessageIDKey(id) ||
			!reflect.DeepEqual(outcomes, map[string]reportOutcome{recipientKey: {Displayed: true}}) {
			t.Fatalf("%s MDN parsed as %q %q %#v", test.transfer, kind, message, outcomes)
		}
	}
	for _, test := range []struct{ transfer, encoded string }{
		{"invalid", fields},
		{"base64", "!"},
		{"8bit", "\xff"},
	} {
		raw := prefix + "Content-Transfer-Encoding: " + test.transfer + "\r\n\r\n" + test.encoded + "\r\n--test--\r\n"
		if kind, body := readReport([]byte(raw)); kind != "" || body != nil {
			t.Fatalf("accepted invalid %s MIME report", test.transfer)
		}
	}

	dsn := reportFixture("track", "Original-Recipient: utf-8; "+`\x{E4}\x{E4}\x{2B}to@b\x{FC}cher.example`+
		"\r\nFinal-Recipient: rfc822; forwarded@example.test\r\nAction: delivered\r\nStatus: 2.0.0\r\n"+
		"Diagnostic-Code: smtp; 250 2.0.0 Käsitelty\r\n")
	dsn = strings.Replace(dsn, "message/delivery-status", "message/global-delivery-status", 1)
	envid, outcomes := parseDeliveryReport([]byte(dsn))
	if envid != "track" || !reflect.DeepEqual(outcomes, map[string]reportOutcome{
		recipientKey: {Delivered: "yes", Reply: "250 2.0.0 Käsitelty"},
	}) {
		t.Fatalf("unexpected international DSN: %q %v", envid, outcomes)
	}
}

func TestRecoverSMTPAcceptanceFromTrustedDSN(t *testing.T) {
	for _, test := range []struct {
		name, action, status, delivered string
		checkpointFailure               bool
	}{
		{"delivered after lost final reply", "delivered", "2.0.0", "yes", false},
		{"permanent failure after lost final reply", "failed", "5.1.1", "no", false},
		{"delay after lost final reply", "delayed", "4.0.0", "unknown", false},
		{"checkpoint write failure", "delivered", "2.0.0", "", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg := testConfig(t)
			cfg.SMTPDeliveryNotifications, cfg.SMTPDeliveryReportMailbox = true, "Plain"
			cert, ca := testTLS(t)
			var readOnly atomic.Bool
			readOnly.Store(true)
			var user *imapmemserver.User
			cfg.IMAP.Address, user = serveTestIMAP(t, cfg.IMAP, cert, imap.CapSet{imap.CapIMAP4rev1: {}, imap.CapUIDPlus: {}},
				func(session imapserver.Session) imapserver.Session { return reportFolderSession{session, &readOnly} })
			cfg.IMAP.CAFile, cfg.SMTP.CAFile = ca, ca
			var relay *smtpFixture
			cfg.SMTP.Address, relay = serveTestSMTP(t, cfg.SMTP, cert, "dsn-lost-reply")
			g, err := New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = g.Close() }()
			call := func(method string, args object) object {
				t.Helper()
				args["accountId"] = cfg.AccountID
				result := gatewayCalls(t, g, cfg.Token, [3]any{method, args, "verify"})[0]
				if result.Name != method {
					t.Fatalf("%s returned %v", method, result)
				}
				return result.Args
			}
			before := call("EmailSubmission/get", object{})["state"]
			draft := draftFixture(mailboxID(cfg.AccountID, "Drafts"), cfg.IdentityEmail)
			email := call("Email/set", object{"create": object{"draft": draft}})["created"].(map[string]any)["draft"].(map[string]any)["id"]
			envelope := testEnvelope(cfg.IdentityEmail, reportRecipient, "plain@example.test")
			notify := "SUCCESS,FAILURE"
			envelope.To[0].Parameters = map[string]*string{"NOTIFY": &notify}
			submit := func() object {
				return call("EmailSubmission/set", object{"create": object{
					"send": object{"emailId": email, "identityId": identityID, "envelope": envelope},
				}})
			}
			if test.checkpointFailure {
				rename := g.ledger.files.rename
				writes := 0
				g.ledger.files.rename = func(source, destination string) error {
					writes++
					if writes == 2 {
						return os.ErrPermission
					}
					return rename(source, destination)
				}
			}
			failure := submit()["notCreated"].(map[string]any)["send"].(map[string]any)
			if failure["type"] != "serverFail" {
				t.Fatalf("submission failure: %v", failure)
			}
			smtpErr := <-relay.done
			if test.checkpointFailure {
				if smtpErr != io.EOF || len(relay.received) != 0 || !g.ledger.failed {
					t.Fatalf("SMTP DATA committed despite failed checkpoint: %v", smtpErr)
				}
			} else if smtpErr != nil || len(relay.received) != 1 {
				t.Fatalf("SMTP fixture did not receive DATA: %v", smtpErr)
			}
			key, ok := strings.CutPrefix(<-relay.mailFrom, "FROM:<"+cfg.IdentityEmail+"> ENVID=")
			if !ok || key == "" {
				t.Fatal("SMTP report identifier was absent")
			}
			if err := g.Close(); err != nil {
				t.Fatal(err)
			}
			g, err = New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			target := "Final-Recipient: rfc822; " + reportRecipient + "\r\nAction: " + test.action + "\r\nStatus: " + test.status + "\r\n"
			appendReport := func(folder, key, fields string) {
				t.Helper()
				raw := reportFixture(key, fields)
				if _, err := user.Append(folder, reportLiteral{strings.NewReader(raw)}, &imap.AppendOptions{}); err != nil {
					t.Fatal(err)
				}
			}
			appendReport("INBOX", key, target)
			appendReport("Plain", key+"wrong", target)
			appendReport("Plain", key, strings.Replace(target, reportRecipient, "unrelated@example.test", 1))
			if !test.checkpointFailure {
				// An MDN alone cannot confirm transaction acceptance, even when it
				// arrives before a valid DSN.
				wire, err := mail.ReadMessage(strings.NewReader(<-relay.received))
				if err != nil {
					t.Fatal(err)
				}
				mdn := mdnFixture(wire.Header.Get("Message-Id"), reportRecipient, "displayed")
				if _, err := user.Append("Plain", reportLiteral{strings.NewReader(mdn)}, &imap.AppendOptions{}); err != nil {
					t.Fatal(err)
				}
			}
			query := func() []any {
				return call("EmailSubmission/query", object{"filter": object{"emailIds": []any{email}}})["ids"].([]any)
			}
			if ids := query(); len(ids) != 0 || submit()["notCreated"].(map[string]any)["send"].(map[string]any)["type"] != "serverFail" {
				t.Fatalf("unconfirmed acceptance became visible or replayable: %v", ids)
			}
			appendReport("Plain", key, target)
			ids := query()
			if test.checkpointFailure {
				if len(ids) != 0 {
					t.Fatalf("insufficient checkpoint allowed recovery: %v", ids)
				}
				return
			}
			if len(ids) != 1 {
				t.Fatalf("DSN did not recover exactly one submission: %v", ids)
			}
			id := ids[0]
			change := call("EmailSubmission/changes", object{"sinceState": before})
			if !reflect.DeepEqual(change["created"], []any{id}) {
				t.Fatalf("missing recovery change: %v", change)
			}
			row := call("EmailSubmission/get", object{"ids": ids})["list"].([]any)[0].(map[string]any)
			statuses := row["deliveryStatus"].(map[string]any)
			first := statuses[reportRecipient].(map[string]any)
			second := statuses["plain@example.test"].(map[string]any)
			if first["delivered"] != test.delivered || first["displayed"] != "yes" || second["delivered"] != "unknown" ||
				len(row["dsnBlobIds"].([]any)) != 1 || len(row["mdnBlobIds"].([]any)) != 1 {
				t.Fatalf("recovery conflated acceptance, delivery, or display: %v", row)
			}
			replayed := submit()["created"].(map[string]any)["send"].(map[string]any)
			if replayed["id"] != id {
				t.Fatalf("replay changed submission id: %v", replayed)
			}
			if err := g.Close(); err != nil {
				t.Fatal(err)
			}
			g, err = New(cfg)
			if err != nil || !reflect.DeepEqual(query(), ids) {
				t.Fatalf("recovered acceptance did not survive restart: %v", err)
			}
		})
	}
}
