package gateway

import (
	"bufio"
	"bytes"
	"cmp"
	"encoding/base64"
	"io"
	"maps"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"net/textproto"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

const maxDeliveryReportsPerScan = 32

var dsnStatus = regexp.MustCompile(`^[245]\.[0-9]{1,3}\.[0-9]{1,3}$`)
var diagnosticReply = regexp.MustCompile(`^[245][0-9]{2}(?: |$)`)

type submissionReport struct {
	BlobID   string
	Received time.Time
	Outcomes map[string]reportOutcome
	MDN      bool `json:",omitempty"`
}

type reportOutcome struct {
	Delivered string
	Reply     string
	Displayed bool `json:",omitempty"`
}

func (entry submissionRecord) effectiveDSN() *dsnOptions {
	if entry.ReportKey == "" {
		return entry.DSN
	}
	// Report keys are generated only for explicit DSN submissions.
	options := *entry.DSN
	options.Sender = make(map[string]string, len(entry.DSN.Sender)+1)
	maps.Copy(options.Sender, entry.DSN.Sender)
	options.Sender["ENVID"] = entry.ReportKey
	return &options
}

func (op *operation) refreshDeliveryReports() {
	path, ledger := op.g.config.SMTPDeliveryReportMailbox, op.g.ledger
	if path == "" || op.deliveryReportsScanned || ledger.failed {
		return
	}
	op.deliveryReportsScanned = true
	keys := make(map[string]string)
	ids := make(map[string]string)
	stored := make(map[string]bool)
	for key, entry := range ledger.records {
		if entry.MessageIDKey != "" {
			// Any reuse, including a destroyed or uncertain submission, makes
			// this Message-ID ambiguous within the account.
			if _, exists := ids[entry.MessageIDKey]; exists || entry.Status != "accepted" {
				ids[entry.MessageIDKey] = ""
			} else {
				ids[entry.MessageIDKey] = key
			}
		}
		// A pending reservation with recorded RCPT replies made it to the
		// durable checkpoint before DATA completion. Only a DSN can reconcile it.
		if entry.ReportKey != "" && (entry.Status == "accepted" ||
			entry.Status == "pending" && len(entry.AcceptedReplies) != 0) {
			keys[entry.ReportKey] = key
		}
		if entry.Status != "accepted" {
			continue
		}
		for _, report := range entry.DeliveryReports {
			stored[report.BlobID] = true
		}
	}
	if len(keys)+len(ids) == 0 || op.loadMail() != "" {
		return
	}
	var folder *box
	for _, candidate := range op.snapshot.boxes {
		if candidate.Path == path {
			folder = candidate
			break
		}
	}
	if folder == nil || !folder.mayReadItems() || folder.Writable || folder.CanChangePath {
		return
	}
	checked := op.g.checkedDeliveryReports
	if checked == nil || len(checked) >= maxMessages {
		checked = make(map[string]bool)
		op.g.checkedDeliveryReports = checked
	}
	var candidates []*emailMeta
	for _, email := range op.snapshot.emails {
		if email.MailboxID == folder.ID && !checked[email.ID] && !stored["b-"+email.ID[2:]] && email.Size <= maxRaw {
			candidates = append(candidates, email)
		}
	}
	slices.SortFunc(candidates, func(a, b *emailMeta) int {
		if order := a.Received.Compare(b.Received); order != 0 {
			return order
		}
		return cmp.Compare(a.UID, b.UID)
	})
	var next map[string]submissionRecord
	recovered := false
	for _, email := range candidates[:min(len(candidates), maxDeliveryReportsPerScan)] {
		data, failure := op.readRaw(email)
		if failure != "" {
			continue
		}
		checked[email.ID] = true
		kind, report := readReport(data)
		var key string
		var reported map[string]reportOutcome
		switch kind {
		case "delivery-status":
			var envid string
			envid, reported = parseDeliveryFields(report)
			key = keys[envid]
		case "disposition-notification":
			var id string
			id, reported = parseDispositionFields(report)
			key = ids[id]
		}
		if key == "" {
			continue
		}
		entry := ledger.records[key]
		if next != nil {
			entry = next[key]
		}
		outcomes := make(map[string]reportOutcome)
		for _, recipient := range entry.recipients() {
			address, _ := smtpAddressKey(recipient)
			if outcome, found := reported[address]; found {
				outcomes[recipient] = outcome
			}
		}
		if len(outcomes) == 0 {
			continue
		}
		if next == nil {
			next = maps.Clone(ledger.records)
		}
		if entry.Status == "pending" {
			entry.Status = "accepted"
			recovered = true
		}
		entry.DeliveryReports = append(slices.Clone(entry.DeliveryReports), submissionReport{
			BlobID: "b-" + email.ID[2:], Received: email.Received, Outcomes: outcomes, MDN: kind == "disposition-notification",
		})
		slices.SortStableFunc(entry.DeliveryReports, func(a, b submissionReport) int {
			return a.Received.Compare(b.Received)
		})
		next[key] = entry
	}
	if next != nil {
		previous := ledger.records
		ledger.records = next
		if visible, err := ledger.persist(); err != nil && !visible {
			ledger.records = previous
		}
		if recovered {
			// Revisit MDNs that could not be matched while a submission was pending.
			clear(checked)
		}
	}
}

func readReport(raw []byte) (string, []byte) {
	message, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return "", nil
	}
	kind, args, err := mime.ParseMediaType(message.Header.Get("Content-Type"))
	reportType := strings.TrimPrefix(strings.ToLower(args["report-type"]), "global-")
	if err != nil || kind != "multipart/report" || (reportType != "delivery-status" && reportType != "disposition-notification") {
		return "", nil
	}
	parts := multipart.NewReader(message.Body, args["boundary"])
	for {
		part, err := parts.NextRawPart()
		if err != nil {
			return "", nil
		}
		kind, _, _ := mime.ParseMediaType(part.Header.Get("Content-Type"))
		if kind != "message/"+reportType && kind != "message/global-"+reportType {
			continue
		}
		var reader io.Reader = part
		switch strings.ToLower(part.Header.Get("Content-Transfer-Encoding")) {
		case "", "7bit", "8bit", "binary":
		case "base64":
			reader = base64.NewDecoder(base64.StdEncoding, reader)
		case "quoted-printable":
			reader = quotedprintable.NewReader(reader)
		default:
			return "", nil
		}
		body, err := io.ReadAll(reader)
		if err != nil || !utf8.Valid(body) {
			return "", nil
		}
		return reportType, bytes.TrimRight(body, "\r\n")
	}
}

func parseDeliveryFields(body []byte) (string, map[string]reportOutcome) {
	input := reportFields(body)
	first, err := input.ReadMIMEHeader()
	envid := first.Get("Original-Envelope-Id")
	if err != nil || envid == "" || first.Get("Reporting-MTA") == "" {
		return "", nil
	}
	outcomes := make(map[string]reportOutcome)
	for {
		fields, err := input.ReadMIMEHeader()
		if len(fields) == 0 && err == io.EOF {
			return envid, outcomes
		}
		if err != nil {
			return "", nil
		}
		key := reportRecipientKey(fields)
		status := fields.Get("Status")
		if key == "" || !dsnStatus.MatchString(status) {
			continue
		}
		var outcome reportOutcome
		switch strings.ToLower(fields.Get("Action")) {
		case "delivered":
			if status[0] == '2' {
				outcome.Delivered = "yes"
			}
		case "failed":
			if status[0] == '5' {
				outcome.Delivered = "no"
			}
		case "delayed", "relayed", "expanded":
			outcomes[key] = outcome
			continue
		}
		if outcome.Delivered == "" {
			continue
		}
		protocol, reply, _ := strings.Cut(fields.Get("Diagnostic-Code"), ";")
		reply = strings.TrimSpace(reply)
		if strings.EqualFold(strings.TrimSpace(protocol), "smtp") && diagnosticReply.MatchString(reply) && reply[0] == status[0] {
			outcome.Reply = strings.ToValidUTF8(reply, "\uFFFD")
		}
		outcomes[key] = outcome
	}
}

func reportFields(body []byte) *textproto.Reader {
	return textproto.NewReader(bufio.NewReader(io.MultiReader(bytes.NewReader(body), strings.NewReader("\r\n\r\n"))))
}

func reportRecipientKey(fields textproto.MIMEHeader) string {
	address := fields.Get("Original-Recipient")
	if address == "" {
		address = fields.Get("Final-Recipient")
	}
	kind, value, ok := strings.Cut(address, ";")
	value = strings.TrimSpace(value)
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "rfc822":
		ok = ok && !containsEightBit([]byte(value))
	case "utf-8":
		value, ok = decodeUnitext(value)
	default:
		return ""
	}
	key, valid := smtpAddressKey(value)
	if !ok || !valid {
		return ""
	}
	return key
}

func reportMessageIDKey(value string) string {
	value, enclosed := strings.CutPrefix(strings.TrimSpace(value), "<")
	value, closed := strings.CutSuffix(value, ">")
	valid := validMessageID(value)
	if containsEightBit([]byte(value)) {
		_, valid = smtpAddressKey(value)
	}
	if !enclosed || !closed || !valid {
		return ""
	}
	return digest(value)
}

func parseDispositionFields(body []byte) (string, map[string]reportOutcome) {
	fields, err := reportFields(body).ReadMIMEHeader()
	if err != nil || len(fields["Final-Recipient"]) != 1 || len(fields["Original-Recipient"]) > 1 ||
		len(fields["Original-Message-Id"]) != 1 || len(fields["Disposition"]) != 1 {
		return "", nil
	}
	id := reportMessageIDKey(fields.Get("Original-Message-Id"))
	recipient := reportRecipientKey(fields)
	modes, disposition, ok := strings.Cut(strings.ToLower(fields.Get("Disposition")), ";")
	action, sending, split := strings.Cut(modes, "/")
	kind, _, _ := strings.Cut(disposition, "/")
	if id == "" || recipient == "" || !ok || !split ||
		(strings.TrimSpace(action) != "manual-action" && strings.TrimSpace(action) != "automatic-action") ||
		(strings.TrimSpace(sending) != "mdn-sent-manually" && strings.TrimSpace(sending) != "mdn-sent-automatically") {
		return "", nil
	}
	kind = strings.TrimSpace(kind)
	switch kind {
	case "displayed", "deleted", "dispatched", "processed":
		return id, map[string]reportOutcome{recipient: {Displayed: kind == "displayed"}}
	default:
		return "", nil
	}
}
