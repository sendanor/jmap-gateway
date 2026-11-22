"""Verify the Postfix delivery report for the dsn-envelope acceptance scenario."""

import argparse
import base64
from email import policy
from email.parser import BytesParser
import imaplib
import json
import os
from pathlib import Path
import quopri
import re
import ssl
import time
from urllib.parse import urlsplit


def report_fields(part):
    if part.get_content_type() == "message/delivery-status":
        return part.get_payload()
    if part.get_content_type() != "message/global-delivery-status":
        return []
    _, _, raw = part.as_bytes(policy=policy.SMTPUTF8).partition(b"\r\n\r\n")
    transfer = part.get("Content-Transfer-Encoding", "").lower()
    if transfer == "base64":
        raw = base64.b64decode(raw)
    elif transfer == "quoted-printable":
        raw = quopri.decodestring(raw)
    return [BytesParser(policy=policy.SMTPUTF8).parsebytes(block, headersonly=True)
            for block in re.split(rb"\r?\n\r?\n", raw)]


def matching_report(message, envelope_id, recipient, action="delivered"):
    for part in message.walk():
        fields = report_fields(part)
        if not fields or fields[0].get("Original-Envelope-Id") != envelope_id:
            continue
        for result in fields[1:]:
            address_field = result.get("Original-Recipient") or result.get("Final-Recipient", "")
            kind, _, address = address_field.partition(";")
            address = address.strip()
            if kind.lower() == "utf-8":
                address = re.sub(r"\\x\{([0-9A-Fa-f]{2,6})\}", lambda match: chr(int(match[1], 16)), address)
            if address == recipient and result.get("Action") == action and result.get("Status", "").startswith("2."):
                return True
    return False


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("config", type=Path, help="Private gateway config for the sender's IMAP account")
    parser.add_argument("--checkpoint", type=Path, help="Use the gateway-generated ENVID from the acceptance run")
    args = parser.parse_args()
    upstream = json.loads(args.config.read_text())["IMAP"]
    address = urlsplit("//" + upstream["Address"])
    tls = ssl.create_default_context(cafile=upstream.get("CAFile") or None)
    subject = os.environ["JMAP_ACCEPTANCE_SUBJECT"]
    envelope_id = (json.loads(args.checkpoint.read_text())["reportKey"] if args.checkpoint
                   else f"JMAP DSN =+ {subject.split()[-1]}")
    recipient = os.environ["JMAP_RECIPIENT"]
    action = os.environ.get("JMAP_EXPECT_DSN_ACTION", "delivered")
    deadline = time.monotonic() + 20
    with imaplib.IMAP4_SSL(address.hostname, address.port, ssl_context=tls, timeout=10) as client:
        client.login(upstream["Username"], upstream["Password"])
        while time.monotonic() < deadline:
            assert client.select("INBOX", readonly=True)[0] == "OK"
            status, ids = client.uid("SEARCH", None, "HEADER", "Content-Type", '"multipart/report"')
            assert status == "OK"
            matches = 0
            for uid in ids[0].split():
                status, fields = client.uid("FETCH", uid, "(BODY.PEEK[])")
                assert status == "OK"
                raw = next(part[1] for part in fields if isinstance(part, tuple))
                if matching_report(BytesParser(policy=policy.default).parsebytes(raw), envelope_id, recipient, action):
                    matches += 1
            if matches:
                assert matches == 1
                print("Verified a correlated SMTP delivery report through sender IMAP")
                return
            time.sleep(0.5)
    raise AssertionError("No correlated SMTP report with the expected action reached the sender's IMAP inbox")


if __name__ == "__main__":
    main()
