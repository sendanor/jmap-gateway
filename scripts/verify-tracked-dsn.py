"""Verify a correlated delivery report in the JMAP submission after trusted routing."""

import argparse
import json
import os
from email import policy
from email.parser import BytesParser
from pathlib import Path
import re
import ssl
from urllib.parse import quote
from urllib.request import Request, urlopen

# Python accepts hyphens in a script name but not in an import statement.
import runpy

read_event = runpy.run_path(Path(__file__).with_name("verify-email-delivery.py"))["read_event"]
matching_report = runpy.run_path(Path(__file__).with_name("verify-dsn.py"))["matching_report"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("config", type=Path)
    parser.add_argument("checkpoint", type=Path)
    parser.add_argument("--mdn", type=Path, help="Also verify the bytes and displayed status of a routed MDN")
    parser.add_argument("--event-checkpoint", type=Path, help="Save the initial EventSource cursor or resume it with --mdn")
    args = parser.parse_args()
    config = json.loads(args.config.read_text())
    saved = json.loads(args.checkpoint.read_text())
    context = ssl.create_default_context(cafile=config["TLSCert"])
    origin = config["PublicOrigin"]
    auth = {"Authorization": "Bearer " + config["Token"]}
    with urlopen(Request(origin + "/.well-known/jmap", headers=auth), context=context, timeout=20) as response:
        session = json.load(response)
    account = config["AccountID"]
    recipient = os.environ["JMAP_RECIPIENT"]
    action = os.environ.get("JMAP_EXPECT_DSN_ACTION", "delivered")

    def call(method, **values):
        request = Request(session["apiUrl"], headers={**auth, "Content-Type": "application/json"}, data=json.dumps({
            "using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail", "urn:ietf:params:jmap:submission"],
            "methodCalls": [[method, {"accountId": account, **values}, "verify"]],
        }).encode())
        with urlopen(request, context=context, timeout=20) as response:
            (name, result, _), = json.load(response)["methodResponses"]
        assert name == method, (method, result.get("type"))
        return result

    if args.event_checkpoint:
        headers = auth.copy()
        if args.mdn:
            headers["Last-Event-ID"] = args.event_checkpoint.read_text()
        events = session["eventSourceUrl"].replace("{types}", "EmailSubmission")
        events = events.replace("{closeafter}", "state").replace("{ping}", "0")
        with urlopen(Request(events, headers=headers), context=context, timeout=20) as stream:
            event = read_event(stream)
        assert event["event"] == "state"
        event_state = event["data"]["changed"][account]["EmailSubmission"]
        if not args.mdn:
            args.event_checkpoint.write_text(event["id"])

    recovered = "emailId" in saved
    if recovered:
        submission_id, = call("EmailSubmission/query", filter={"emailIds": [saved["emailId"]]})["ids"]
    else:
        submission_id = saved["submissionId"]
    changes = call("EmailSubmission/changes", sinceState=saved["state"])
    assert changes["created" if recovered else "updated"] == [submission_id]
    if args.event_checkpoint:
        assert event_state == changes["newState"]
    submission, = call("EmailSubmission/get", ids=[submission_id])["list"]
    assert submission["deliveryStatus"][recipient]["delivered"] == ("yes" if action == "delivered" else "unknown")
    assert submission["deliveryStatus"][recipient]["displayed"] == ("yes" if args.mdn else "unknown")
    blob, = submission["dsnBlobIds"]
    def download(blob_id):
        url = session["downloadUrl"]
        for name, value in (("accountId", account), ("blobId", blob_id), ("type", "message/rfc822"), ("name", "report.eml")):
            url = url.replace("{" + name + "}", quote(value, safe=""))
        with urlopen(Request(url, headers=auth), context=context, timeout=20) as response:
            return response.read()

    message = BytesParser(policy=policy.default).parsebytes(download(blob))
    report_key = submission["envelope"]["mailFrom"]["parameters"]["ENVID"]
    assert report_key.startswith("jmap-")
    assert matching_report(message, saved.get("reportKey", report_key), recipient, action)
    if recovered:
        replay = {field: saved[field] for field in ("emailId", "identityId", "envelope")}
        result = call("EmailSubmission/set", create={"replay": replay})
        assert result["created"]["replay"]["id"] == submission_id
    if args.mdn:
        mdn_blob, = submission["mdnBlobIds"]
        source = re.sub(rb"\r?\n", b"\r\n", args.mdn.read_bytes())
        assert download(mdn_blob) == source
    repeated = call("EmailSubmission/changes", sinceState=changes["newState"])
    assert repeated["updated"] == [] and repeated["newState"] == changes["newState"]
    print("Verified correlated delivery status, submission delta and report download"
          + (", including recovered SMTP acceptance and replay" if recovered else "")
          + (", including MDN disposition" if args.mdn else "")
          + (", with EventSource state" if args.event_checkpoint else ""))


if __name__ == "__main__":
    main()
