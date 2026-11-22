"""Verify TLS push for DSN and MDN ingestion on a disposable gateway account."""

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
from queue import Empty, Queue
import ssl
from threading import Thread
from urllib.request import Request, urlopen
from uuid import uuid4


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("config", type=Path)
    parser.add_argument("checkpoint", type=Path, help="Checkpoint from the dsn-envelope scenario")
    parser.add_argument("progress", type=Path, help="Fresh file for coordinating report routing and restart")
    parser.add_argument("--port", type=int, required=True, help="Loopback port configured in PushOrigins")
    args = parser.parse_args()
    assert not args.progress.exists()
    config = json.loads(args.config.read_text())
    saved = json.loads(args.checkpoint.read_text())
    account = config["AccountID"]
    recipient = os.environ["JMAP_RECIPIENT"]
    gateway_tls = ssl.create_default_context(cafile=config["TLSCert"])
    receiver_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    receiver_tls.load_cert_chain(config["TLSCert"], config["TLSKey"])
    headers = {"Authorization": "Bearer " + config["Token"]}
    push_origin = f"https://127.0.0.1:{args.port}"
    assert push_origin in config["PushOrigins"]
    push_path = "/jmap-test/" + uuid4().hex
    posts = Queue()

    class Receiver(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            if (self.path != push_path or self.headers.get("Authorization") is not None
                    or self.headers.get_content_type() != "application/json" or not 0 < length <= 16384):
                self.send_error(400)
                return
            payload = json.loads(self.rfile.read(length))
            self.send_response(204)
            self.end_headers()
            posts.put(payload)

    def mark(stage):
        args.progress.write_text(stage + "\n")

    def get_push():
        try:
            return posts.get(timeout=30)
        except Empty as exc:
            raise AssertionError("No expected HTTPS push arrived") from exc

    def quiet(seconds):
        try:
            unexpected = posts.get(timeout=seconds)
        except Empty:
            return
        raise AssertionError(f"Unexpected HTTPS push type: {unexpected.get('@type')}")

    with ThreadingHTTPServer(("127.0.0.1", args.port), Receiver) as server:
        server.socket = receiver_tls.wrap_socket(server.socket, server_side=True)
        worker = Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            discovery = Request(config["PublicOrigin"] + "/.well-known/jmap", headers=headers)
            with urlopen(discovery, context=gateway_tls, timeout=15) as response:
                session = json.load(response)

            def call(method, **values):
                if not method.startswith("PushSubscription/"):
                    values["accountId"] = account
                request = Request(session["apiUrl"], headers={**headers, "Content-Type": "application/json"}, data=json.dumps({
                    "using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail", "urn:ietf:params:jmap:submission"],
                    "methodCalls": [[method, values, "verify"]],
                }).encode())
                with urlopen(request, context=gateway_tls, timeout=15) as response:
                    (name, result, tag), = json.load(response)["methodResponses"]
                assert name == method and tag == "verify", (method, result.get("type"))
                return result

            create = call("PushSubscription/set", create={"new": {
                "deviceClientId": "submission-report-" + uuid4().hex,
                "url": push_origin + push_path,
                "types": ["EmailSubmission"],
            }})
            subscription = create["created"]["new"]["id"]
            verification = get_push()
            assert verification["@type"] == "PushVerification"
            assert verification["pushSubscriptionId"] == subscription
            quiet(3)
            verified = call("PushSubscription/set", update={
                subscription: {"verificationCode": verification["verificationCode"]},
            })
            assert subscription in verified["updated"]

            baseline = get_push()
            assert baseline["@type"] == "StateChange"
            assert all(set(types) == {"EmailSubmission"} for types in baseline["changed"].values())
            assert baseline["changed"][account]["EmailSubmission"] == saved["state"]

            def verify_change(previous, expected_display):
                event = get_push()
                assert event["@type"] == "StateChange"
                assert set(event["changed"]) == {account}
                assert set(event["changed"][account]) == {"EmailSubmission"}
                state = event["changed"][account]["EmailSubmission"]
                assert state != previous
                delta = call("EmailSubmission/changes", sinceState=previous)
                assert delta["created"] == delta["destroyed"] == []
                assert delta["updated"] == [saved["submissionId"]] and delta["newState"] == state
                result = call("EmailSubmission/get", ids=[saved["submissionId"]])
                assert result["state"] == state
                submission, = result["list"]
                assert submission["deliveryStatus"][recipient]["delivered"] == "yes"
                assert submission["deliveryStatus"][recipient]["displayed"] == expected_display
                assert len(submission["dsnBlobIds"]) == 1
                assert len(submission["mdnBlobIds"]) == (expected_display == "yes")
                # The subscription GET waits for the push store to save the acknowledgement.
                assert call("PushSubscription/get", ids=[subscription])["list"][0]["id"] == subscription
                return state

            mark("route-dsn")
            dsn_state = verify_change(saved["state"], "unknown")
            mark("restart-and-route-mdn")
            verify_change(dsn_state, "yes")
            quiet(3)
            assert call("PushSubscription/set", destroy=[subscription])["destroyed"] == [subscription]
            mark("verified")
            print("Verified HTTPS push for DSN and MDN before and after gateway restart")
        finally:
            server.shutdown()
            worker.join()


if __name__ == "__main__":
    main()
