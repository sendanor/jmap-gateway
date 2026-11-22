import assert from "node:assert/strict";
import { createHash, randomUUID } from "node:crypto";
import { readFile, writeFile } from "node:fs/promises";

const core = "urn:ietf:params:jmap:core";
const mail = "urn:ietf:params:jmap:mail";
const submission = "urn:ietf:params:jmap:submission";
const using = [core, mail, submission];
const sessionUrl = new URL(process.env.JMAP_SESSION_URL);
const emulator = process.env.JMAP_EMULATOR === "1";
const token = process.env.JMAP_TOKEN;
const recipient = process.env.JMAP_RECIPIENT;
const scenario = process.env.JMAP_SCENARIO ?? "delivery";
const fileAfterSend = scenario === "post-submit-actions";
const sendStored = scenario === "stored-email";
const reuseCreationIDs = scenario === "creation-ids";
const autosaveDraft = scenario === "draft-autosave";
const syncQueryTies = scenario === "query-ties";
const checkGetContract = scenario === "get-contract";
const destroySubmission = scenario === "destroy-submission";
const writeDraftHeaders = scenario === "draft-headers";
const forwardAttachment = scenario === "forward-attachment";
const relatedAttachments = scenario === "related-attachments";
const retainRemovedBlob = scenario === "retain-deleted-blob";
const verifyRemovedBlob = scenario === "verify-deleted-blob";
const explicitEnvelope = scenario === "explicit-envelope";
const recoverDSN = scenario === "smtp-ambiguous-dsn";
const requestDSN = scenario === "dsn-envelope" || recoverDSN;
const orcptType = process.env.JMAP_ORCPT_TYPE ?? "rfc822";
const multipleRecipients = explicitEnvelope || scenario === "derived-envelope";
const secondRecipient = process.env.JMAP_SECOND_RECIPIENT;
const visibleRecipient = explicitEnvelope ? process.env.JMAP_HEADER_RECIPIENT : recipient;

assert.ok(recipient, "Set JMAP_RECIPIENT to a controlled address");
assert.ok(emulator || (token && sessionUrl.protocol === "https:"),
  "Set JMAP_TOKEN and use an HTTPS session URL");
assert.ok(["delivery", "post-submit-actions", "derived-envelope", "explicit-envelope", "dsn-envelope", "stored-email", "creation-ids", "draft-autosave", "query-ties", "get-contract", "destroy-submission", "draft-headers", "forward-attachment", "related-attachments", "retain-deleted-blob", "verify-deleted-blob",
  "smtp-rejection", "smtp-unavailable", "imap-unavailable", "smtp-ambiguous", "smtp-ambiguous-dsn"].includes(scenario));
assert.ok(!(fileAfterSend || multipleRecipients || requestDSN || sendStored || reuseCreationIDs || autosaveDraft || syncQueryTies || checkGetContract || destroySubmission || writeDraftHeaders || forwardAttachment || relatedAttachments || retainRemovedBlob || verifyRemovedBlob) || !emulator, "This scenario requires the gateway");
if (multipleRecipients) assert.ok(secondRecipient && secondRecipient !== recipient, "Set a second controlled recipient");
if (explicitEnvelope) assert.ok(visibleRecipient && ![recipient, secondRecipient].includes(visibleRecipient), "Set a separate To header address");

async function request(url, data, authenticated = true) {
  return fetch(url, {
    method: data ? "POST" : "GET",
    headers: {
      ...(data ? { "Content-Type": "application/json" } : {}),
      ...(authenticated && token ? { Authorization: `Bearer ${token}` } : {}),
    },
    body: data && JSON.stringify(data),
    redirect: "error",
    signal: AbortSignal.timeout(90000),
  });
}

async function readJSON(response) {
  assert.equal(response.status, 200, "Expected HTTP 200");
  return response.json();
}

if (!emulator) assert.equal((await request(sessionUrl, null, false)).status, 401);
const session = await readJSON(await request(sessionUrl));
const api = new URL(session.apiUrl);
assert.equal(api.origin, sessionUrl.origin);
for (const capability of using) assert.ok(Object.hasOwn(session.capabilities, capability));
const accountId = session.primaryAccounts[mail];
assert.ok(accountId && accountId === session.primaryAccounts[submission]);
if (requestDSN) assert.deepEqual(session.accounts[accountId].accountCapabilities[submission].submissionExtensions.DSN, []);
async function call(methodCalls) {
  return (await readJSON(await request(api, { using, methodCalls }))).methodResponses;
}
function result(responses, id, method) {
  const entry = responses.find(([, , tag]) => tag === id);
  assert.equal(entry?.[0], method, `Unexpected method response for ${id}: ${entry?.[1]?.type ?? "missing"}`);
  return entry[1];
}

if (!emulator) {
  assert.equal((await request(api, { using, methodCalls: [] }, false)).status, 401);
}
if (retainRemovedBlob || verifyRemovedBlob) assert.ok(process.env.JMAP_REMOVED_BLOB_CHECKPOINT);
async function removedBlobBytes(blobId) {
  const download = session.downloadUrl.replace("{accountId}", accountId).replace("{blobId}", blobId)
    .replace("{name}", "removed.eml").replace("{type}", "message%2Frfc822");
  const response = await request(download);
  assert.equal(response.status, 200);
  return Buffer.from(await response.arrayBuffer());
}
if (verifyRemovedBlob) {
  const saved = JSON.parse(await readFile(process.env.JMAP_REMOVED_BLOB_CHECKPOINT, "utf8"));
  assert.equal(saved.accountId, accountId);
  const response = await call([["Email/get", { accountId, ids: [saved.emailId], properties: ["id"] }, "verify-removed"]]);
  assert.deepEqual(result(response, "verify-removed", "Email/get").notFound, [saved.emailId]);
  assert.equal(createHash("sha256").update(await removedBlobBytes(saved.blobId)).digest("hex"), saved.sha256);
  console.log("Verified exact deleted-message blob after gateway restart");
  process.exit(0);
}
const discovered = await call([
  ...(checkGetContract
    ? [["Mailbox/query", { accountId, filter: { hasAnyRole: true } }, "role-ids"],
      ["Mailbox/get", { accountId, "#ids": { resultOf: "role-ids", name: "Mailbox/query", path: "/ids" } }, "folders"]]
    : [["Mailbox/get", { accountId }, "folders"]]),
  ["Identity/get", { accountId }, "identities"],
]);
if (scenario === "imap-unavailable") {
  assert.equal(result(discovered, "folders", "error").type, "serverUnavailable");
  assert.ok(result(discovered, "identities", "Identity/get").list[0]?.id);
  console.log("Unauthorized requests and IMAP outage verified");
  process.exit(0);
}
const folders = result(discovered, "folders", "Mailbox/get").list;
const drafts = folders.find(({ role }) => role === "drafts")?.id;
const inbox = folders.find(({ role }) => role === "inbox")?.id;
const identity = result(discovered, "identities", "Identity/get").list[0];
assert.ok(drafts && inbox && identity?.id);
if (checkGetContract) {
  const limit = session.capabilities[core].maxObjectsInGet;
  const listed = await call([
    ["Mailbox/query", { accountId, limit, calculateTotal: true }, "query"],
    ["Mailbox/get", { accountId, "#ids": { resultOf: "query", name: "Mailbox/query", path: "/ids" },
      properties: ["name"] }, "page"],
    ["Mailbox/get", { accountId, ids: null }, "all"],
    ["Mailbox/get", { accountId, ids: Array(limit + 1).fill(inbox) }, "oversize"],
    ["Mailbox/get", { accountId, ids: [inbox, inbox, "missing-fixture", "missing-fixture"], properties: [] }, "dedup"],
    ["Mailbox/get", { accountId, ids: [], properties: ["invalidFixtureProperty"] }, "invalid-mailbox-property"],
    ["Email/get", { accountId, ids: [], bodyProperties: ["invalidFixtureProperty"] }, "invalid-part-property"],
    ["Email/get", { accountId, ids: [null] }, "invalid-id"],
    ["Thread/get", { accountId, ids: [], properties: ["size"] }, "invalid-thread-property"],
    ["EmailSubmission/get", { accountId, ids: [], Properties: ["id"] }, "invalid-argument-case"],
  ]);
  const query = result(listed, "query", "Mailbox/query");
  assert.ok(query.total > limit, "Create more selectable test mailboxes than maxObjectsInGet");
  assert.equal(query.ids.length, limit);
  const page = result(listed, "page", "Mailbox/get");
  assert.deepEqual(page.list.map(({ id }) => id), query.ids);
  assert.ok(page.list.every((mailbox) => Object.keys(mailbox).length === 2));
  for (const tag of ["all", "oversize"]) assert.equal(result(listed, tag, "error").type, "requestTooLarge");
  const unique = result(listed, "dedup", "Mailbox/get");
  assert.deepEqual(unique.list, [{ id: inbox }]);
  assert.deepEqual(unique.notFound, ["missing-fixture"]);
  for (const tag of ["invalid-mailbox-property", "invalid-part-property", "invalid-id", "invalid-thread-property", "invalid-argument-case"]) {
    assert.equal(result(listed, tag, "error").type, "invalidArguments");
  }
  console.log("Verified Get property validation, deduplication and paging to the advertised limit");
}
const marker = `JMAP acceptance ${randomUUID()}`;
const body = `This message verifies ${marker}.`;
if (relatedAttachments) {
  const subject = `Related ${marker}`;
  const image = "iVBORw0KGgo=";
  const htmlPrefix = "<p>Selected body ä ";
  const htmlLimit = Buffer.byteLength(htmlPrefix + '<img src="cid:');
  const related = [
    'Content-Type: multipart/related; boundary=related; type="text/html"; start="<root@fixture.test>"', "",
    "--related", "Content-Type: image/png", "Content-ID: <image@fixture.test>",
    "Content-Transfer-Encoding: base64", "", image,
    "--related", "Content-Type: text/plain", "Content-Disposition: inline", "", "Auxiliary resource",
    "--related", "Content-Type: text/html; charset=utf-8", "Content-ID: <root@fixture.test>",
    "Content-Disposition: attachment; filename=root.html", "Content-Transfer-Encoding: quoted-printable", "",
    '<p>Selected body =C3=A4 <img src=3D"cid:image@fixture.test" alt=3D"image"></p>', "--related--",
  ];
  const mixed = ["Content-Type: multipart/mixed; boundary=mixed", "", "--mixed", ...related,
    "--mixed", "Content-Type: application/octet-stream", "Content-Disposition: attachment; filename=report.bin",
    "", "report data", "--mixed--",
  ];
  async function upload(parts) {
    const response = await fetch(session.uploadUrl.replace("{accountId}", accountId), {
      method: "POST", headers: { Authorization: `Bearer ${token}`, "Content-Type": "message/rfc822" },
      body: [`Subject: ${subject}`, "MIME-Version: 1.0", ...parts, ""].join("\r\n"),
      redirect: "error", signal: AbortSignal.timeout(90000),
    });
    assert.equal(response.status, 201);
    return (await response.json()).blobId;
  }
  const alternative = [
    "Content-Type: multipart/mixed; boundary=wrap", "", "--wrap", "Content-Type: text/plain", "", "Common header",
    "--wrap", "Content-Type: multipart/alternative; boundary=alternative", "",
    "--alternative", "Content-Type: text/plain", "", "Old plain",
    "--alternative", "Content-Type: text/plain", "", "Preferred plain",
    "--alternative", ...related, "--alternative--",
    "--wrap", "Content-Type: text/plain", "", "Common footer", "--wrap--",
  ];
  const [relatedBlob, mixedBlob, alternativeBlob] = await Promise.all([upload(related), upload(mixed), upload(alternative)]);
  const imported = await call([["Email/import", { accountId, emails: {
    related: { blobId: relatedBlob, mailboxIds: { [inbox]: true } },
    mixed: { blobId: mixedBlob, mailboxIds: { [inbox]: true } },
    alternative: { blobId: alternativeBlob, mailboxIds: { [inbox]: true } },
  } }, "related-import"]]);
  const { related: relatedMail, mixed: mixedMail, alternative: alternativeMail } = result(imported, "related-import", "Email/import").created;
  const properties = ["textBody", "htmlBody", "attachments", "hasAttachment", "bodyValues"];
  const projection = { accountId, properties, fetchHTMLBodyValues: true, fetchTextBodyValues: true };
  const observed = await call([
    ["Email/get", { ...projection, ids: [relatedMail.id, mixedMail.id, alternativeMail.id] }, "related-get"],
    ["Email/parse", { ...projection, blobIds: [relatedBlob, mixedBlob, alternativeBlob] }, "related-parse"],
    ["Email/query", { accountId, filter: { subject, hasAttachment: false } }, "related-inline"],
    ["Email/query", { accountId, filter: { subject, hasAttachment: true } }, "related-download"],
  ]);
  assert.deepEqual(result(observed, "related-inline", "Email/query").ids.sort(), [relatedMail.id, alternativeMail.id].sort());
  assert.deepEqual(result(observed, "related-download", "Email/query").ids, [mixedMail.id]);
  const stored = result(observed, "related-get", "Email/get").list;
  const parsed = result(observed, "related-parse", "Email/parse").parsed;
  for (const [id, blob, files, hasAttachment] of [[relatedMail.id, relatedBlob, 2, false], [mixedMail.id, mixedBlob, 3, true]]) {
    for (const record of [stored.find((message) => message.id === id), parsed[blob]]) {
      assert.equal(record.hasAttachment, hasAttachment);
      assert.deepEqual(record.textBody, record.htmlBody);
      const [root] = record.htmlBody;
      assert.equal(record.htmlBody.length, 1);
      assert.equal(root.cid, "root@fixture.test");
      assert.match(record.bodyValues[root.partId].value, /Selected body/);
      assert.equal(record.attachments.length, files);
      assert.equal(record.attachments[0].cid, "image@fixture.test");
    }
  }
  for (const record of [stored.find((message) => message.id === alternativeMail.id), parsed[alternativeBlob]]) {
    const values = (parts) => parts.map(({ partId }) => record.bodyValues[partId].value);
    assert.deepEqual(values(record.textBody), ["Common header", "Preferred plain", "Common footer"]);
    assert.equal(record.htmlBody.length, 3);
    assert.match(values(record.htmlBody)[1], /Selected body/);
    assert.equal(record.hasAttachment, false);
    assert.equal(record.attachments.length, 3);
    assert.equal(record.attachments[0].type, "text/plain");
    assert.ok(!Object.hasOwn(record.bodyValues, record.attachments[0].partId));
  }
  console.log("Verified alternative body preference, fallback and common parts in Email/get and Email/parse");
  const limited = { ...projection, maxBodyValueBytes: htmlLimit };
  const shortened = await call([
    ["Email/get", { ...limited, ids: [relatedMail.id] }, "limited-get"],
    ["Email/parse", { ...limited, blobIds: [relatedBlob] }, "limited-parse"],
  ]);
  for (const record of [result(shortened, "limited-get", "Email/get").list[0],
    result(shortened, "limited-parse", "Email/parse").parsed[relatedBlob]]) {
    const [root] = record.htmlBody;
    const value = record.bodyValues[root.partId];
    assert.deepEqual(value, { value: htmlPrefix, isTruncated: true, isEncodingProblem: false });
    assert.ok(Buffer.byteLength(value.value) <= htmlLimit);
  }
  console.log("Verified HTML tag-aware octet truncation of MIME-decoded UTF-8");

  const { blobId } = stored.find((message) => message.id === relatedMail.id).attachments[0];
  const download = session.downloadUrl.replace("{accountId}", accountId).replace("{blobId}", blobId)
    .replace("{name}", "inline-%C3%A4.png").replace("{type}", "image%2Fpng");
  const response = await request(download);
  assert.equal(response.status, 200);
  assert.deepEqual(Buffer.from(await response.arrayBuffer()), Buffer.from(image, "base64"));
  assert.equal(response.headers.get("content-type"), "image/png");
  assert.match(response.headers.get("content-disposition"), /filename\*=utf-8''inline-%C3%A4.png/i);

  async function assertHTTPProblem(response, status) {
    const received = await response;
    assert.equal(received.status, status);
    assert.equal(received.headers.get("content-type"), "application/problem+json");
    assert.equal(received.headers.get("cache-control"), "no-store");
    const details = await received.json();
    assert.equal(details.type, "about:blank");
    assert.equal(details.status, status);
    assert.ok(details.title && details.detail);
    return details;
  }
  const denied = await request(download, null, false);
  assert.match(denied.headers.get("www-authenticate"), /^Bearer /);
  await assertHTTPProblem(denied, 401);
  const absent = await assertHTTPProblem(request(download.replace(blobId, "u-" + "z".repeat(43))), 404);
  const unknownAccount = download.replace(`/download/${accountId}/`, "/download/unknown-fixture-account/");
  assert.deepEqual(await assertHTTPProblem(request(unknownAccount), 404), absent);
  await assertHTTPProblem(request(download.replace("inline-%C3%A4.png", "bad%0D%0A.png")), 400);
  await assertHTTPProblem(fetch(session.uploadUrl.replace("{accountId}", accountId), {
    method: "POST", headers: { Authorization: `Bearer ${token}`, "Content-Type": "invalid" },
    body: "fixture", redirect: "error", signal: AbortSignal.timeout(90000),
  }), 415);
  console.log("Verified Blob HTTP problem details, isolated 404s and exact UTF-8 filename");
  console.log("Verified multipart/related root selection, download flags and exact resource bytes");
}
if (syncQueryTies) {
  const subject = `Query ties ${marker}`;
  async function uploadFixture(prefix) {
    const uploaded = await fetch(session.uploadUrl.replace("{accountId}", accountId), {
      method: "POST", headers: { Authorization: `Bearer ${token}`, "Content-Type": "message/rfc822" },
      body: `Subject: ${prefix} ${subject}\r\n\r\nQuery fixture.\r\n`, redirect: "error", signal: AbortSignal.timeout(90000),
    });
    assert.equal(uploaded.status, 201);
    return (await uploaded.json()).blobId;
  }
  const [upper, lower] = await Promise.all([uploadFixture("Ä"), uploadFixture("ä")]);
  const query = { accountId, filter: { subject }, sort: [{ property: "receivedAt", isAscending: false }] };
  const at = (receivedAt, blobId = upper) => ({ blobId, mailboxIds: { [inbox]: true }, receivedAt });
  const fixture = await call([
    ["Mailbox/set", { accountId, create: { target: { name: subject } } }, "target"],
    ["Email/import", { accountId, emails: {
      first: at("2026-01-01T00:00:00Z"), second: at("2026-01-01T00:00:00Z"),
    } }, "import"],
    ["Email/query", query, "before"],
  ]);
  const target = result(fixture, "target", "Mailbox/set").created.target.id;
  const { first, second } = result(fixture, "import", "Email/import").created;
  const before = result(fixture, "before", "Email/query");
  assert.deepEqual(before.ids, [first.id, second.id].sort());
  const moving = inbox < target ? second.id : first.id;
  const moved = await call([["Email/set", {
    accountId, update: { [moving]: { mailboxIds: { [target]: true } } },
  }, "move"]]);
  assert.ok(Object.hasOwn(result(moved, "move", "Email/set").updated, moving));
  const observed = await call([
    ["Email/get", { accountId, ids: [moving], properties: ["mailboxIds"] }, "moved"],
    ["Email/query", { ...query, anchor: before.ids.at(-1), anchorOffset: -1 }, "window"],
    ["Email/import", { accountId, emails: {
      newer: at("2026-01-02T00:00:00Z", lower), older: at("2025-12-31T00:00:00Z"),
    } }, "bounds"],
    ["Email/queryChanges", {
      ...query, sinceQueryState: before.queryState, upToId: before.ids.at(-1), maxChanges: 1,
    }, "delta"],
    ["Email/query", { ...query, sort: [{ property: "subject" }, ...query.sort] }, "unicode"],
    ["Email/query", { ...query, sort: [{ property: "subject", collation: "i;ascii-casemap" }, ...query.sort] }, "ascii"],
  ]);
  assert.deepEqual(result(observed, "moved", "Email/get").list[0].mailboxIds, { [target]: true });
  const window = result(observed, "window", "Email/query");
  assert.deepEqual(window.ids, before.ids);
  assert.equal(window.queryState, before.queryState);
  const { newer, older } = result(observed, "bounds", "Email/import").created;
  const delta = result(observed, "delta", "Email/queryChanges");
  assert.deepEqual(delta.removed, []);
  assert.deepEqual(delta.added, [{ id: newer.id, index: 0 }]);
  assert.deepEqual(result(observed, "unicode", "Email/query").ids, [newer.id, ...before.ids, older.id]);
  assert.deepEqual(result(observed, "ascii", "Email/query").ids, [...before.ids, older.id, newer.id]);
  console.log("Verified stable query ties after IMAP MOVE, a sparse anchored delta and Unicode sorting");
}
let draftFolder = drafts;
if (autosaveDraft) {
  const saved = await call([
    ["Mailbox/set", { accountId, create: { work: { name: `Work ${marker}` } } }, "work"],
    ["Email/set", { accountId, create: { partial: {
      mailboxIds: { "#work": true }, keywords: { $draft: true, "$Flagged": true, Custom: true },
      subject: `Incomplete ${marker}`, "header:To": " unfinished@",
    } } }, "save"],
    ["EmailSubmission/set", { accountId, create: { premature: {
      emailId: "#partial", identityId: identity.id,
    } } }, "premature"],
  ]);
  draftFolder = result(saved, "work", "Mailbox/set").created.work.id;
  const partialID = result(saved, "save", "Email/set").created.partial.id;
  const rejected = result(saved, "premature", "EmailSubmission/set").notCreated.premature;
  assert.equal(rejected.type, "invalidEmail");
  assert.deepEqual(rejected.properties, ["from"]);
  const fetched = await call([["Email/get", {
    accountId, ids: [partialID], fetchTextBodyValues: true,
    properties: ["mailboxIds", "keywords", "messageId", "sentAt", "bodyValues", "header:To"],
  }, "saved"]]);
  const [partial] = result(fetched, "saved", "Email/get").list;
  assert.deepEqual(partial.mailboxIds, { [draftFolder]: true });
  assert.deepEqual(partial.keywords, { $draft: true, $flagged: true, custom: true });
  assert.ok(partial.messageId?.length && partial.sentAt);
  assert.equal(partial["header:To"], " unfinished@");
  assert.deepEqual(Object.values(partial.bodyValues).map(({ value }) => value), [""]);
  console.log("Verified incomplete draft in a custom IMAP mailbox and rejected premature submission");
}
let sent;
if (fileAfterSend) {
  const folders = await call([["Mailbox/set", {
    accountId, create: { sent: { name: `Sent ${marker}` } },
  }, "create-sent"]]);
  sent = result(folders, "create-sent", "Mailbox/set").created?.sent?.id;
  assert.ok(sent, "Expected an IMAP destination for the accepted draft");
}
const draft = {
  mailboxIds: { [reuseCreationIDs ? "#message" : draftFolder]: true },
  keywords: { $draft: true },
  from: [{ email: identity.email }],
  to: [{ email: visibleRecipient }],
  ...(multipleRecipients && { cc: [{ email: visibleRecipient }], bcc: [{ email: secondRecipient }] }),
  subject: marker,
  textBody: [{ partId: "1", type: "text/plain" }],
  bodyValues: { "1": { value: body } },
};
const draftHeaderTrace = [" first", " second\r\n continued"];
const draftMessageID = marker.split(" ").at(-1) + "@jmap.test";
if (writeDraftHeaders) {
  const rejected = await call([["Email/set", {
    accountId, create: { invalid: { ...draft, "header:X-JMAP-Trace": " invalid\r\nBcc: forged@example.test" } },
  }, "unsafe"]]);
  assert.equal(result(rejected, "unsafe", "Email/set").notCreated?.invalid?.type, "invalidProperties");
  delete draft.from;
  delete draft.to;
  Object.assign(draft, {
    "header:From": " " + identity.email,
    "header:To:asGroupedAddresses": [{ name: null, addresses: [{ email: recipient }] }],
    "header:X-JMAP-Trace:all": draftHeaderTrace,
    "header:List-Id:asText": "Postin otsaketesti",
    messageId: [draftMessageID],
    sentAt: "2026-11-22T12:15:00+02:00",
  });
  const uploaded = await fetch(session.uploadUrl.replace("{accountId}", accountId), {
    method: "POST",
    headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/octet-stream" },
    body: new Uint8Array([0, 13, 10, 127, 128, 255]), redirect: "error", signal: AbortSignal.timeout(90000),
  });
  assert.equal(uploaded.status, 201);
  const { blobId } = await uploaded.json();
  delete draft.textBody;
  draft.bodyStructure = {
    "header:Content-Type": " multipart/mixed; boundary=caller-boundary",
    subParts: [
      { partId: "1", "header:Content-Type": " text/plain; format=flowed" },
      { blobId, "header:Content-Type": " application/octet-stream",
        "header:Content-Disposition": " attachment; filename=fixture.bin",
        "header:Content-Description:asText": "Liite ää",
        "header:X-Part-Trace:all": [" first", " second\r\n continued"] },
    ],
  };
}
const embeddedFormat = process.env.JMAP_EMBEDDED_FORMAT ?? "7bit";
const embeddedType = embeddedFormat === "global" ? "message/global" : "message/rfc822";
const embeddedSubject = (embeddedFormat === "global" ? "Välitetty " : "Forwarded ") + marker;
const embeddedPhrase = embeddedFormat === "7bit" ? "original archived text" : "alkuperäinen teksti";
const forwardSearch = { inMailbox: draftFolder, body: `"${embeddedSubject}" "${embeddedPhrase}"` };
let embeddedSource, forwardSearchStart;
if (forwardAttachment) {
  assert.ok(["7bit", "8bit", "global"].includes(embeddedFormat));
  embeddedSource = [
    "From: archived@example.test",
    "Subject: " + embeddedSubject,
    "Bcc: original-private@example.test",
    "Content-Type: text/plain" + (embeddedFormat === "7bit" ? "" : "; charset=utf-8"),
    ...(embeddedFormat === "7bit" ? [] : ["Content-Transfer-Encoding: 8bit"]),
    "", embeddedFormat === "7bit" ? ".Original archived text." : ".Alkuperäinen teksti.", "",
  ].join("\r\n");
  const uploaded = await fetch(session.uploadUrl.replace("{accountId}", accountId), {
    method: "POST",
    headers: { Authorization: `Bearer ${token}`, "Content-Type": embeddedType },
    body: embeddedSource, redirect: "error", signal: AbortSignal.timeout(90000),
  });
  assert.equal(uploaded.status, 201);
  const { blobId } = await uploaded.json();
  const imported = await call([["Email/import", {
    accountId, emails: { original: { blobId, mailboxIds: { [inbox]: true } } },
  }, "import-original"]]);
  const original = result(imported, "import-original", "Email/import").created.original;
  draft.attachments = [{ blobId: original.blobId, type: embeddedType, name: "forwarded.eml" }];
  const search = await call([["Email/query", { accountId, filter: forwardSearch }, "before-forward"]]);
  const before = result(search, "before-forward", "Email/query");
  assert.deepEqual(before.ids, []);
  forwardSearchStart = before.queryState;
}
const find = (inMailbox) => ["Email/query", {
  accountId, filter: { inMailbox }, sort: [{ property: "receivedAt", isAscending: false }], limit: 20,
}, "query"];
const read = ["Email/get", {
  accountId, "#ids": { resultOf: "query", name: "Email/query", path: "/ids" }, fetchTextBodyValues: true,
}, "read"];
const envelopeID = `JMAP DSN =+ ${marker.split(" ").at(-1)}`;
const envelope = explicitEnvelope ? {
  mailFrom: { email: identity.email, parameters: null },
  rcptTo: [secondRecipient, recipient].map(email => ({ email, parameters: null })),
} : requestDSN ? {
  mailFrom: { email: identity.email, parameters: { envid: envelopeID, ret: "hdrs" } },
  rcptTo: [{ email: recipient, parameters: { notify: "failure,success", orcpt: `${orcptType};${recipient}` } }],
} : null;
let creation = ["Email/set", { accountId, create: { message: draft } }, "create"];
if (sendStored) {
  const raw = [
    `From: ${identity.email}`, `To: ${recipient}`, `Date: ${new Date().toUTCString()}`,
    `Subject: ${marker}`, "", body, "",
  ].join("\r\n");
  const uploaded = await fetch(session.uploadUrl.replace("{accountId}", accountId), {
    method: "POST", headers: { Authorization: `Bearer ${token}`, "Content-Type": "message/rfc822" },
    body: raw, redirect: "error", signal: AbortSignal.timeout(90000),
  });
  assert.equal(uploaded.status, 201);
  const { blobId } = await uploaded.json();
  creation = ["Email/import", { accountId, emails: {
    message: { blobId, mailboxIds: { [inbox]: true } },
    copy: { blobId, mailboxIds: { [drafts]: true } },
  } }, "create"];
}
const failedReuse = ["Email/set", {
  accountId, create: { message: { ...draft, mailboxIds: { "#missing": true } } },
}, "failed-reuse"];
const submissionKey = reuseCreationIDs ? "message" : "submit";
const methodCalls = [
  creation,
  find(sendStored ? inbox : draftFolder), read,
  ...(reuseCreationIDs ? [failedReuse] : []),
  ["EmailSubmission/set", {
    accountId, create: { [submissionKey]: { emailId: "#message", identityId: identity.id, ...(envelope && { envelope }) } },
    ...(fileAfterSend && { onSuccessUpdateEmail: {
      "#submit": { [`mailboxIds/${drafts}`]: null, [`mailboxIds/${sent}`]: true, "keywords/$draft": null },
    } }),
  }, "submit"],
  ...(reuseCreationIDs ? [["EmailSubmission/get", { accountId, ids: ["#message"] }, "created-submission"]] : []),
];
const response = await readJSON(await request(api, {
  using, methodCalls, ...(reuseCreationIDs && { createdIds: { message: drafts, keep: inbox } }),
}));
const flow = response.methodResponses;
const created = result(flow, "create", creation[0]).created;
const emailId = created?.message?.id;
assert.ok(emailId);
assert.ok(result(flow, "query", "Email/query").ids.includes(emailId));
const message = result(flow, "read", "Email/get").list.find(({ id }) => id === emailId);
function checkMessage(message) {
  assert.ok(message?.subject === marker, "Expected unique subject");
  assert.ok(message.to?.[0]?.email === visibleRecipient, "Expected To header");
  assert.ok(Object.values(message.bodyValues).some(({ value }) => value.trimEnd() === body),
    "Expected plain-text body");
}
checkMessage(message);
if (sendStored) {
  assert.ok(!message.keywords.$draft);
  assert.ok(created.copy?.id && created.copy.id !== emailId);
}
if (multipleRecipients) assert.equal(message.bcc?.[0]?.email, secondRecipient);
const outcome = result(flow, "submit", "EmailSubmission/set");
async function replay(id = emailId) {
  const response = await call([["EmailSubmission/set", {
    accountId, create: { retry: { emailId: id, identityId: identity.id, ...(envelope && { envelope }) } },
  }, "replay"]]);
  return result(response, "replay", "EmailSubmission/set");
}
if (["smtp-rejection", "smtp-unavailable", "smtp-ambiguous", "smtp-ambiguous-dsn"].includes(scenario)) {
  const expected = {
    "smtp-rejection": "invalidRecipients",
    "smtp-unavailable": "serverUnavailable",
    "smtp-ambiguous": "serverFail",
    "smtp-ambiguous-dsn": "serverFail",
  }[scenario];
  assert.equal(outcome.notCreated?.submit?.type, expected);
  assert.ok(!outcome.created?.submit);
  if (scenario === "smtp-rejection") {
    assert.deepEqual(outcome.notCreated.submit.invalidRecipients, [recipient]);
  }
  if (scenario === "smtp-ambiguous" || recoverDSN) {
    assert.match(outcome.notCreated.submit.description, /acceptance is unknown/);
    assert.match((await replay()).notCreated?.retry?.description ?? "", /blocked from resubmission/);
    if (recoverDSN) {
      assert.ok(process.env.JMAP_DSN_CHECKPOINT);
      const found = await call([["EmailSubmission/query", { accountId, filter: { emailIds: [emailId] } }, "unconfirmed"]]);
      assert.deepEqual(result(found, "unconfirmed", "EmailSubmission/query").ids, []);
      await writeFile(process.env.JMAP_DSN_CHECKPOINT, JSON.stringify({
        emailId, identityId: identity.id, envelope, state: outcome.oldState,
      }), { mode: 0o600 });
    }
    console.log(`Uncertain ${marker}`);
  }
  console.log(`Verified ${scenario}`);
  process.exit(0);
}
if (forwardAttachment && process.env.JMAP_EXPECT_SMTP_UTF8_REJECTION === "1") {
  assert.equal(embeddedFormat, "global");
  assert.equal(outcome.notCreated?.submit?.type, "forbiddenToSend");
  assert.match(outcome.notCreated.submit.description, /SMTPUTF8/);
  assert.match((await replay()).notCreated?.retry?.description ?? "", /SMTPUTF8/);
  console.log("Verified permanent pre-DATA rejection while SMTPUTF8 is unavailable");
  process.exit(0);
}
const submitted = outcome.created?.[submissionKey]?.id;
assert.ok(submitted, `Expected SMTP acceptance, got ${outcome.notCreated?.[submissionKey]?.type ?? "no result"}`);
if (reuseCreationIDs) {
  assert.equal(result(flow, "failed-reuse", "Email/set").notCreated?.message?.type, "invalidProperties");
  assert.notEqual(emailId, drafts);
  assert.notEqual(submitted, emailId);
  assert.deepEqual(response.createdIds, { message: submitted, keep: inbox });
  const [record] = result(flow, "created-submission", "EmailSubmission/get").list;
  assert.equal(record.id, submitted);
  assert.equal(record.emailId, emailId);
  console.log("Verified latest successful creation references across mailbox, email and submission IDs");
}
if (fileAfterSend) {
  const [method, filed, tag] = flow[flow.findIndex(([, , id]) => id === "submit") + 1];
  assert.equal(method, "Email/set");
  assert.equal(tag, "submit");
  assert.ok(Object.hasOwn(filed.updated, emailId));
  const lookup = await call([["Email/get", { accountId, ids: [emailId], fetchTextBodyValues: true }, "filed"]]);
  const message = result(lookup, "filed", "Email/get").list[0];
  assert.deepEqual(message.mailboxIds, { [sent]: true });
  assert.ok(!message.keywords.$draft);
  checkMessage(message);
  console.log("Verified automatic filing after SMTP acceptance");
}
if (!emulator) {
  const lookup = await call([["EmailSubmission/get", { accountId, ids: [submitted] }, "status"]]);
  const record = result(lookup, "status", "EmailSubmission/get").list[0];
  assert.equal(record?.undoStatus, "final");
  const expectedRecipients = explicitEnvelope ? [secondRecipient, recipient]
    : multipleRecipients ? [recipient, secondRecipient] : [recipient];
  assert.deepEqual(record.envelope.rcptTo.map(({ email }) => email), expectedRecipients);
  assert.deepEqual(Object.keys(record.deliveryStatus).sort(), [...expectedRecipients].sort());
  for (const { smtpReply, delivered, displayed } of Object.values(record.deliveryStatus)) {
    assert.match(smtpReply, /^25[0-9](?: |$)/);
    assert.equal(delivered, "unknown");
    assert.equal(displayed, "unknown");
  }
  if (requestDSN) {
    const reportKey = record.envelope.mailFrom.parameters.ENVID;
    if (process.env.JMAP_DSN_CHECKPOINT) {
      assert.match(reportKey, /^jmap-[A-Za-z0-9_-]{43}$/);
      assert.deepEqual(record.dsnBlobIds, []);
      await writeFile(process.env.JMAP_DSN_CHECKPOINT, JSON.stringify({
        reportKey, submissionId: submitted, state: result(lookup, "status", "EmailSubmission/get").state,
      }), { mode: 0o600 });
    } else {
      assert.equal(reportKey, envelopeID);
    }
    assert.equal(record.envelope.mailFrom.parameters.RET, "HDRS");
    assert.deepEqual(record.envelope.rcptTo[0].parameters, { NOTIFY: "SUCCESS,FAILURE", ORCPT: `${orcptType};${recipient}` });
    console.log("Verified JMAP DSN advertisement, SMTP acceptance and decoded envelope options");
  }
  assert.equal((await replay()).created?.retry?.id, submitted);
  if (sendStored) assert.equal((await replay(created.copy.id)).created?.retry?.id, submitted);
}
if (writeDraftHeaders) {
  const stored = await call([["Email/get", { accountId, ids: [emailId],
    properties: ["header:X-JMAP-Trace:all", "header:List-Id:asText", "messageId", "sentAt", "bodyStructure"],
    bodyProperties: ["type", "charset", "name", "header:Content-Type", "header:Content-Description:asText", "header:X-Part-Trace:all"],
  }, "header-round-trip"]]);
  const [record] = result(stored, "header-round-trip", "Email/get").list;
  assert.deepEqual(record["header:X-JMAP-Trace:all"], draftHeaderTrace);
  assert.equal(record["header:List-Id:asText"], "Postin otsaketesti");
  assert.deepEqual(record.messageId, [draftMessageID]);
  assert.equal(record.sentAt, draft.sentAt);
  const [text, attachment] = record.bodyStructure.subParts;
  assert.equal(text.charset, "utf-8");
  assert.match(text["header:Content-Type"], /format=flowed/);
  assert.equal(attachment.name, "fixture.bin");
  assert.equal(attachment["header:Content-Description:asText"], "Liite ää");
  assert.deepEqual(attachment["header:X-Part-Trace:all"], draftHeaderTrace);
  assert.ok(!record.bodyStructure["header:Content-Type"].includes("caller-boundary"));
  console.log("Verified exact message and MIME part headers from IMAP");
}
if (forwardAttachment) {
  const [part] = message.attachments;
  assert.equal(part.type, embeddedType);
  assert.equal(part.name, "forwarded.eml");
  assert.equal(part.size, Buffer.byteLength(embeddedSource));
  const download = session.downloadUrl.replace("{accountId}", accountId).replace("{blobId}", part.blobId)
    .replace("{name}", "forwarded.eml").replace("{type}", encodeURIComponent(embeddedType));
  const response = await request(download);
  assert.equal(response.status, 200);
  assert.deepEqual(new Uint8Array(await response.arrayBuffer()), new TextEncoder().encode(embeddedSource));
  const parsed = await call([["Email/parse", { accountId, blobIds: [part.blobId], properties: ["subject"] }, "parse-inner"]]);
  assert.equal(result(parsed, "parse-inner", "Email/parse").parsed[part.blobId].subject, embeddedSubject);
  const searched = await call([
    ["Email/query", { accountId, filter: forwardSearch }, "body"],
    ["Email/query", { accountId, filter: { inMailbox: draftFolder, text: `"${embeddedSubject}"` } }, "text"],
    ["Email/query", { accountId, filter: { inMailbox: draftFolder, subject: `"${embeddedSubject}"` } }, "subject"],
    ["Email/queryChanges", { accountId, filter: forwardSearch, sinceQueryState: forwardSearchStart }, "delta"],
    ["SearchSnippet/get", { accountId, emailIds: [emailId], filter: { body: `"${embeddedPhrase}"` } }, "snippet"],
    ["Email/get", { accountId, ids: [emailId], properties: ["keywords"] }, "flags"],
  ]);
  const query = result(searched, "body", "Email/query");
  const delta = result(searched, "delta", "Email/queryChanges");
  assert.deepEqual(query.ids, [emailId]);
  assert.deepEqual(result(searched, "text", "Email/query").ids, [emailId]);
  assert.deepEqual(result(searched, "subject", "Email/query").ids, []);
  assert.deepEqual(delta.added, [{ id: emailId, index: 0 }]);
  assert.deepEqual(delta.removed, []);
  assert.equal(delta.newQueryState, query.queryState);
  assert.match(result(searched, "snippet", "SearchSnippet/get").list[0].preview, /<mark>[^<]+<\/mark>/);
  assert.deepEqual(result(searched, "flags", "Email/get").list[0].keywords, message.keywords);
  console.log("Verified attached-message search, query delta and snippet without modifying IMAP flags");
  console.log("Verified byte-identical forwarding of a stored IMAP message and parsing of the attached blob");
}
if (destroySubmission) {
  const observed = await call([
    ["EmailSubmission/get", { accountId, ids: [submitted] }, "state"],
    ["EmailSubmission/query", { accountId }, "query"],
  ]);
  const sinceState = result(observed, "state", "EmailSubmission/get").state;
  const sinceQueryState = result(observed, "query", "EmailSubmission/query").queryState;
  const deletion = await call([
    ["EmailSubmission/set", {
      accountId, ifInState: sinceState, destroy: [submitted],
      onSuccessUpdateEmail: { [submitted]: { "keywords/$flagged": true } },
    }, "delete"],
    ["EmailSubmission/get", { accountId, ids: [submitted] }, "missing"],
    ["EmailSubmission/changes", { accountId, sinceState }, "changes"],
    ["EmailSubmission/queryChanges", { accountId, sinceQueryState }, "queryChanges"],
    ["Email/get", { accountId, ids: [emailId], fetchTextBodyValues: true }, "source"],
  ]);
  assert.deepEqual(result(deletion, "delete", "EmailSubmission/set").destroyed, [submitted]);
  assert.equal(deletion[1][0], "Email/set");
  assert.equal(deletion[1][2], "delete");
  assert.ok(Object.hasOwn(deletion[1][1].updated, emailId));
  assert.deepEqual(result(deletion, "missing", "EmailSubmission/get").notFound, [submitted]);
  assert.deepEqual(result(deletion, "changes", "EmailSubmission/changes").destroyed, [submitted]);
  assert.deepEqual(result(deletion, "queryChanges", "EmailSubmission/queryChanges").removed, [submitted]);
  const source = result(deletion, "source", "Email/get").list[0];
  assert.equal(source.keywords.$flagged, true);
  checkMessage(source);
  assert.equal((await replay()).notCreated?.retry?.type, "forbiddenToSend");
  console.log("Verified submission history removal, implicit IMAP update and replay protection");
}
for (const seen of [true, null]) {
  const changed = await call([
    ["Email/set", { accountId, update: { [emailId]: { "keywords/$seen": seen } } }, "set"],
    ["Email/get", { accountId, ids: [emailId] }, "read"],
  ]);
  assert.ok(Object.hasOwn(result(changed, "set", "Email/set").updated, emailId));
  assert.equal(Boolean(result(changed, "read", "Email/get").list[0].keywords.$seen), seen === true);
}
if (emulator) {
  const captured = await call([find(inbox), read]);
  checkMessage(result(captured, "read", "Email/get").list.find(({ subject }) => subject === marker));
}
if (retainRemovedBlob) {
  const blobId = message.blobId;
  const original = await removedBlobBytes(blobId);
  const deleted = await call([
    ["Email/set", { accountId, destroy: [emailId] }, "delete-message"],
    ["Email/get", { accountId, ids: [emailId], properties: ["id"] }, "removed-message"],
    ["Email/parse", { accountId, blobIds: [blobId], properties: ["subject"] }, "parse-removed"],
  ]);
  assert.deepEqual(result(deleted, "delete-message", "Email/set").destroyed, [emailId]);
  assert.deepEqual(result(deleted, "removed-message", "Email/get").notFound, [emailId]);
  assert.equal(result(deleted, "parse-removed", "Email/parse").parsed[blobId].subject, marker);
  assert.deepEqual(await removedBlobBytes(blobId), original);
  await writeFile(process.env.JMAP_REMOVED_BLOB_CHECKPOINT, JSON.stringify({
    accountId, emailId, blobId, sha256: createHash("sha256").update(original).digest("hex"),
  }), { mode: 0o600 });
  console.log("Verified deleted-message blob in the same batch and through HTTPS");
}
console.log(`Accepted ${marker}`);
