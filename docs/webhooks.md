# Webhooks

Admins add webhooks at `/admin/webhooks` (the **Webhooks** button on this page): a URL, the events it takes, its engagements and its payload. YARS POSTs each event as JSON, one request per event.

## Engagements and payload

- **Engagements** lists the engagements a webhook takes events of. **All engagements** takes every engagement, those made later too. A webhook of a list gets nothing of another engagement.
- **Payload** is **Metadata** or **Full**. Metadata sends IDs, kinds, states, the type of a withdrawal, account names and times. It leaves out the finding's `title` and `dir`, `reason`, the chat `message.text`, an export's `error` and `export_url`, and an engagement's `name`. Its `url` is built from the finding's ID.
- A new webhook has no engagement and Metadata. Pick an engagement or All engagements.
- A webhook made before these settings takes every engagement and the full payload.
- The settings count at each try, also for a delivery that waits or is sent again. A delivery of an engagement the webhook no longer takes is dropped: its Error is `engagement not listed`, and it does not count towards the switch-off. A webhook now on Metadata is sent the metadata of a full payload queued before.
- A test delivery goes to every webhook, whatever its engagements.
- **Save** of a webhook that was changed or switched off since you opened its form says `The webhook changed since you read it` and stores nothing. What you typed stays, and a second Save stores it.

## Request

| Header | Value |
|---|---|
| `Content-Type` | `application/json` |
| `X-YARS-Event` | the event, e.g. `finding.status_changed` |
| `X-YARS-Delivery` | the delivery number (a redelivery gets a new one) |
| `X-YARS-Event-ID` | the event's ID, the payload's `id`: the same on every try, on a redelivery and for every webhook that takes the event |
| `X-YARS-Timestamp` | when this try was sent, in Unix seconds |
| `X-YARS-Signature` | `sha256=` + hex HMAC-SHA256 of the timestamp, a dot and the body (`1762351929.{"id":…`) with the webhook's secret |

The secret (`whsec_…`) is shown once, when the webhook is added. Check the signature before trusting a request. Refuse a timestamp older than a few minutes, and remember the event IDs you have handled: a request caught on the way cannot be sent again later, and a retry or a redelivery is not handled twice.

```python
import hmac, hashlib, time

seen = set()  # event IDs already handled; keep them at least as long as the window

def valid(secret: str, body: bytes, headers) -> bool:
    ts = headers["X-YARS-Timestamp"]
    if not ts.isdigit() or abs(time.time() - int(ts)) > 300:
        return False
    signed = ts.encode() + b"." + body
    want = "sha256=" + hmac.new(secret.encode(), signed, hashlib.sha256).hexdigest()
    return hmac.compare_digest(want, headers["X-YARS-Signature"])

def first_time(headers) -> bool:
    event_id = headers["X-YARS-Event-ID"]
    if event_id in seen:
        return False
    seen.add(event_id)
    return True
```

A delivery queued by a version without event IDs has no `X-YARS-Event-ID` header and no `id`.

## New secret and test

Select a webhook in the list. Its Deliveries panel has two buttons.

- **New secret** replaces the secret and shows the new one once. The webhook and its deliveries stay. There is no time in which both secrets work: a delivery still waiting is signed with the new secret at its next try. Change the receiver right after.
- **Send test** queues one delivery of the event `ping`. It is signed and listed as any other, and it is tried once. Its payload is `{"id": …, "event": "ping", "at": …, "url": …}`. A test that fails does not count towards the switch-off. A webhook that is off cannot be tested.

## Example payload

```json
{
  "id": "evt_3f9c2a1b7d4e5f60718293a4b5c6d7e8",
  "event": "finding.status_changed",
  "at": "2026-11-05T14:12:09Z",
  "actor": "rev1",
  "engagement": "demo",
  "finding": {
    "id": "F-001",
    "dir": "F-001-sql-injection-in-login",
    "title": "SQL injection in login",
    "severity": "critical",
    "author": "pen1",
    "co_authors": ["pen2"],
    "found_by": ["pen3"]
  },
  "action": "return",
  "from": "verification",
  "to": "draft",
  "reason": "add a PoC",
  "url": "https://yars.example.com/e/demo/f/001"
}
```

| Event | Extra fields |
|---|---|
| `finding.status_changed` | `action` (`submit`, `return`, `clear`, `approve`, `reopen`, `report`, `unreport`, `withdraw`, `revise`, `take_back`; a server of the simple workflow sends `complete`, `reopen`, `report`, `unreport`, `withdraw` and `revise`, so a finding reaches complete with `complete`, never `approve`), `from`, `to`, `reason` (set for `return`, `withdraw`, `reopen` and `unreport`, the two reverts); `withdraw_type` for `withdraw` (`duplicate`, `false_positive`, `out_of_scope`, `risk_accepted`, `not_reproducible` or `other`) and, for a duplicate, `duplicate_of`, the other finding's ID, both in Metadata too; `destination` when an export marked it reported |
| `finding.created` | — |
| `finding.updated` | `changed`: what changed (`Title`, `Severity`, `CVSS`, `Details`, `Assets`, `Classification` (the CWE, OWASP and CVE IDs), `Author` (it was handed over), `Co-authors`, `Found by`, `Retest result`, section names, `Attachments`); `Severity` also when only its reason changed |
| `chat.posted` | `message`: `{id, text, section, reply}` |
| `export.sent` | `destination`, `ok`, `error`, `export_url`, `findings` (IDs). `actor` is `cli` when `yars export` sent it |
| `check.finished` | `state` (`done` or `failed`), `errors`, `warnings` |
| `finding.reviewers` | `added`, `removed` (usernames), `state` (the finding's status) |
| `finding.retest_result` | `state` (`fixed`, `partially_fixed`, `not_fixed`, `risk_accepted` or `not_retested`), sent when the result changes |
| `finding.merged` | `finding` is the finding merged into, `source` the merged finding's ID; the merged finding's withdraw is a `finding.status_changed` whose `withdraw_type` is `duplicate` and whose `duplicate_of` is the target |
| `finding.moved` | None. `engagement` and `finding` are where the finding is now, with its new ID. The engagement it came from is not named. No `finding.created` is sent |
| `finding.deleted` | None. The finding was moved to another engagement, which is not named. `finding` is as it was, with its old ID. `url` is the engagement: the finding has no page there any more |
| `chat.resolved` | `action` (`resolve` or `reopen`), `message`: `{id, section, reply}`, where `id` is the marker and `reply` the thread. A dismissal that resolves a result's thread sends `resolve` by the person who dismissed |
| `engagement.created` | `type` (`pentest` or `retest`), `source` (a retest's engagement), `name`; no `finding` |
| `engagement.archived` | `action` (`archive` or `unarchive`); no `finding` |
| `engagement.deleted` | `type` (`pentest` or `retest`), `finding_count` (how many findings it had); no `finding` and no name. `url` is the list of engagements: the engagement has no page any more. `actor` is `yars` when the retention deleted it |
| `engagement.team` | `added`, `removed` (usernames that joined or left the team); no `finding`. A new retest sends its first team (the source's, with the retester) after its `engagement.created` |

A webhook made before an event existed does not take it until an admin ticks it.

`co_authors` has the finding's co-authors; without one there is no such key. `found_by` has who found it; there is no such key when the author alone did.

`url` uses `base_url` from the config; without it, it is a path.

The same event as Metadata:

```json
{
  "id": "evt_3f9c2a1b7d4e5f60718293a4b5c6d7e8",
  "event": "finding.status_changed",
  "at": "2026-11-05T14:12:09Z",
  "actor": "rev1",
  "engagement": "demo",
  "finding": {
    "id": "F-001",
    "severity": "critical",
    "author": "pen1",
    "co_authors": ["pen2"],
    "found_by": ["pen3"]
  },
  "action": "return",
  "from": "verification",
  "to": "draft",
  "url": "https://yars.example.com/e/demo/f/001"
}
```

## Delivery

- A 2xx answer within 10 s counts as delivered; anything else is retried.
- Each webhook has its own sender, and up to 8 webhooks are sent to at once. A slow or dead receiver holds its own deliveries, and another webhook's only when eight are slow at the same time ([known-limits.md](known-limits.md)). One webhook's deliveries go one after the other.
- A failed delivery does not hold back later ones: a retry, or a redelivery, can come after events that happened later. The payload's `at` is when the event happened, to the second, and is the same on every try. A receiver that keeps a finding's state orders the events by it.
- A try under way when the server stops is cut and not counted; the delivery is sent after the start.
- A redirect is followed only on the webhook's own scheme, host and port. A redirect to another host is refused and counts as a failed try: the delivery's error is `redirect to <host> refused`. So is one with status 301, 302 or 303, also on the same address: it would be followed with a GET that has no body. The error is then `redirect to <host> refused: it turns the POST into a GET`. 307 and 308 keep the POST and are followed. Give the webhook the final URL, and let the receiver answer an event it took with a 2xx status, not with a redirect.
- Retries wait 10 s, 20 s, 40 s and so on, doubling up to one hour. After 12 tries, about three and a half hours after the first, the delivery is given up.
- A try without an HTTP answer says why in the delivery's Error: `timeout`, `DNS`, `connection refused`, `TLS` or `no answer`.
- Each webhook shows its last delivery; **Redeliver** sends a delivery again.
- A disabled webhook gets nothing; events are not kept for it.
- After 5 deliveries given up in a row YARS switches the webhook off. Every admin gets a notification, and Admin › Activity has a `webhook.disable` row by `yars`. A delivery that arrives starts the count again. So does switching the webhook on again, and saving it with another URL.
