# Config

The settings are in `.yars/config.yaml` in the data folder. Admins change most of them under **Admin › Structure**, **AI** and **Rules**. The others are changed [in the file on the server](git.md#changing-a-file-on-the-server): `base_url`, `smtp`, `attachments`, `log` and `ai.api_key_env`. **Admin › AI** saves into the database, not into this file: a provider, an address or a model saved there wins over the one here. Most values that are not valid are refused when the server loads the file. The names in `sections`, `details_rows`, `report_sections` and `appendices` are not looked at then; `yars check` says what is wrong in `appendices`. A key YARS does not know, such as `base-url` for `base_url`, is refused too: the message names the key and its line.

| Key | Type | Default | Rule |
|---|---|---|---|
| `workflow` | string | — (standard) | `simple` or `standard`; set by `yars init` (`--simple`), cannot change |
| `severities` | list | critical, high, medium, low, info | must include all five |
| `sections` | list | Description, Impact, Steps to Reproduce, Remediation, References | — |
| `details_rows` | list | Location, Cause, Result, Attack condition, Business impact | — |
| `report_sections` | list | Executive summary, Scope, Methodology, Limitations | stored as `report/<slug>.md` per engagement |
| `appendices` | list | — | names of `report_sections`, not all of them; each prints after the findings, as "Appendix A · Name", in the order of `report_sections`. Any other name changes nothing in the report, and `yars check` says so |
| `cvss.version` | string | 3.1 | 3.1 or 4.0 |
| `cvss.standard` | map | 3.1: AV:N AC:L PR:N UI:N S:U; 4.0: AV:N AC:L AT:N PR:N UI:N | the usual value of a metric; another value needs a reason. The impact metrics (3.1: C, I and A; 4.0: VC, VI, VA, SC, SI and SA) have none unless the file sets one. `-` drops a metric. A metric of the other version is refused |
| `ai.provider` | string | — | `openai` or `anthropic` |
| `ai.base_url` | string | — | https; plain http only for localhost |
| `ai.model` | string | — | — |
| `ai.api_key_env` | string | — | name of the environment variable holding the key; must start with `YARS_` |
| `base_url` | string | — | the server's address; links in webhooks and email, the clone and MCP addresses on the pages, and the addresses `get_export` gives; no email is sent without it |
| `smtp.host` | string | — | a host name or an address alone, no scheme and no port (IPv6 in `[ ]`); set with `smtp.from` to send notification email |
| `smtp.port` | number | 25 | 1 to 65535 |
| `smtp.from` | string | — | sender address alone, such as `yars@example.com`, no name in front |
| `smtp.username` | string | — | empty = no login |
| `smtp.password_env` | string | — | name of the environment variable holding the password; must start with `YARS_` |
| `smtp.plain_local_relay` | bool | false | `true` sends without TLS; only with `smtp.host` `localhost` or a loopback address (`127.0.0.1`, any `127.x.x.x`, `[::1]`) |
| `smtp.link_only` | bool | false | `true`: a mail holds the event and a link only |
| `checks.max_running` | number | 4 | at least 1; check runs the server runs at once. Admin › Rules sets 1 to 32 and takes effect at once |
| `attachments.evidence_max_mb` | number | 200 | 10 to 2048; largest PDF, pcap, ZIP, video or large text file, in MB. The server keeps these outside git |
| `log.level` | string | info | `debug`, `info`, `warn` or `error`; read at the start |
| `log.format` | string | text | `text` or `json`; read at the start |

A change of `cvss.version` changes no finding: each keeps its vector, score and severity until somebody edits it. A finding without a vector gets one of the new version. When you change it in the file, take the metrics that the new version does not have out of `cvss.standard`: a file that has one is refused.

## Example

```yaml
severities: [critical, high, medium, low, info]
sections:
  - Description
  - Impact
  - Steps to Reproduce
  - Remediation
  - References
cvss:
  version: "3.1"
  standard: { AC: L, UI: "-" }
ai:
  provider: anthropic
  model: claude-opus-5-5
  api_key_env: YARS_AI_KEY
base_url: https://yars.example.com
smtp:
  host: mail.example.com
  port: 587
  from: yars@example.com
  username: yars
  password_env: YARS_SMTP_PASSWORD
checks:
  max_running: 4
attachments:
  evidence_max_mb: 200
log:
  level: info
  format: text
```

Notification email needs `smtp.host`, `smtp.from` and `base_url`. Without one of them no mail is sent and the Email column of the notification settings is hidden. A mail's link starts with `base_url`. `yars serve` logs at the start when SMTP is set and `base_url` is not.

## Mail

- Mail goes over TLS. On port 465 TLS starts with the connection. On any other port the server must offer STARTTLS and show a certificate valid for `smtp.host`; otherwise the mail is not sent, and the log says `TLS required` or `TLS`.
- `smtp.plain_local_relay: true` sends without TLS, to a relay on the same machine only. `yars serve` writes a warning at the start while it is on. A relay on another host needs TLS.
- The connection has 10 s, and each step of the conversation 30 s. A server that stops answering ends the mail with `timeout`.
- A request never waits for the mail server. Mails wait in a queue of 100; a mail past it is dropped, with a `notification email dropped` line.
- An account's notices within one minute go as one mail, `[YARS] 3 notices`, which holds each notice as its own mail would. A window ends early at 20 notices. One notice in a window is its own mail.
- Right before a mail goes, YARS looks at the account again, and the mail goes to the address it has then. An account that is disabled, deleted or without an address gets none. A notice of an engagement the account no longer sees is left out, with a `notification email left out` line.
- A mail is plain text in UTF-8, sent as quoted-printable, so no line is longer than a mail server takes.
- A mail that fails is not sent again.
- `smtp.link_only: true` keeps the client's words out of mail. The subject is `[YARS]` and the event, such as `[YARS] Returned to me`. The body is the event and a link. There is no engagement, finding, title, reason, chat text, team board text, token name or account. The link opens the notice in YARS (`/notifications/<id>`). A notice you take by email only has no such page: its link is the page it is about, which names the engagement ID.
- The Notifications page, the Inbox, MCP and webhooks keep their text. Webhooks have their own Metadata payload ([webhooks.md](webhooks.md)).

## A file that is refused

A file with an unknown key or a value that is not valid is refused on Admin › Structure and at the start. `yars serve` then does not start and names the key. Correct the key or the value in `.yars/config.yaml` in the data folder, commit it and start the service ([git.md](git.md#changing-a-file-on-the-server)).

A file that loaded before an upgrade can be refused after it: an unknown key was ignored before, and `smtp.host`, `smtp.port` and `smtp.from` were not checked.

## Environment variables

`ai.api_key_env` and `smtp.password_env` name a variable of the server's environment. The name must start with `YARS_`, followed by capital letters, digits or underscores. The value is sent to `ai.base_url` or `smtp.host`, so no other variable of the server can be named. The AI key is taken from the variable only while the provider and the address are those of this file. With another one saved under **Admin › AI**, YARS uses the key saved there.

The key saved under **Admin › AI** counts for the provider and the address it was entered for. After a change of one of them, enter the key for the new one: until then the page shows **No key**. Another model keeps the key, and so does turning AI off and on again. **Admin › Activity** names the address of each save.

A file that names another variable is refused on Admin › Structure and at the start. `yars serve` then does not start and says which key to change. To fix a server that does not start:

1. Rename the variable where the service gets its environment (`/etc/yars/env`), for example `OPENAI_API_KEY` to `YARS_OPENAI_API_KEY`.
2. Set the new name in `.yars/config.yaml` in the data folder, and commit it ([git.md](git.md#changing-a-file-on-the-server)).
3. Start the service.

## Log

`yars serve` writes its log to stderr, one line for each thing that happened. `log.format: text` writes `time=… level=… msg=… key=value …`. `log.format: json` writes one JSON object a line. `log.level` is the lowest level written. `yars serve --log-level debug` goes over the file's level for one start.

Both keys are read when the server starts. A file saved later changes neither until the next start. A word that is no level or no format is refused on Admin › Structure and at the start. `yars serve` then does not start and names the key.

Admin › System can set `debug` for 15 minutes without a restart. After that the level is the one of the start again.

The setup code of a first start is written at every level.

How to read the log, its fields and what a line never holds: [deploy.md](deploy.md#logs).

## Workflow

`yars init --simple` writes `workflow: simple` at the top of the file: findings go draft → complete → reported, with no roles, reviewers or sign-off. The standard workflow (`yars init`) writes no key. Init also records the workflow in the database, and it stays as init set it: `yars serve` does not start when the file says another one ("config.yaml says workflow standard but this data folder was set up with simple (yars init); put workflow: simple back"), and a running server keeps its workflow whatever a saved file says. A data folder whose database is missing (`yars.db` deleted, or the folder copied without it) gets a new, empty one at the next start of `yars serve`, which takes the workflow the file names. A folder with a git remote is taken for a clone instead, and is refused ([deploy.md](deploy.md)).

## Check runs

A check run (the Check button, `start_check`, the run after Fix with AI) runs every rule, scripts and AI included. The server runs at most `checks.max_running` of them at once. Further runs wait in a queue and start as runs end. A free place goes to the account whose checks hold the fewest places, then to the account that waited longest; one account's checks start in the order they were asked for. So the 100 checks of one Check stale press do not keep another account's check behind all of them. A queued run is the finding's run: Check again, or `start_check`, answers it. The Checks strip and the Check button show it as Queued; `start_check` and `get_check_results` give the state `queued`. A queued run checks the finding as it was when it was asked for, as a running one does. If the rules change while it waits, it runs them as they are when it starts and reads as stale. If its engagement is archived while it waits, it fails without running. Raising the limit starts queued runs at once. Cancel on the Checks strip takes a queued or running check away ([rules.md](rules.md)). When the server begins to stop, the queued runs are dropped and fail as interrupted, and no further run starts.
