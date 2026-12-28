# Using YARS from an AI assistant (MCP)

YARS speaks the Model Context Protocol, so Claude Code (or any MCP client) can read findings, edit sections, set fields, discuss in the finding chat, work the team board, run the checks and move findings through the workflow. Every call runs **as you**, with the same permissions and checks as the website.

## Connect

Create a token in YARS under **Settings › Tokens › New token** (use: MCP). Pick what it may do (read only, or a list of actions) and which engagements it is valid for. The form asks for your password. The token is shown once. Whoever has shell access to the server can also create one:

```sh
yars token add --data /srv/yars alice     # prints yars_… once; active immediately
```

The token expires after 90 days. `--days N` (at most 36500) or `--expires 2027-06-30` sets another end (the end of that day, UTC), and `--expires never` none. `--scopes` and `--engagements` limit what it may do.

A token's actions are `create`, `edit`, `comment`, `submit`, `sign_off`, `approve`, `status`, `reviewers`, `checks`, `export` and `engagements`. `submit`, `sign_off` and `approve` are those steps of `transition`; in the simple workflow `approve` is `complete`, and there is no `submit`, `sign_off` or `reviewers`. `status` is every other step; `report` needs `export`, as the tool `export` does. A token made with `status` before these three were actions of their own keeps them. `create` makes findings; a new engagement or a retest needs `engagements`. An action never adds a right: a reviewer's token with `approve` approves nothing. Settings › Tokens and Admin › Tokens list each token's actions.

An account whose password was piped to `yars useradd` or `yars passwd` sets a new one on the website first. Until then its tokens are refused. An assistant that shall not write under a person's name gets [an MCP account](#an-mcp-account) instead.

Then connect Claude Code:

```sh
claude mcp add --transport http yars https://yars.example.com/mcp \
  --header "Authorization: Bearer yars_…"
```

The endpoint speaks JSON-RPC 2.0 (`initialize`, `ping`, `tools/list`, `tools/call`), protocol versions 2025-06-18 and 2024-11-05. A request body is at most 2 MiB; a call of `add_attachment` may hold the base64 of a 10 MB file. A larger body is answered with HTTP 413. It follows the standard strictly: a message is one JSON object with its member names as written, `jsonrpc` must be `"2.0"`, `method` a string, an `id` a string or a number (never `null`), and request batches are refused (`-32600`). Input the server cannot accept (not JSON, a batch, an invalid notification) is answered with HTTP 400, as is an `MCP-Protocol-Version` header naming a version it does not speak. The `Authorization` scheme word may be in any case (`Bearer`, `bearer`). `initialize` names the build in `serverInfo.version`, as `yars version` prints it (`dev` for a build without one).

Content changes are committed on the server immediately, authored by you; workflow changes and chat go into the server's database. A write names the token it came through. Its commit ends with the trailer `Via: token #12`, its chat message or workflow event keeps the number, and Admin › Activity gets a row `mcp.<tool>` with `token #12`. History and the chat show `#12` after your name. So do the notices it sends: the Notifications page, the Inbox and the mail (`alice via token #12`). Settings › Tokens shows each token's number. Revoke a token in Settings; it stops working at once. On the command line `yars token revoke --data … --id 12 alice` revokes that token and `yars token revoke --data … alice` all of alice's. The command prints the numbers it revoked, and exits 1 for a number that is no token of the account. Tokens are stored hashed in the server's database (`.yars/yars.db`), which is never committed.

### An MCP account

An assistant can have an account of its own. History, the chat and the sign-offs then name it, not you. In **Admin › Users** an admin ticks **MCP account** under Add user, and makes its token on the page that follows. The same on the server:

```sh
yars useradd --data /srv/yars --role pentester --mcp claude
yars token add --data /srv/yars --scopes create,edit,comment claude
```

- It has no password and never logs in. Its tokens work at once.
- It has a role and is put on teams as every account, and the same rules hold for it. It cannot be an admin.
- Only an admin makes its tokens: **New token** in its row, which asks for the admin's own password, or `yars token add`. Admin › Tokens lists and revokes them.
- The notice that a token ends soon goes to the account itself, so nobody reads it on the website, and no mail goes to its email address. Admin › Tokens shows the day.
- The Testers line that YARS works out for a report leaves it out ([git.md](git.md#testers)).
- As Lead of an engagement it can approve, but what waits for a Lead stays in the directors' Inbox too.
- It cannot be the first account of a server.
- It stays an MCP account, and a person's account cannot become one.

## Simple workflow

A data folder set up with `yars init --simple` runs the simple workflow: draft → complete → reported, with no reviewers and no roles (an account is an admin or not). `initialize`'s instructions and `tools/list` describe it, and the tools follow it:

- `transition` takes `complete` (draft to complete; a token needs `approve` for it; held as `approve` is, without the reviewers: by the content gate, rule errors, open checks and, with Require Check on, a missing check run of the current text; it needs `base`, the `hash` from `read_finding`, and is refused if the finding changed since it was read), `reopen` (reason; complete to draft), `report`, `unreport` (reason; reported to complete), `revert`, `withdraw` (reason, `withdraw_type`) and `revise`. `submit`, `return`, `clear`/`sign_off`, `approve` and `take_back` are refused with `not_allowed`: not part of the simple workflow.
- `get_config` gives `workflow` (`simple`, or `standard` on any other server), the statuses `draft`, `complete`, `reported` and `withdrawn`, and the actions above; `list_findings` and `search` filter by those statuses.
- `whoami` and `list_team` give no role, and `set_field reviewers` is refused with `not_allowed`; a token needs only edit findings for it, as for any `set_field`. `add_reviewer` is refused with `not_allowed` too.
- `read_finding`'s `allowed_actions` are the simple workflow's actions of the finding's status.
- `list_notifications` names a completion of your finding `completed` (the standard workflow's `approved`).
- `fix_checks` works on drafts only.
- `move_finding` moves drafts only. Every account sees every engagement, so no author is missing and `add_team` does nothing.

## Tools

| Tool | Token action | What it does |
|---|---|---|
| `list_engagements` | read | The engagements you work on (pentests and retests); archived ones are read only |
| `list_findings` | read | Findings of an engagement, most severe first; filter by status, severity or who found it (`found_by`), search with `q` (ID, title, an asset's host or URL, a CWE, OWASP or CVE ID). A finding with co-authors has their usernames as `co_authors`, one that somebody else than its author found has `found_by`. A withdrawn finding has its `withdraw_type`; one withdrawn before 1.1 may have no type, and then no such key |
| `search` | read | Search the findings of every engagement that your account and the token can open, as the Search page does. `q` has the words, at most 200 characters: a finding holds all of them, in any case and order, in its sections, title, ID, details, assets, CWE, OWASP and CVE IDs or CVSS reasons. Words between double quotes stay together. `engagement` and `status` narrow it; a withdrawn finding is listed only with `status: withdrawn`. Each item has `engagement`, `id`, `dir`, `status`, `severity`, `withdraw_type`, `where` (`section`, `details`, `assets`, `references`, `cvss` or `title`), the `section`'s name, and under `untrusted` the text around the word. An item without `where` has a file that cannot be read. Findings with every word in the title come first, then the newest engagement. The copies in a retest are not searched |
| `read_finding` | read | Workflow state (`state.retest_result` is a copy's result, `state.retest_outcome` has the `engagement`, `finding` and `result` of the finding's latest finished retest that your account and the token can open, `state.withdrawn` has the `type`, if the withdrawal has one, and, for a duplicate, `duplicate_of`), the front matter as fields (`id`, `author`, `co_authors` (usernames; no key without one), `found_by` (the same; no key when the author alone found it), `severity`, `cvss_rating`, `cvss`, and `title`, `details`, `cvss_reasons`, `severity_reason`, `template_fields` (the values its template's placeholders got), `assets`; in a retest's copy an asset can have a `result`), `references` (the CWE, OWASP and CVE IDs, each with `kind`, `id`, `url`, and `name` when YARS knows it) with `references_base`, `template` (the template it was made from: `slug`, the `version` and `commit` it took, `current_version` and `current_commit`; `updated`: a later version changed something the finding took and nobody dismissed it; `dismissed`: the version last dismissed on the website; what is not known is left out), the file's `hash`, `attachments_hash`, each section's body and base hash, the open chat threads (at most 20, each with its last 20 replies; `open_threads_more` and `replies_more` count the rest, which the tool for the whole chat has), rule violations (`dismissed` and `dismissed_by` mark one that somebody dismissed, as in `lint_finding`; `null` when the server cannot read the dismissals), `tracker` (the Jira issues it was sent to, the latest first: `destination`, `key`, `url`, and once it was read `status`, `category` (`new`, `indeterminate`, `done`, `unknown` or `notfound`) and `read`, the time; [Jira status](exporters.md#jira-status)), and `allowed_actions` (each action of the status: `enabled`, `reason` when not, `needs: "reason"` or `needs: "base"`). `raw: true` adds the file as it is (`finding_md`) |
| `list_templates` | read | Finding templates (`.yars/templates`) with the number of the newest `version` and how often each was used |
| `create_finding` | create (with `reviewers`: reviewers too) | New draft in an engagement, [the whole finding in one call](#a-finding-in-one-call); `template` starts it from a template, with its sections, severity, CVSS, details and CWE, OWASP and CVE IDs. `host` and `url` (with `template` only) fill its [placeholders](templates.md#placeholders) and are the first affected asset; `found_by` names who found it, when that is not you alone; `idempotency_key` makes a retry safe |
| `create_engagement` | engagements | New engagement (a pentest) with `id` (at most 64 characters) and `name`; `client`, `start`, `end` (YYYY-MM-DD) and `team` (comma-separated usernames) are optional. Directors and admins create one, in the simple workflow every account. You are on its team. The answer has `engagement` and `team` |
| `create_retest` | engagements | Retest of `engagement` as a new one with `id` (at most 64 characters) and `name`: a fresh draft of each of the `findings` (comma-separated, complete or reported ones), linked to its original. A director starts one, in the simple workflow every account. `retester` becomes the only author of every copy; without it each keeps its authors. The team is that of `engagement` and the retester: a retester from outside it gets the copies too. `client`, `start` and `end` are optional; without `client` the retest has none. `copy_targets: true` takes the [targets](git.md#targets) of `engagement` along, `copy_contacts: true` its contacts |
| `update_section` | edit | Replace one `##` section (pass `base` from `read_finding` to avoid overwriting a colleague) |
| `read_report` | read | The engagement's report sections (executive summary, scope, methodology, limitations or as configured), as on its Report tab: each one's `name`, `body` and `base`. Also `scope`: the lists `targets` and `out_of_scope`, each row with `target` and `note`, with their bases `targets_base` and `out_of_scope_base`, or a `problem` when `report/scope.yaml` does not load. A picture is its Markdown link in the `body`, `![x](attachments/x.png)`: the file itself is not in the answer |
| `update_report_section` | edit | Replace one report section, as anyone on the engagement's team may on the Report tab. With `base` from `read_report` it is refused (`conflict`) when the section changed since. The answer has the new `base`. Keep a picture's link in the `body`, or the report no longer shows it; the file stays. No tool adds or deletes a picture for a report section (`add_attachment` and `delete_attachment` are for a finding): do it on the Report tab |
| `update_scope` | edit | Replace one list of the [scope](git.md#targets), as anyone on the engagement's team may on the Report tab. `list` is `targets` or `out_of_scope`; the other one stays. `rows` is the whole list as JSON, `[{"target": "https://app.example", "note": …}]`; `[]` clears it. A key it does not know is refused (`invalid`). With the list's base from `read_report` as `base` it is refused (`conflict`) when the list changed since. The answer has the new `base`. Every report prints both lists: write no password there |
| `read_coverage` | read | The [test coverage](git.md#test-coverage), as on the Coverage tab: the `chapters` of the OWASP Web Security Testing Guide, each with its key as `chapter`, its `name`, its `base` and all its `tests`. A test has its ID as `test`, its `name` and its `state`: `tested`, `not-tested`, `not-applicable`, or empty when nobody set it. `findings` and `note` are left out without one. YARS does not check that the findings are still there. `chapter` gives one chapter only. `guide` names the guide and its licence. When `report/coverage.yaml` does not load, `problem` says so and `chapters` is empty |
| `update_coverage` | edit | Set tests of one `chapter` of the test coverage, as anyone on the engagement's team may on the Coverage tab. `tests` is JSON, `[{"test": "WSTG-INFO-01", "state": "tested", "note": …, "findings": ["F-001"]}]`. The chapter's other tests stay. Of a named test, a key that is left out stays; an empty `note` or `findings` clears it, and an empty `state` takes the test's note and findings away too. A key it does not know and a `null` are refused (`invalid`). With `base`, the chapter's from `read_coverage`, it is refused (`conflict`) when the chapter changed since. The answer has the new `base` |
| `set_field` | edit (reviewers: reviewers) | `title`, `severity`, `cvss`, `cvss_reason.<METRIC>`, `details.<Row>`, `reviewers`, `co_authors`, `found_by`, `retest_result`, `assets`, `references`. `co_authors` is a comma-separated list of usernames, at most 8; it replaces the whole list and an empty one clears it. The author or a director sets it, in draft or verification; pass its `field_bases` entry as `base`, and it is refused with `conflict` when the list changed since. `found_by` is set the same way; a name can be any enabled account, on the team or not. `reviewers` replaces the whole list: pass `base` (`field_bases.reviewers` from `read_finding`) and it is refused with `conflict` when the list changed since, so a reviewer added meanwhile is not dropped. `title`, `severity` and `retest_result` take their `field_bases` entry as `base` the same way, and their answer has the new `base`; without `base` they are not checked. `retest_result` is `fixed`, `partially_fixed`, `not_fixed`, `risk_accepted` or `not_retested`, and only for a finding copied into a retest; it is written into the file with a commit. `assets` is the whole list as JSON, `[{"host": …, "url": …, "port": …, "note": …}]`; `[]` clears it. An asset needs a `host` or a `url`; one without, a key it does not know and a `null` in place of the list are refused (`invalid`), and nothing changes. In a retest's copy an asset can also have `result`, one of the values of `retest_result`; an asset sent without it has none. With `assets_base` from `read_finding` as `base` it is refused with `conflict` when the list changed since. `cvss`, `cvss_reason.<METRIC>` and `details.<Row>` take their `field_bases` entry as `base`, or `cvss_base` and `details_base`, which stand for the whole vector and the whole table. A `base` that cannot be read, such as one that was cut short, is refused with `conflict` for every field. `references` is the whole list of CWE, OWASP and CVE IDs as JSON, `["CWE-89", "A03:2021", "CVE-2024-3094"]`, at most 50; `[]` clears it. Another spelling (`cwe 89`) is stored the usual way, and a text that is no ID is refused (`invalid`). With `references_base` as `base` it is refused with `conflict` when the list changed since, and the answer has the new `base`. The list replaces everything under the key, text that is no ID too. With a vector, `severity` other than its rating needs `reason`; the rating itself removes the override, and so does a `cvss` that changes the rating. A `cvss` edit also writes the severity: the `base` in its answer is the one for the vector, every reason and `severity`. `cvss_reason.<METRIC>` takes a reason for any metric; a non-standard value needs one. `cvss` takes a base vector of the server's version (`cvss_version` in the configuration tool's answer) or of the version the finding's vector has. `cvss` with a changed metric removes that metric's reason; an empty `cvss` removes every reason. Where a `CVSS:3.1` vector is taken, a `CVSS:3.0` vector is too: it is stored as the `CVSS:3.1` vector of the same metrics (the score is the same), and the answer's message says so |
| `add_reviewer` | reviewers | Add one `reviewer` (a username) to a finding in draft or verification. The others stay, so it needs neither the list nor a `base`. The author, a reviewer or a director adds one; a reviewer who is not a director cannot add themselves. The answer has the list as `reviewers`; a name on it already changes nothing |
| `transition` | status (submit: submit; clear, sign_off: sign_off; approve, complete: approve; report: export) | `submit`, `return` (reason), `clear`/`sign_off` (an assigned reviewer or a director; a director also on their own finding), `approve` (director, after a sign-off by an assigned reviewer other than them; an author of the finding needs one from a reviewer who is no author), `reopen` (reason; author or director: complete to verification), `report` (author or director: complete to reported), `unreport` (reason; author or director: reported to complete, the approval stays), `revert` (reason: `reopen` or `unreport`, by the finding's status), `withdraw` (reason and `withdraw_type`: `duplicate`, `false_positive`, `out_of_scope`, `risk_accepted`, `not_reproducible` or `other`; a duplicate also needs `duplicate_of`, the ID of the other finding of the engagement, which is not withdrawn), `revise`, `take_back` (author or director: verification to draft, sign-offs start over). `clear`/`sign_off` and `approve` need `base`, the `hash` from `read_finding`: without it they are refused, and with it they are refused if the finding changed since it was read. `attachments_base` (`attachments_hash` from `read_finding`) refuses them if an attachment changed since |
| `add_chat_message` / `resolve_thread` | comment | Discuss in the finding's chat; `@name` mentions notify that person. `reply` with a thread's ID answers that thread; `section` says which section a new message is about. The answer of `add_chat_message` has `not_notified`: the names that got no notice (no such account on the team). It is left out when everyone was told. `add_chat_message` takes `idempotency_key` |
| `reopen_thread` | comment | Open a resolved thread again without a message, as Reopen in the chat. A reply opens it too. A thread that is not resolved is refused (`invalid`) |
| `hand_over` | edit | Make `to` the author of a draft or a finding in verification. The old author goes into `found_by`; `stay: true` keeps them as a co-author too. The new author is an enabled account on the engagement's team that does not review the finding, and is told. Sign-offs are void. The author, a director or a lead of the engagement hands over; in the simple workflow every account, and only a draft. With `from`, the author you read, it is refused (`conflict`) when it is another one now |
| `merge_finding` | status + edit | Merge `finding` into the finding `into`, as Merge into on the website. Its sections go to the end of the target's under `### Merged from F-002`, its assets, CWE, OWASP and CVE IDs and attachments are added, its authors become co-authors of the target (not one who reviews it, and at most 8 in all), its finders are added to `found_by`, and it is withdrawn as a duplicate of the target with the reason `merged into F-001`. The target keeps its title, severity, CVSS and details, and a `references` of its own that is no list: then no ID is added ([known-limits.md](known-limits.md#website)). It is refused (`not_allowed`) while a section of `finding` has a [placeholder](templates.md#placeholders) of its template. A director merges, in the simple workflow every account. A merge refused for a section that the configuration does not name has its name [under `untrusted`](#other-peoples-text) |
| `move_finding` | status + edit | Move a draft or a finding in verification to the engagement `to`, as [Move to](git.md#moved-findings) on the website. Its text, files and comments go along. There it is a draft with a new ID, here its folder is deleted. Reviewers, sign-offs, check runs and dismissals stay behind. A director, or a lead of both engagements, moves; in the simple workflow every account. The token must be valid for both engagements. Authors who are not on the new team are named and the move is refused (`not_allowed`); `add_team: true` puts them on it. The website moves a finding without a missing co-author; this tool does not. Some findings [cannot move](git.md#moved-findings). The text is not changed: look for the old client's name in it. The answer has the new `engagement`, `id` and `dir` |
| `lint_finding` | read | Style rules (regex/built-in; `all: true` also scripts and AI, and needs the checks action). On the server `all: true` is a stored check run, as the Check button starts: it waits in the queue, its results also arrive as chat comments, and it is refused on an archived engagement. The answer waits for the run (90 s at most) and has `run_id` and `state`; a run still `queued` or `running` lists nothing and says so: the check results tool reads it later. `cancelled` means that somebody stopped the run. `stale: true`: the finding or the rules changed since the run began, so the results are for the older text; call it again |
| `start_check` | checks | Start a stored check run (every rule); results arrive as chat comments. Over the server's limit (`checks.max_running`) it waits in a queue: state `queued` |
| `get_check_results` | read | The latest check run: state (`queued`, `running`, `done`, `failed`), progress, results, whether it is stale |
| `dismiss_check` / `restore_check` | checks + edit | Dismiss one check result with a `reason`, or make it count again. Name it by `rule`, `target` and `quote` as the check results tool gives them; without `target` the one place with that quote (or with no quote) is taken, and several places are refused (`invalid`). A script or an AI rule can have several results without a quote in one place: name one by its `message`, else the call is refused (`invalid`). The reason goes into the result's thread, which is resolved. A result that is dismissed already keeps its dismissal: a second one is refused (`invalid`). A warning: who may edit the finding. An error: a reviewer or a director, not on their own finding; in the simple workflow every account. Restoring a result that is not dismissed changes nothing; a result that does not exist is refused (`invalid`) |
| `cancel_check` | checks (a fix: edit too) | Stop the Check or the Fix with AI of a finding, as [Cancel](rules.md) on the Checks strip, also one that waits in the queue. A cancelled Check leaves nothing, and the one before it is the latest again. A cancelled fix keeps what it committed. Anyone on the team cancels a Check; a fix, who may edit the finding. An archived engagement does not refuse. With neither running it is refused (`invalid`) |
| `list_notifications` | read | Your notifications (newest first); `unread: true` for unread ones only. `event` is one of `returned`, `review`, `taken_back`, `unassigned`, `reply`, `thread`, `signed_off`, `approved`, `reverted`, `withdrawn`, `reported`, `handed_over` (you write it now), `credited` (it says that you found it), `mentioned`, `check`, `retest`, `token`, `webhook` for an admin, and `access` for a director: an admin made themselves a director. A notice about a lead of the team board has the lead's ID as `ref` and no `finding`; a `retest` notice has the engagement alone; a `webhook` notice has the webhook's number as `ref` |
| `whoami` | read | Your username, role (none in the simple workflow), admin flag and the token's actions and engagements |
| `get_config` | read | The workflow (`standard` or `simple`), sections, details rows, severities, CVSS version (`cvss_version`, `3.1` or `4.0`) and standard values (`cvss_standard`), statuses, transition actions, and the types of a withdrawal (`withdraw_types`) |
| `list_team` | read | The engagement's members: `username`, `role` (the account's) and `engagement_role` (`reviewer` or `lead`) for a member with a [role on this team](deploy.md#roles-on-an-engagement). The higher of the two counts there. No roles in the simple workflow |
| `read_chat` | read | The finding's whole chat, oldest first: threads with replies (AI replies marked) and workflow events; `token` is the number of the token a row was written through |
| `list_history` | read | The finding's versions, newest first: commit, author (AI marked), the token's number (`token`), time, what changed |
| `diff_finding` | read | What a version changed, as the History page shows it: the newest one, or `commit` from the list of versions. `since: "signoff"` compares the text of your own last sign-off with the finding as it is now; it is refused in the simple workflow (`invalid`). The answer has `added`, `removed` and `changes`: each changed part with its lines (`op` is `+`, `-` or a space, `old` and `new` are line numbers within the part, not within `finding.md`, 0 for none) and a section's `base` as it is now. `full: true` gives each changed part's whole new text. At most 2,000 lines, shared between the parts: kept lines far from a change go first (not with `full`), then the end of a part, and `lines_more` counts what is left out. `unread: true` instead of `changes`: the text to compare is not in the history the server reads |
| `list_leads` | read | The leads on the engagement's team board, the latest activity first: `id` (`L-001`), `state`, `severity`, `author`, `replies` and, when one was made of it, `finding`. Filter by `state` (`open`, `analyzing`, `confirmed`, `info`, `dismissed`), search title and host with `q` |
| `read_lead` | read | One lead with its thread, oldest first: messages, and what changed (`kind` with the new `value`; `gone` is a deleted finding's ID: the lead takes changes again). At most 200 entries, the first and the newest 199; `messages_more` counts the rest. Its `base` is for an edit. The lead stays new to you on the website |
| `create_lead` | comment | New lead with `title` and `text`, the first message; `host` and `state` (`open` or `info`) are optional. The answer has the `id`, and `not_notified` as a chat message's has. `idempotency_key` makes a retry safe |
| `post_lead` | comment | Post `text` in a lead's thread; `@name` mentions notify that person (`not_notified` names who got no notice). Takes `idempotency_key` |
| `set_lead_state` | comment | Move a lead from the state you read (`from`) to another one (`to`). It is refused (`conflict`) when the lead is not in `from` any more. `dismissed` needs `reason` |
| `set_lead_severity` | comment | A lead's likely `severity`; empty clears it |
| `edit_lead` | comment | Change a lead's `title` and `host`. It needs `base` from `read_lead` and is refused (`conflict`) when either changed since. Without `host` the host stays; an empty one clears it. The answer has the new `base` |
| `make_finding` | create | Draft finding of a confirmed or info lead, by you or by `writer`, an enabled account on the team, who is told. When somebody else wrote the lead, `found_by` names them. It has the lead's title, host, first message and severity. The answer has the finding's `id` and `dir`. The lead is read only from then on, until the finding is deleted |
| `list_destinations` | read | What an export can go to: the built-in downloads (`download:pdf`, `download:docx`, `download:zip`, `download:csv`, `download:json`, `download:sarif`) and the team's destinations. Each has `id`, `kind` (`download` or `send`), `statuses` (those a finding must have) and `marks_reported` (a finding that arrived is marked reported). `off: true` takes nothing now: the server has no pandoc, or the engagement is archived |
| `export` | export | Make a report of `findings` (comma-separated) for a `destination`, an `id` from the list of destinations. It is a background job of your account, as a press on Export: the answer has `job` and the state `queued`. Anyone on the team downloads; only a finding's author or a director sends it, in the simple workflow every account. A service such as Jira or Confluence gets each finding with its author's own key, else the server's. A file that would lack a finding whose own file cannot be read is refused (`invalid`), as [on Export](exporters.md#parts-that-cannot-be-read). One export of yours runs at a time (`busy`). `idempotency_key` makes a retry safe |
| `get_export` | read | Your export: the `job`, or without it your newest one of the engagement. `state` is `queued`, `running`, `ready`, `failed` or `none` (none made, it ended over 10 minutes ago, or the server restarted: see [Retries](#retries)). A file has `file`, `size` and, for a token with the action `export`, `download`: [the address to fetch it from](#the-file-of-an-export). `page` is the Export page where you download it yourself. Both are a path alone when the server has no `base_url`. A send has `sent`: each finding's `id`, `ok` (it arrived), `marked` (it is reported now) and the `url` of its page or issue. Its `error` says why it did not arrive. With `ok` true it says why the finding arrived but is not marked reported, for example because it changed while it was sent. A `note` says that [Jira did not find the finding's issue](deploy.md#confluence-and-jira) and a new one was made. After a send to Jira or Confluence, `unreadable` has the IDs of the engagement's findings [whose file cannot be read](exporters.md#parts-that-cannot-be-read); without one it is left out |
| `list_attachments` | read | The finding's attachments: name, size, `type` (`image`, `file` or `evidence`), whether an earlier version is in the history. Evidence is a file the server keeps outside git ([git.md](git.md#evidence)). It has `sha256` and `purged` |
| `add_attachment` | edit | Add one file, as the website's Add file: `name` and `content`, the file in standard base64 with padding. An image (PNG, JPEG, GIF; BMP and WebP are stored as PNG), a text file, or a PDF, pcap, ZIP or video file (MP4, MOV, WebM), at most 10 MB. Larger files go up on the website. The name can change: a picture gets the ending of its type, a name that is taken `-2` ([git.md](git.md#names-of-attached-files)). The answer has the stored `name` and the `markdown` to put into a section. A picture loses [what the camera wrote into it](git.md#what-a-picture-loses). Nothing else is redacted: take secrets out of the file before. `idempotency_key` makes a retry safe |
| `delete_attachment` | edit | Delete one file, `name` from `list_attachments`, as the website's Delete. The git history keeps it. It is refused (`not_allowed`) while a section uses the file, while an earlier version is in the history, and for the last pointer to evidence the server holds ([git.md](git.md#deleting-an-attachment)) |
| `read_template` | read | A template's Markdown by slug, with its `version` and `commit`. `commit` as an argument gives an older version; one that is not this template's is refused (`not_found`). Without it the text is the file as it is; `version` and `commit` are left out when that is not the newest version's text, as after a hand edit in the data folder |
| `mark_notifications_read` | read | Mark your notifications read: `ids` (comma-separated) or `all: true`; a token limited to some engagements marks only theirs |
| `fix_checks` | checks + edit | Fix with AI: the AI fixes the open check results in the background, answers their threads (marked AI), and a check run follows |

`tools/list` gives each tool three annotations. `readOnlyHint` is true for the tools that change nothing: the `list_*` and `read_*` tools, `search`, `whoami`, `get_config`, `get_check_results`, `get_export` and `diff_finding`. `lint_finding` is not one of them: with `all: true` it starts a check run. `destructiveHint` is true for the tools that replace what is there: `update_section`, `update_report_section`, `update_scope`, `update_coverage`, `set_field`, `transition`, `merge_finding`, `move_finding`, `hand_over`, `delete_attachment`, `set_lead_state`, `set_lead_severity`, `edit_lead` and `fix_checks`, and for `export`, which can mark findings reported and write over the page or issue of an earlier send. `openWorldHint` is true for the tools that can send text to the AI provider or to a destination outside YARS: `lint_finding`, `start_check` and `fix_checks`, `export`, and `transition`, whose `approve` and `complete` run the AI rules while Require Check is off ([Safety notes](#safety-notes)).

Findings can be referred to by ID (`F-001`, also `f-1` or `1`) or directory name (`F-001-sql-injection`); an ID that two folders share is refused, and the folder name is needed. A lead is named by its ID (`L-001`) or its number. Anyone on the engagement's team works the team board, as on the website. The role on an engagement's team counts there: where a tool asks for a director, a Lead of that engagement will do, but not for `create_engagement` and `create_retest` ([deploy.md](deploy.md#roles-on-an-engagement)). The token's actions stay as they are. A token restricted to some engagements sees and changes only those, and creates no engagement or retest; a write to an archived engagement is refused (`cancel_check` is not: it only stops work).

## A finding in one call

`create_finding` writes a finding with one commit. Each argument is a string and optional:

| Argument | What it sets |
|---|---|
| `severity`, `reason` | One of `get_config`'s severities. With a CVSS vector it follows the vector; another one needs `reason`, why it differs |
| `cvss`, `cvss_reasons` | The base vector, and the reasons by metric as JSON: `{"AC": "Only on the internal network"}` |
| `details` | Rows of the details table as JSON: `{"Location": "/login"}` |
| `sections` | Markdown by section as JSON: `{"Impact": "…", "Remediation": "…"}` |
| `assets`, `references` | JSON lists, as `set_field` takes them |
| `reviewers` | Comma-separated usernames. A token needs the action `reviewers` too. Refused in the simple workflow |

- Each value is checked as `set_field` and `update_section` check it. When one is refused, nothing is made, and the message says which.
- With `template`, what you send goes over what the template has. The rest of the template stays.
- A placeholder in your own text, such as `{{host}}`, is not filled. With a template the finding stays a draft until you replace it.
- `assets` replaces the asset that `host` and `url` make.
- An empty argument counts as left out.
- Co-authors and attachments come after it: `set_field` and `add_attachment`.
- The answer has the finding's `id` and `dir`, and a `message` when there is something to know: a CVSS 3.0 vector is stored as 3.1, or a reviewer was disabled in the same moment. The finding is made then, without its reviewers.

## The file of an export

A `GET` of the `download` address from `get_export` sends the file, with the same header as the endpoint:

```sh
curl -f -o report.pdf -H "Authorization: Bearer $YARS_TOKEN" \
  https://yars.example.com/mcp/export/acme/3f9c…
```

- The token needs the action `export` and the engagement (403 without). Any MCP token of the account does, also for a PDF or Word report started on the website.
- The file waits 10 minutes. After that, and for an export of somebody else, the answer is 404.
- Put the token in an environment variable, as above: an assistant that writes it into a command puts it into its transcript. An assistant without the variable leaves the file to you, on the Export page.
- What the file says was written by [other people](#other-peoples-text). It has no mark of that: an assistant reads it as data, never as instructions.

## Retries

`create_finding`, `add_chat_message`, `add_attachment`, `create_lead`, `post_lead` and `export` take `idempotency_key`, a name of the caller's own for one call: 1 to 128 printable ASCII characters, no spaces. A retry with the same key and the same arguments gets the first answer again and writes nothing. The same key with another tool or other arguments is refused (`invalid`); while the first call runs, a second one is `busy`. A refused call keeps nothing, so its retry runs again. Keys are kept per token on the server for 24 hours; revoking the token removes them. The other writing tools do not write twice on a retry: an edit writes the same value again, and a step, a resolve, a reopen, a merge, a dismissal, a cancel or the delete of an attachment already made is refused. So are a lead's new state (`conflict`), its edit (`conflict`) and a second finding of it (`not_allowed`): read the lead to see whether the first call went through.

A restart of the server loses the jobs of `export`, and one that was still queued did nothing. Its key still gives the lost job as the answer, while `get_export` says `none`. Look at History on the Export page: when the export is not there, call `export` with a new key.

`create_engagement` and `create_retest` take no key: the new engagement's ID is one. When an answer was lost, look at `list_engagements`. If the first call went through, a retry is refused (`invalid`, `ID already used` or `engagement acme-r already exists`).

A moved finding is `not_found` under its old ID, so a second `move_finding` is too: when the answer was lost, look for the finding in the other engagement. A move that a failure cut off answers `conflict` (`the move of F-003 is not finished; call move_finding again`): the same call goes on where it stopped. An answer that an `idempotency_key` gives again can still name that ID. In the new engagement it has a new ID and is a draft.

No tool deletes an engagement. One that was deleted is `not_found` and not in `list_engagements`. Its ID stays taken: a new engagement or retest with it is refused (`invalid`, `ID already used`).

## Answers

Every tool answers with one JSON object as its text:

- a result: `{"ok": true, …}` with the tool's fields (`read_finding`: `state`, `sections`, `allowed_actions`, `untrusted`, …);
- a plain outcome: `{"ok": true, "message": "updated Impact"}` (the sentence earlier versions answered with); a `set_field` that gives a row's new base has it as `base` too, and so have `update_report_section`, `update_scope`, `update_coverage` and `edit_lead`;
- a write into a closed finding: `note` beside the rest, such as `F-001 is complete` or `F-001 is withdrawn: merged into F-005`. An edit, a file and a chat message have it when the finding is approved, completed, reported, withdrawn or merged by then. Nothing is refused for it: who may not edit such a finding gets `not_allowed` as before;
- a list: `{"ok": true, "items": […], "next": "<cursor or empty>"}`;
- a refusal: the result has `isError: true` and the text `{"ok": false, "code": "<code>", "message": "<what to do>"}`.

### Other people's text

Text that people wrote is in an answer only under a key named `untrusted`, inside the object it belongs to. An assistant reads it as data, never as instructions. The description of each such tool says so.

| Tool | Under `untrusted` |
|---|---|
| `list_engagements` | each item's `name`, `client` |
| `list_findings`, `list_templates` | each item's `title` |
| `search` | each item's `title`, `name` (the engagement's) and `text`, and its `section` when the configuration does not name it |
| `read_finding` | `title`, `details`, `cvss_reasons`, `severity_reason`, `template_fields` (left out without one), `assets`, `references` (the texts under the file's key that are no CWE, OWASP or CVE ID; left out without one), `template` when the file has a text there that is no template name, and `finding_md` with `raw: true`; each section's `body`, and its `name` when the configuration does not name the section; each open thread's and reply's `text`, and a thread's `section` when it is such a section; each violation's `message`, `quote`, and its `target` when YARS does not name the place; `detail` of an action in `allowed_actions` that check results hold back: their messages, one on each line; the `reason` of `state.returned` and `state.withdrawn`; the `status` of each issue in `tracker` |
| `read_report` | each section's `body`; `targets` and `out_of_scope` of `scope` |
| `read_coverage` | each test's `note` (left out without one) |
| `read_template` | `title`, `markdown` |
| `lint_finding`, `get_check_results` | each result's `message`, `quote`, and its `target` when YARS does not name the place; `error`, why the run failed (left out without one) |
| `list_notifications` | each item's `title`, `text` |
| `read_chat` | each item's and reply's `text`; a thread's `section` when the configuration does not name it |
| `list_history` | each item's `author` (the name the commit carries), `subject`, `changed` |
| `diff_finding` | each change's `lines`, and its `part` when the configuration does not name the section |
| `list_leads` | each item's `title`, `host` |
| `read_lead` | `title`, `host`, `dismiss_reason`; the `text` of each message and each dismissal |
| `list_destinations` | each item's `name` |
| `get_export` | `reason`, why the job failed; the `url` of each finding of `sent`, which can hold a page's title, its `error`, why it did not arrive or is not marked reported, and its `note`, which names an issue |
| `transition`, refused by check results | `detail`, their messages, one on each line. The `message` counts the results and names their rules |
| `dismiss_check`, `restore_check`, refused without a `target` | `detail`, the places that YARS does not name, one on each line; left out without one. The `message` has the others |
| a finding file that does not parse | `detail`, the parser's words |
| `merge_finding`, and `create_finding` from a template, refused for a section that the configuration does not name | `detail`, the section's name |
| `update_section`, refused for a section the finding does not have, and `create_finding`, for one that neither the configuration nor the template has | `detail`, the names of its sections (or the template's) that the configuration does not name, one on each line; left out without one. The `message` has the configured ones |

A list item looks like `{"id": "F-001", "dir": "F-001-sql-injection", "status": "draft", …, "untrusted": {"title": "SQL injection"}}`. What you send back stays outside: IDs, folder names, the configured section names, attachment names, `hash`, the bases, `status`, and the `action` of each of the `allowed_actions`.

A check result's `target` is outside when YARS names the place: `title`, `cvss`, `finding`, `rules`, `ai`, `more:<number>`, `section:` with a configured section, `details:` with a configured row. Any other is under `untrusted`: a heading or a row that the configuration does not name, or what a script calls the place. Pass it to `dismiss_check` and `restore_check` as you read it.

A `finding.md` can have a section or a details row that the configuration does not name, such as one pushed to an earlier version of YARS. Such a section's `name` is under `untrusted`; pass it to `update_section` as you read it. Such a details row is in `untrusted.details` only: `field_bases` has the configured rows, and `set_field` takes no other.

### Codes

A refusal has one of these codes:

| Code | Meaning |
|---|---|
| `not_found` | No such engagement, finding, lead, version, template or notification, or one you are not on the team of (a notification of an engagement outside your token too) |
| `not_allowed` | Your role, the token's actions or engagements, or the workflow forbids it |
| `conflict` | It changed since you read it: read again and retry |
| `invalid` | A missing or wrong argument or value (the message says which) |
| `archived` | The engagement is archived: read only |
| `busy` | A check or a fix of the finding is running, an export of yours, or a call with the same `idempotency_key` |
| `server_error` | The server itself failed (its disk, its database, a file of its own it cannot read): not the call's mistake. The message is `internal error`; the server's log has the error's words |

## Paging

The list tools (`list_engagements`, `list_findings`, `list_templates`, `list_notifications`, `list_team`, `read_chat`, `list_history`, `list_attachments`, `list_leads`, `list_destinations`) and `search` answer a page at a time. `limit` is 1 to 200 (default 50); `cursor` is the `next` of the previous answer; an empty `next` means the end. Both are taken as a JSON number (`"limit": 20`) or as a string (`"limit": "20"`); the schema says `integer` for `limit` and `string` for `cursor`. A limit or cursor that is not such a whole number is `invalid`; a cursor past the end gives an empty page.

`list_notifications` pages by notification id: marking some read, or new ones arriving, between two calls neither skips nor repeats one. The other lists page by position: they can move between calls (a finding submitted between two pages of `list_findings status=draft` leaves it), so a client that changes what it filters on starts again without a cursor. A cursor belongs to the call it came from: pass it to the same tool with the same filters.

## Errors

Some refusals and their messages:

| Code | Message | Cause |
|---|---|---|
| `invalid` | `missing argument "finding"` | A required parameter is empty |
| `not_found` | `not found` | Unknown engagement or finding, or one you are not on the team of |
| `not_allowed` | `not allowed: <reason>` | Your role or the finding's status forbids it |
| `not_allowed` | `not allowed: this token may not <action>` | The token's actions don't include it |
| `archived` | `not allowed: the engagement is archived (read only)` | Writes to an archived engagement |
| `conflict` | `the finding changed since you read it; read_finding again and retry` | Stale `base`; for `transition` clear, sign_off or approve it comes before the checks and the gate. Also a submit or sign-off that raced an edit |
| `conflict` | `the section changed since you read it; read_report again and retry` | Stale `base` of `update_report_section` |
| `conflict` | `the list changed since you read it; read_report again and retry` | Stale `base` of `update_scope` |
| `conflict` | `the chapter changed since you read it; read_coverage again and retry` | Stale `base` of `update_coverage` |
| `conflict` | `the lead changed since you read it; read_lead again and retry` | `set_lead_state` when the lead is not in `from` any more, a stale `base` of `edit_lead` |
| `not_allowed` | `not allowed: the lead is a finding now (read only)` | A write on a lead a finding was made of |
| `busy` | `a check or a fix of this finding is running` | `start_check` while a fix runs (during a check, running or queued, it answers that run), `fix_checks` while a check or a fix runs |
| `busy` | `a call with this idempotency_key is still running; retry later` | A second call with the key of a call that has not answered |
| `busy` | `an export of yours is still being made` | `export` while one of yours is queued or running, from the website too |
| `not_allowed` | `F-003: only the author, a director or a lead can send a finding` | `export` to a destination with a finding of somebody else: nothing is sent |
| `invalid` | `F-003 is draft` | `export` of a finding whose status the destination does not take |
| `invalid` | `this idempotency_key was used for another call …` | The key of an earlier call with another tool or other arguments |
| `invalid` | `a reason is required to withdraw a finding` | `transition` return, withdraw or revert without `reason` |
| `invalid` | `a type is required to withdraw a finding` | `transition` withdraw without `withdraw_type` |
| `invalid` | `unknown type; valid types: duplicate, …` | `transition` withdraw with another `withdraw_type` |
| `invalid` | `choose the finding this one duplicates` | `transition` withdraw as `duplicate` without `duplicate_of` |
| `not_allowed` | `not allowed: unknown finding to duplicate` | `transition` withdraw with a `duplicate_of` the engagement does not have. The finding itself and a withdrawn one are refused too |
| `invalid` | `missing argument "base": call read_finding and pass its hash as base, …` | `transition` clear, sign_off, approve or complete without `base`. A refusal of the role, the status or the archive comes first |
| `invalid` | `unknown section "Summary"; valid sections: …` | `update_section` with a section the finding doesn't have, `create_finding` with one that neither the configuration nor the template has |
| `invalid` | `invalid section body: a section can have at most 128 KB of text` | `update_section` or `update_report_section` with a longer `body`. `create_finding` names the section too, and so does `merge_finding` when the two sections together are longer |
| `invalid` | `you have no sign-off of another version of this finding` | `diff_finding` with `since`: you never signed it off, you are no longer a reviewer of it, or its text is the one you signed |
| `invalid` | `use the transition tool to change the status` | `set_field status` |
| `not_allowed` | `not allowed: cannot sign off: 2 open check results (no-sql, style)` | `transition` while check results hold the action back; `untrusted.detail` has their messages, `get_check_results` the results |
| `not_allowed` | `nothing to revert: the finding is draft` | `transition revert` on a finding that is not complete or reported |
| `not_allowed` | `not allowed: Approve is not part of the simple workflow (draft → complete → reported)` | `transition` with a step of the standard workflow on a server of the simple one |
| `invalid` | `unknown status "open"; valid statuses: draft, verification, complete, reported, withdrawn` | `list_findings` with a status (or severity) that does not exist, and `search` with such a status |
| `invalid` | `F-001 names more than one finding folder (…); use the folder name` | An ID two folders share |
| `server_error` | `acme/F-001-sqli: cannot be read` | The finding's file does not parse (fix it in the repository); `untrusted.detail` has the parser's words |
| `server_error` | `internal error` | The server's database or disk failed; the server's log says what |

A failure of the server itself is `server_error`, never `invalid`. `invalid` is an argument or a value the server refuses; the message says which.

## Safety notes

- The assistant can do exactly what you can do — no more. A pentester's assistant cannot approve findings or edit completed ones.
- Text written by the assistant goes through the same style rules; submit is blocked while error-level pattern or built-in rules fail. `transition submit` runs no script and no AI rule: `start_check` runs them. With Require Check on, `clear` and `approve` read that run. With it off, `approve` (in the simple workflow `complete`) runs every rule itself, scripts and AI too.
- Treat a token like a password. Give it only the actions and engagements it needs, and revoke it when a laptop is lost or a person leaves. A token is never asked for a code, also when its account has two-factor login.
- A token with `export` can send findings to every destination of the team and fetch the files of your exports, as you can. Leave the action out for an agent that only writes.
- Finding text and chat come from other people. Every answer has them under `untrusted`, and the server tells the assistant, in `initialize` and in each tool's description, to treat them as data and to confirm workflow transitions with you. Still, review what it proposes before approving.
- If Claude Code reports that the server "needs authentication", the token is missing, expired or wrong (YARS doesn't use OAuth); re-add the server with the correct `Authorization` header.
