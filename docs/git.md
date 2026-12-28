# Git

Everything YARS keeps as content is in git. Each engagement is a repository of its own, and you can [clone it](#cloning-and-pulling) to read it. The server takes no push: change a finding on the website or over [MCP](mcp.md).

The settings (`.yars/`) are in the main repository, which is the data folder on the server. Nobody clones it.

## Layout

```text
/srv/yars/                   the main repository
├── .gitmodules              the engagements
├── .yars/
│   ├── config.yaml
│   ├── rules/               *.yaml, scripts
│   ├── exporters/           *.yaml, scripts
│   ├── templates/           *.md
│   ├── brands/              *.yaml, *.png
│   └── languages/           *.yaml
└── engagements/
    └── demo/                /git/e/demo
        ├── engagement.yaml
        ├── workflow.yaml    archived engagements only
        ├── report/          *.md, order.yaml, scope.yaml, coverage.yaml
        │   └── attachments/ pictures of the report sections
        └── findings/
            └── F-005-sql-injection-in-report-export/
                ├── finding.md
                └── attachments/
```

Workflow state (status, reviewers, sign-offs, which finding a retest's copy came from), chat, check runs and notifications live in the server's database. Git has a copy of the workflow state only, and only of an archived engagement.

The result of a retest is in the copy's `finding.md`, as the key `retest_result`: `fixed`, `partially_fixed`, `not_fixed`, `risk_accepted` or `not_retested`. Without the key the copy has no result yet. A row of the copy's `assets` can have its own, with the same values, as the key `result`:

```yaml
retest_result: partially_fixed
assets:
    - host: app.example
      result: fixed
    - host: db.example
      result: not_fixed
```

Give every asset a result or none: Submit asks for that (Complete in the simple workflow).

A report has the results as **Retest by asset**, one line for each asset. A finding without them has its assets as **Affected assets** there ([exporters.md](exporters.md#affected-assets)). Retest by asset names an asset by its host and port, or by its URL when it has no host. Assets with the same host and port have their URL as well: `app.example (https://app.example/search): Fixed`.

A finding written by several people names the others in `co_authors`, up to 8 usernames:

```yaml
author: pen1
co_authors: [pen2, pen3]
```

A co-author edits the finding as the author does and cannot review it. The author, a director or a lead of the engagement chooses the co-authors, while the finding is in draft or verification.

`found_by` names who found it, when that is not the author alone. It is a list of up to 8 usernames too:

```yaml
author: pen2
found_by: [pen1]
```

It gives no rights: a finder can review the finding. The same people change it as `co_authors`. A new name is an enabled account, on the team or not. Somebody off the team gets no access and no notice.

**Hand over** in the workflow bar makes somebody else the author, in draft or verification. The old author goes into `found_by`.

A change of the author, `co_authors` or `found_by` voids the finding's sign-offs, as every edit does.

Archiving an engagement commits that copy, `workflow.yaml`. It names the workflow, and who archived the engagement and when. For each finding it has the ID, title, status and author, the co-authors (`co_authors`), who found it (`found_by`), who signed it off, and who approved it, withdrew it (as what type, and for a duplicate which finding it repeats) or dismissed a check result (with the rule's ID and level), and when. In a retest it also has the source engagement and finding folder, and the result. A finding that YARS cannot read is there with its folder's name only. The file holds no chat and no reasons. YARS does not read the file.

Reopening the engagement deletes the file with a commit; the history keeps it, and YARS cannot purge it there. An engagement archived before 1.1 has no file: reopen it and archive it again.

The key `references` of a finding or a template is a list of CWE, OWASP and CVE IDs, at most 50:

```yaml
references:
    - CWE-89
    - A03:2021
    - CVE-2024-3094
```

On the website it is the panel **Classification**. The OWASP IDs are those of the Top 10 of 2021 and of 2025 (`A01:2021`, `A10:2025`) and of the API Security Top 10 of 2023 (`API1:2023`). A report has each ID in a row of the finding's table ([exporters.md](exporters.md#cwe-owasp-and-cve-ids)). A file that already had something else under this name still opens, and its other parts can be changed.

A sign-off covers a finding's text and its attachments. An edit of either while the finding is in verification drops its sign-offs.

### Brands

A brand is how the PDF and Word reports of a firm look. It is the file `.yars/brands/<id>.yaml`, with the logo `<id>.png` beside it when there is one. Edit brands under **Export › Brands**:

```yaml
name: ACME Security
cover: "#102A43"
accent: "#F2C230"
classification: ACME RESTRICTED
```

| Key | Value |
|---|---|
| `name` | The firm's name, on the cover where there is no logo: one line, 1–60 characters |
| `cover` | The colour of the cover and the headings: six hex digits in quotes. Without the quotes YAML takes `#102A43` for a comment |
| `accent` | The second colour, for lines and marks: written the same way |
| `classification` | Printed on the cover and at the top of each page: one line, at most 40 characters. Leave it out to print none |
| `language` | The language of the report's fixed words, a code such as `de` or `pt-br` ([Languages](#languages)). Leave it out for English |
| `date_format` | How the report prints a date: `YYYY-MM-DD`, `DD.MM.YYYY`, `DD/MM/YYYY` or `MM/DD/YYYY`. Leave it out for `YYYY-MM-DD` |
| `page_per_finding` | `false`: the findings follow each other. Leave it out, and each finding starts a new page |

The logo is a PNG of at most 1 MB and 4096 pixels on a side. Text takes another colour where the brand's would be hard to read.

An engagement picks its brand on its **Settings** tab. It is the key `brand` in its `engagement.yaml`:

| `engagement.yaml` | Its report has |
|---|---|
| `brand: acme` | The brand `acme`. When that one or its language is missing or broken, every report is refused: the preview, the downloads, Confluence and the destinations that use pandoc. Jira, script and data destinations and the Data downloads still go out |
| no `brand` key | The brand `default`, or YARS's own cover when there is none |

### Languages

A report has fixed words of its own, such as `Executive summary` or `Severity`. They are English. YARS comes with no other language. To add one as a director (in the simple workflow, with every account):

1. Under **Export › Brands**, download `en.yaml` in the panel Languages. It has every word.
2. Translate the texts and name the file for the language, such as `de.yaml`.
3. Upload it, and pick the language in a brand.

An upload takes the place of the file the language has. A language that a brand is in cannot be deleted. The file is `.yars/languages/<code>.yaml`:

```yaml
chapter.summary: Zusammenfassung
chapter.findings: Befunde
```

- The code is two or three small letters, and a part after a `-` when it needs one: `de`, `pt-br`. `en` is built in.
- Each text is one line of at most 80 characters. A severity has at most 12, since its tag is small. The words of a version (`issue.…`) have at most 20, since they are at the top of each page. Put a text that has `: ` or ` #` in it, or starts with a sign, in quotes.
- A word the file does not have is printed in English. **Export › Brands** says how many are missing, and `yars check` names them.
- What the team writes is printed as it is written: the findings, the names of the sections and the details, and a severity you added.
- The names of the tests in the chapter Test coverage are the guide's, in English.
- The website and Jira, script and data destinations stay in English.

| Key | English |
|---|---|
| `cover.pentest` | Penetration test report |
| `cover.retest` | Retest report |
| `cover.version` | version |
| `cover.testing` | Testing |
| `cover.date` | Date |
| `cover.testers` | Testers |
| `cover.client` | Client |
| `cover.risk` | Overall risk |
| `issue.head` | VERSION |
| `issue.draft` | draft |
| `issue.final` | final |
| `chapter.contents` | Contents |
| `chapter.control` | Document control |
| `chapter.summary` | Executive summary |
| `chapter.scope` | Scope and overview |
| `chapter.findings` | Findings |
| `chapter.appendix` | Appendix |
| `control.version` | Version |
| `control.status` | Status |
| `control.date` | Date |
| `control.author` | Author |
| `control.change` | Change |
| `scope.targets` | Targets |
| `scope.out` | Out of scope |
| `scope.target` | Target |
| `scope.note` | Note |
| `fact.engagement` | Engagement |
| `fact.client` | Client |
| `fact.type` | Type |
| `fact.testing` | Testing |
| `fact.findings` | Findings |
| `type.pentest` | pentest |
| `type.retest` | retest |
| `overview.number` | No. |
| `overview.finding` | Finding |
| `overview.severity` | Severity |
| `overview.result` | Result |
| `overview.new` | New |
| `finding.severity` | Severity |
| `finding.rating` | CVSS rating |
| `finding.retest` | Retest result |
| `finding.retestassets` | Retest by asset |
| `finding.assets` | Affected assets |
| `finding.none` | No findings. |
| `retest.fixed` | Fixed |
| `retest.partiallyfixed` | Partially fixed |
| `retest.notfixed` | Not fixed |
| `retest.riskaccepted` | Risk accepted |
| `retest.notretested` | Not retested |
| `cvss.explanation` | CVSS explanation |
| `cvss.metric` | Metric |
| `cvss.value` | Value |
| `cvss.why` | Explanation |
| `cvss.<metric>` | `cvss.av`: Attack Vector |
| `cvss.<metric>.<value>` | `cvss.av.n`: Network |
| `severity.critical` | critical |
| `severity.high` | high |
| `severity.medium` | medium |
| `severity.low` | low |
| `severity.info` | info |
| `chapter.coverage` | Test coverage |
| `coverage.chapter` | Chapter |
| `coverage.tests` | Tests |
| `coverage.tested` | Tested |
| `coverage.nottested` | Not tested |
| `coverage.notapplicable` | Not applicable |
| `coverage.id` | ID |
| `coverage.test` | Test |
| `coverage.state` | State |
| `coverage.findings` | Findings |
| `coverage.note` | Note |
| `chapter.withdrawn` | Withdrawn findings |
| `withdrawn.title` | Title |
| `withdrawn.type` | Type |
| `withdrawn.duplicateof` | Duplicate of |
| `withdrawn.duplicate` | Duplicate |
| `withdrawn.falsepositive` | False positive |
| `withdrawn.outofscope` | Out of scope |
| `withdrawn.riskaccepted` | Risk accepted |
| `withdrawn.notreproducible` | Not reproducible |
| `withdrawn.other` | Other |
| `picture.removed` | image removed |
| `page.findings` | findings |

The metrics and values of CVSS are the letters of the vector, in small letters: `AV:N` is `cvss.av` and `cvss.av.n`. Those of CVSS 3.1 and 4.0 are there; a metric both have is one key.

### Overall risk

A director or a lead of the engagement (in the simple workflow, every account) sets the overall risk of an engagement on its **Settings** tab. It is the key `risk` in its `engagement.yaml`. YARS does not work it out from the findings.

| `engagement.yaml` | Its report has |
|---|---|
| `risk: high` | `Overall risk` with that severity, on the cover and above the severity counts of the summary |
| no `risk` key, or a name that is not in `severities` | No overall risk |

### Testers

The cover of a report has a Testers line. A director or a lead of the engagement (in the simple workflow, every account) can type it on the engagement's **Settings** tab: the key `testers` in its `engagement.yaml`. Without the key YARS works it out, and the empty field in Settings shows it.

| Engagement | The cover names |
|---|---|
| `testers: Alice Example, Ben Smith` | That line |
| a pentest without the key | The pentesters on the team, and the authors who are pentesters or whose account was deleted |
| the same, when that is nobody | All authors |
| a pentest without the key in the simple workflow | Everyone on the team, and all authors |
| a retest without the key | All authors |

The authors are those of the engagement's findings that are not withdrawn, also of findings the report does not have. A co-author counts as an author, but on the server a name in `co_authors` that no account has or had is left out. The names are those of the accounts.

Without the key the cover also names everybody in the `found_by` of these findings, whatever their role. In a retest, the finders of the findings copied into it are left out: they tested its source.

Without the key [an MCP account](mcp.md#an-mcp-account) is never named: an assistant is no tester.

### Pictures of the report sections

The report sections share one folder of pictures, `report/attachments/`. A section shows one with `![text](attachments/x.png)`. Add a picture in a section's editor on the **Report** tab. It is a PNG, JPEG, GIF, WebP or BMP of at most 10 MB. The website stores a BMP or WebP as a PNG.

### Names of attached files

An added file can get another name than it had. The last three rows are for clones on Windows and macOS.

| Added | Stored as |
|---|---|
| `My shot (1).png`: other characters than `A` to `Z`, digits, `.`, `-` and `_` | `My-shot-1-.png` |
| `Снимок`: none of these characters | `file` |
| `.htaccess`: a `.`, `-` or `_` at the start | `htaccess` |
| `shot..png`: several dots in a row | `shot.png` |
| A name of more than 80 characters | It is cut to 80. An ending of up to 9 characters stays |
| `photo.jfif`: a picture without the ending of its type | `photo.jpg` |
| `Shot.png` beside `shot.png`: a name that is taken, in capitals or not | `Shot-2.png` |
| `aux.log`: a name that Windows keeps for a device | `file-aux.log` |
| `notes.`: a dot at the end | `notes` |

This holds for the pictures of the report sections too. A file that an earlier version stored keeps its name.

### What a picture loses

A camera or a program writes more into a picture than one sees. YARS takes it out when the picture goes up, for a finding and for the report sections:

| Goes | Stays |
|---|---|
| The place, the time, the author, the device and comments | The picture itself: it is not compressed again |
| The small preview, which can show a picture as it was before it was cropped | How the camera was held, so that a photo stands upright |
| What stands behind the end of the picture: the rest of a cropped screenshot, the video of a moving photo, the brighter version in an HDR photo | The colour profile, the pixels to the inch that the reports go by, and the animation |

The file is then not the one you have: its checksum is another. What a picture shows is not touched. Cover that in **Redact**.

A file that begins like a picture and has none in it stays as it is.

### Order of findings

The team sets the order of the findings in a report on the engagement's **Report** tab. It is the file `report/order.yaml` in the engagement's repository:

```yaml
findings:
  - F-003
  - F-001
```

The findings of the list come first, in that order. The others follow by severity, then by number. A finding that is not in the report is skipped. The order holds in the preview and in every download and destination that has several findings. The lists on the website and over MCP keep their own.

**Reset** on the Report tab deletes the file: without one, all go by severity. When YARS cannot read the file, the panel says why, and no file of several findings is made, nor a report issued ([exporters.md](exporters.md#parts-that-cannot-be-read)). `yars check` names such a file, and `yars export` stops at it.

A retest starts without an order. An issued report keeps the one it was issued with.

### Targets

The team lists what was tested, and what was not to be, on the engagement's **Report** tab (**Targets** and **Out of scope**) or over [MCP](mcp.md). It is the file `report/scope.yaml` in the engagement's repository:

```yaml
targets:
  - target: https://app.example
    note: the shop
  - target: 10.0.0.0/24
out_of_scope:
  - target: mail.example
    note: run by a third party
```

A target is any one line: a URL, a host, a range, the name of an app. The note may be left out. Each has at most 500 characters, and each list at most 500 rows.

Each list is a table in the report, after the report sections. An empty one prints nothing. The PDF, the Word report, the preview, the HTML downloads and the Confluence page of several findings have them, and a script destination gets them as `scope`.

Test accounts and passwords do not belong there: the file is in git, and every report prints it. The accounts go on the engagement's **Overview** tab (**Test accounts**), the passwords into the team's password manager.

No report prints the test accounts. One that must name them does so in the text of its Scope section.

When YARS cannot read the file, the Report tab says so, and no file that has the lists is made, nor a report issued ([exporters.md](exporters.md#parts-that-cannot-be-read)). `yars check` names such a file, and `yars export` stops at it. [Correct it on the server](#changing-a-file-on-the-server). New retest copies the file when **Targets** is ticked there; else a retest starts with empty lists.

The website cannot save a list that has a comment at the first column between its rows, or a file whose top keys do not each start a line at the first column. [Change such a file on the server](#changing-a-file-on-the-server).

### Test coverage

The team says which tests of the OWASP Web Security Testing Guide it did on the engagement's **Coverage** tab or over [MCP](mcp.md). YARS has the list of release 4.2 built in. It is the file `report/coverage.yaml` in the engagement's repository:

```yaml
wstg: "4.2"
tests:
  - test: WSTG-INPV-05
    state: tested
    note: search and login
    findings: [F-001, F-004]
  - test: WSTG-CONF-11
    state: not-applicable
```

| Key | Value |
|---|---|
| `wstg` | The release of the guide |
| `test` | The ID of a test, once in the file |
| `state` | `tested`, `not-tested` or `not-applicable` |
| `note` | One line of at most 500 characters. It may be left out |
| `findings` | At most 50 finding IDs. It may be left out. YARS does not check that they exist. `F-1` is F-001 too |

A test that nobody set has no row.

Once a test has a state, the report has the chapter Test coverage, after the findings and before the appendices. It names the guide and its licence, counts the states of each chapter of the guide, and lists the tests that have a state. One that nobody set is only in the count of its chapter's tests. The notes are printed: write nothing in one that the client must not read.

A finding is named by its number in the report. One that was merged has the number of the finding it was merged into. A finding that the report does not have, such as a draft, is left out.

The PDF, the Word report, the preview, the HTML downloads and the Confluence page of several findings have the chapter. A script destination and the JSON file get it as `coverage` ([exporters.md](exporters.md#stdin)). The CSV, the SARIF and Jira do not have it.

When a later YARS has another release, tests that it does not know stay in the file, and YARS shows them nowhere. A retest starts without the file.

On the tab a finding's ID links to its page, also when the finding was merged or moved since. The ID of a finding that is gone, or that you cannot open, is plain text. The file is not changed.

When YARS cannot read the file, the Coverage tab says so and has no **Edit**, and no file that has the chapter is made, nor a report issued ([exporters.md](exporters.md#parts-that-cannot-be-read)). `yars check` names such a file, and `yars export` stops at it. [Correct it on the server](#changing-a-file-on-the-server).

A save by YARS writes the list `tests` anew, without the comments in it. It cannot save a list that has a comment at the first column between its rows, or a file whose top keys do not each start a line at the first column. [Change such a file on the server](#changing-a-file-on-the-server).

## Cloning and pulling

```sh
git clone https://<server>/git/e/<id>
```

The line **Clone** on the engagement's page has the command with your server and engagement in it. `git pull` in the folder brings the changes since.

- **Who.** Everybody who can open the engagement on the website. Anybody else gets `no such engagement, or you are not on its team`. So does somebody who was taken off the team, and everybody once the engagement is deleted.
- **Sign in** with your YARS username and password, or with a Git token (Settings › Tokens) as the password. With [two-factor login](deploy.md#two-factor-login) on, only a token works: replace the password git has saved. The same holds where an admin requires it and the account has not set it up yet. A token restricted to some engagements clones only those.
- **One at a time.** There is no clone of all engagements. `/git/yars`, the address of earlier versions, answers `each engagement is cloned alone: /git/e/<id>`.
- **To read.** A push is refused: `YARS takes no pushes: make the change on the website or over MCP`.
- **Clear text.** A clone lies unencrypted on the pentester's machine. Encrypt that disk too ([deploy.md](deploy.md#disk-encryption)). YARS cannot take a clone back: when somebody leaves the team or the engagement is deleted, delete the folder on their machine.

After a purge (below) `git pull` stops, since the history is another one. Delete the folder and clone again.

## Changing a file on the server

Some changes have no page: a few keys of [config.md](config.md), such as `base_url`, a list the website cannot save, a finding that is to be deleted. An admin of the server makes them in the data folder.

1. Stop the service.
2. Change the file as the service account. A setting is in `.yars/`, an engagement's file in `engagements/<id>/`.
3. Run `yars check --data /srv/yars`. It says whether the settings, the engagement files and the findings read.
4. Commit the change in its repository, with your name on it. A change that is not committed is undone at the next start.
5. Start the service.

A setting is committed in the data folder itself:

```sh
sudo -u yars git -C /srv/yars -c user.name=alice -c user.email=alice@acme.example \
  commit -m "base_url" .yars/config.yaml
```

A finding is deleted in the engagement's repository, with its folder. Its number stays used, except that of a draft without a chat, a check or a lead: a new finding can get that one.

```sh
cd /srv/yars/engagements/demo
sudo -u yars git rm -r findings/F-005-sql-injection-in-report-export
sudo -u yars git -c user.name=alice -c user.email=alice@acme.example commit -m "F-005 deleted"
```

The history keeps what was deleted. [Purge](#purges-moves-and-evidence) the finding's attachments first when they must be gone from there too.

## Purges, moves and evidence

### Deleting an attachment

Whoever may edit a finding deletes its attachments: **Delete** in the panel Attachments on the finding page, or `delete_attachment` over [MCP](mcp.md). A picture of the report sections is deleted on the **Report** tab, by anyone on the team. Each is one commit, such as `F-005: delete old.png`. While the finding is in verification it drops the sign-offs, as every edit does.

Delete is off while the file has to stay, and says why:

| Delete says | Do this first |
|---|---|
| `The text uses old.png` | Take the picture or the link out of the section |
| `An earlier version of old.png is in the history` | Purge, by a director or a lead of the engagement: without the file no page could purge that version any more |
| `The server holds r.pdf` | Purge, by a director or a lead of the engagement. It is the last pointer to that [evidence](#evidence) |

The history and every clone keep the deleted file. When a file must be gone from there too, **Redact** it, **Purge** the original, then delete it.

### Purge and redaction

Purge from history, by a director or a lead of the engagement (an attachment's Purge on the finding page, a report picture's on the Report tab), rewrites the engagement's history: every commit from the first one that held an earlier version gets a new id, so existing clones must be cloned again, and the main repository's older commits point at engagement commits that no longer exist. Backups made before the purge still hold the original, and so do clones. So can the files of issued reports: the purge page names the versions with the finding, and for a report picture every version. When the same file is uploaded again later, the server holds those bytes again.

A purge that changed nothing says `Not purged: the original is still there`. One that rewrote the history and could not clean up after it says `Purged from history, but not finished`: the original can still be on the server's disk, and the file keeps its **Purge**. Press it again. A purge that a stop of the server cut off is finished the same way. Each is in Admin › Activity as `attachment.purge`, and so is the press that finishes one: its detail is `finished, no earlier version left`.

A redaction also reaches the retests made from the engagement, and their retests: each copy of the file that still holds an earlier version of it (the original, or one an earlier redaction did not reach) gets the redacted file, in a commit of its own there, as the redactor's change. A copy changed since is left as it is. So is a copy in an archived retest, one that only a director may edit there (complete or reported), and one in a retest the redactor is not on the team of. The redaction names the first two, and a copy it could not read or change, and counts the last. When it cannot read which retests there are, it says `the retests (not read)`: the redacted file is saved, and the copies may have the original.

To reach a copy that was left, open **Redact** on the masked file again, once the retest is open or as a director, and press **Save**. Without a new box or mask nothing changes in the finding. A file that was never redacted stays as it is everywhere.

The server notes a redaction before it commits it: with that note the page offers **Purge**. When it cannot make the note or the commit, the dialog says `Not redacted: the original is still there`, and the file is as it was. Press **Save** again, or ask the admin for the log line of that request.

A purge is per engagement: its page lists the retests whose files or history still hold the original, to purge there too, also a retest whose copy was deleted since. A lead sees only the number of the retests they are not on, such as `1 hidden`: a director purges there.

### Moved findings

A director, or a lead of both engagements, can move a finding to another engagement (**More › Move to** on its page, or `move_finding` over [MCP](mcp.md)). In the old engagement that is one commit, `F-003: moved to another engagement`, which deletes the finding's folder. Its number is used up. The old text and files stay in that engagement's history. Its [evidence](#evidence) goes along: the server deletes it for the old engagement, unless another finding there has the same file. In the new engagement it is one commit too, `F-007: moved here`, with a new number and none of the old history. Neither commit names the other engagement.

A finding cannot move while:

- it is a copy in a retest, or has one;
- a check or a fix of it runs;
- one of its files was redacted and the original is still in the history: purge it first;
- one of its files was purged from the history of the new engagement;
- AI is off in the old engagement and on in the new one;
- the new engagement is archived.

The text goes along as it is, also the names of the old client and the old engagement that a template put in. The Move page lists where they stand, as **Client name** and **Engagement name**: change them after the move. The values kept in `template_fields` are the new engagement's from then on, so a later version of the template is compared and filled with the right names. An engagement without a client has no name to give: `{{client}}` stays in that text until the finding moves to one that has a client.

### Evidence

PDF, pcap, ZIP and video files (MP4, MOV, WebM) are evidence, and so is a text file over 10 MB. The server keeps them outside git, in `.yars/evidence/<engagement>/`. Git has a pointer in their place, a small text file in the finding's `attachments/`:

```text
version https://git-lfs.github.com/spec/v1
oid sha256:1a2b…
size 48211034
```

The hash and the size name the file. A clone has the pointer, not the file: press **Download** on the finding page. The pointer has the form of Git LFS, but YARS is no LFS server, so `git lfs pull` gets nothing.

Add evidence on the website, or over MCP up to 10 MB ([mcp.md](mcp.md)).

**Purge from the server**, by a director or a lead of the engagement (the file's Purge on the finding page), deletes the bytes for every finding of the engagement that has the same file, under any name. Its page lists the file's names in this finding and the other findings. It makes no commit. The pointers stay, and the file can no longer be downloaded. Deleting a pointer does not delete the file, so the last one can go only after the purge. Backups made before the purge still hold the file. When the same file is uploaded again, its pointers work again.

A retest holds its own copy. A purge leaves the copies in other engagements; its page lists the retests that have one. The one exception is a copy that a move left behind, as YARS 1.3.0 and earlier did with each. The purge deletes the file in every engagement the finding was in before, however often it was moved and also when one in between is deleted. It does the same in an engagement whose finding was moved to one that is deleted: no page there could purge the file any more. A file that another finding there has stays. When one of these deletions fails, nothing is deleted here, and the page says so: press **Purge** again.
