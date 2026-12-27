# Exporters

How findings leave YARS: reports, data files, Jira, Confluence, and scripts of your own.

## Script destinations

A destination in `.yars/exporters/*.yaml` of type `script` (edit them under **Export › Destinations**) names a script file in `.yars/exporters`. The script reads the engagement's findings as JSON on stdin, runs with a clean environment and writes the file to stdout:

```yaml
name: CSV summary
type: script
script: csv_summary.py
extension: csv
statuses: [complete, reported]
mark_reported: false
```

**Upload script** in the editor of the destination puts the file there and makes it executable; Save takes both. The form takes 2 MB at most. A new file takes the place of the old one, which is deleted when no other destination names it, and so is the script of a destination you delete. A file of the same name as the destination's own replaces it, for every destination that names it. The name of another destination's file is refused: `sum.sh is used by: totals`. The script runs on the server as the account of the service, so only directors (in the simple workflow, every account) may upload one. **Upload template** does the same for the template of a pandoc destination.

### stdin

| Field | Shape |
|---|---|
| `engagement` | `{id, name, client, type, source, start, end, ai, brand, risk, testers, archived}` · `ai` and `brand` only when `engagement.yaml` has them, `risk` only when it is one of the severities · `testers` is the line of the report's cover ([git.md](git.md#testers)) |
| `engagement_id` | string |
| `findings` | rules.Doc + `assets`, `cvss_score` and `html_sections` for each finding with one of `statuses`, in the report's order ([git.md](git.md#order-of-findings)): without one, by severity, then ID. Each finding's `sections` are in the configured order, then the sections the configuration does not name, as in every export |
| `severity` | in a finding: the one the report shows · `severity_reason` only when it differs from the CVSS rating |
| `assets` | in a finding: `[{host, url, port, note, result}]`, each key only when it has a value · `result` only in a retest · `[]` without assets |
| `cvss_score` | in a finding: a number such as `7.4` · `null` without a CVSS vector |
| `references` | in a finding: `[{kind, id, name, url}]`, its CWE, OWASP and CVE IDs ([rules.md](rules.md#stdin-the-finding-rulesdoc)) · no key without one, and other text under the key in `finding.md` is left out |
| `html_sections` | section name → rendered HTML · raw HTML in the section is escaped text, without its comments · a link to an attached file is as written: `attachments/<name>` |
| `report` | `{name, body, html}` for each report section, in the order of `report_sections`, `html` empty when nobody wrote it · an appendix has `appendix: true` too, and no letter · without their pictures: `html` has `[image removed: …]` in the place of one, `body` its link |
| `scope` | `{targets, out_of_scope}`, each a list of `{target, note}`, `[]` when it is empty ([git.md](git.md#targets)) |
| `coverage` | `{wstg, tests}`: the release of the guide, and `{test, state, note, findings}` for each test with a state, in the guide's order ([git.md](git.md#test-coverage)) · `findings` has the IDs of those in this document, a merged one as the finding it was merged into, `[]` without any · `null` when no test has a state |

### stdout

The file itself, saved as `<engagement id>.<extension>` and sent with the type of that extension, such as `text/csv` (`application/octet-stream` for one YARS does not know).

### Limits

| Limit | Value |
|---|---|
| Timeout | 120 s · kill wait 2 s |
| stdout | 100 MB |
| A data file | 100 MB · [Data formats](#data-formats) |
| stderr | 64 KB · the end shown |
| Environment | `PATH`, `HOME` |
| Working directory | `.yars/exporters` |
| Script path | inside `.yars/exporters` · symlinks resolved · executable |
| Programs it starts | end with the script |
| After success | `mark_reported: true` moves the sent complete findings to reported |
| Without `mark_reported` | a destination that makes a file (pandoc, script, data, Confluence HTML) marks nothing · one that publishes (Jira, Confluence with `base_url`) marks |

### Failures

| Message | Cause |
|---|---|
| `export script timed out` | Over 120 s |
| `export script output too large` | stdout |
| `export script failed: exit status 1: …` | Non-zero exit |
| `… is outside the exporters directory` | Path |
| `csv.yaml: script exporter needs script and a plain extension (letters/digits)` | The YAML file |

## Data formats

YARS writes three files for other programs. They are downloads under **Export › Data**, and a destination of type `data` makes one. They need no script and no pandoc.

```yaml
name: SARIF
type: data
format: sarif
```

A `data` destination takes `format`, `statuses` and `mark_reported` only. The findings are in the report's order and keep their IDs.

| Format | File | Holds |
|---|---|---|
| `csv` | `<engagement id>.csv` | a line for each finding: `engagement`, `id`, `title`, `status`, `severity`, `cvss_score`, `cvss_vector`, `severity_reason`, `retest_result`, `assets`, `references`, then the rows of the details table (`details_rows`) |
| `json` | `<engagement id>.json` | what a script reads on [stdin](#stdin), and `"version": 1` |
| `sarif` | `<engagement id>.sarif` | SARIF 2.1.0: a rule and a result for each finding |

In the CSV:

- The text is UTF-8 with a byte order mark, and lines end in CRLF.
- Several assets or references are in one cell, with `; ` between them. An asset reads `host:port (url)`, and in a retest its own result follows: `host:port (url): fixed`.
- A line break in a value is a space.
- A value that starts with `=`, `+`, `-` or `@` gets a `'` before it, so a spreadsheet does not run it as a formula. So does one of these signs after a `;`.

| SARIF field | From |
|---|---|
| `ruleId`, `message` | the finding's ID and title |
| `level` | the severity: `error` for critical and high, `warning` for medium, `note` for low and info · `none` when `kind` is not `fail` |
| `kind` | `fail` · in a retest by the result: `pass` for fixed, `open` for not retested or no result, `fail` for the others |
| `suppressions` | one with the status `accepted` for a retest result Risk accepted |
| `locations` | one for each asset: its URL, and its `host:port` as a logical location · a URL that is no valid address, such as `https://<tenant>.example.com`, is a logical location too · in a retest an asset with the result Fixed is left out, unless the finding is fixed |
| `partialFingerprints` | `yars/v1`: `<engagement id>/<finding ID>`, the same in every export |
| the rule's `help` | the sections as Markdown |
| the rule's `security-severity` | the CVSS score · left out when the finding has another severity than the score's: one the team set, or one from before YARS read CVSS 4.0 |
| the rule's `severity`, `severity_reason`, `cvss` | the severity's name, the reason and the CVSS vector |
| the rule's `tags` | `security`, and the CWE, OWASP and CVE IDs · a CWE as `external/cwe/cwe-089` |
| `taxonomies` | the CWE and OWASP IDs in use, with name and page · the rules point at them in `relationships` |

| Message | Cause |
|---|---|
| `export timed out` | Over 120 s |
| `export file too large` | Over 100 MB |
| `x.yaml: unknown data format "xml" (csv, json or sarif)` | The YAML file |
| `x.yaml: data exporter takes format only` | The YAML file has a key of another type, such as `script` |

## Parts that cannot be read

A file is not made when a part of it is there and cannot be read: a report section, the order of the findings, the targets or the test coverage. The page says which, and the finding is not marked reported.

| What you make | What stops it |
|---|---|
| a report (PDF, Word, HTML, the ZIPs), the JSON, a script's file | any of the four · the order only with two or more findings |
| the CSV, the SARIF | the order, with two or more findings |
| an issued report, `yars export` | any of the four, and a team that cannot be read. A download names the authors as testers then |
| a send to Jira or Confluence from the website | nothing: it has none of them |

The preview opens and names what is missing. `yars check` finds a file of the engagement that does not load, and the service log has the reason ([deploy.md](deploy.md#logs)).

A finding whose `finding.md` cannot be read is on Export under the name of its folder, marked `Unreadable`. It cannot be ticked. When the file breaks while the server runs, the finding can keep its old row and its tick until the next commit in the engagement, a restart or **Rebuild index** under Admin › System › Operations. An export with it ticked is refused.

| What you make | With such a finding |
|---|---|
| a file or the preview, with every other finding ticked | refused: `F-002 cannot be read` |
| a file or the preview, with a finished finding left out too | made |
| an issued report | refused, whatever is ticked |
| a send to Jira or Confluence | the ticked findings are sent, and the result page names the one that cannot be read |
| `yars export` | without named findings it ends with an error and sends nothing · with named ones it exports those |
| an export over MCP | as on the website: the named findings are the ticked ones · after a send to Jira or Confluence `get_export` has the finding in `unreadable` |

Such a finding counts whatever its status is, also as a draft or a withdrawn one. When only one other finding is finished, there is none to leave out, and no file is made until this one is corrected. [Correct the file on the server](git.md#changing-a-file-on-the-server).

## Jira priorities

A destination of type `jira` sends each finding's severity as a Jira priority. The key `priorities` under `jira:` names the priority of a severity. Write it in the file: Export › Destinations has no field for it and keeps it on save. The address and the key are described in [deploy.md](deploy.md#confluence-and-jira).

```yaml
name: Jira
type: jira
jira:
  base_url: https://firm.atlassian.net
  project: PEN
  user_env: JIRA_USER
  token_env: JIRA_TOKEN
  priorities:
    critical: Blocker
    info: ""
```

| Severity | Priority sent |
|---|---|
| named in `priorities` | the name written · `""` sends none |
| not named | `critical` Highest · `high` High · `medium` Medium · `low` Low · `info` Lowest |
| any other severity, not named | none |

## Jira text

| In the finding | In the issue |
|---|---|
| text that is markup in Jira, such as `[~name]`, `{color}`, `!picture!`, `-word-` or a line that starts with `h1.` | escaped: shown as text, never a mention, macro, picture or heading |
| bold, italic and struck text, a rule | the same in Jira |
| inline code | `{{…}}` · escaped as text is, so it reads as written |
| a link to `http`, `https` or `mailto` | a link |
| any other link, but for one to an attached file | its text, and the address in brackets |
| a web address in the text | stays a link · one with a character of Jira's in it, such as `{` or `\|`, is written as a link that shows it unchanged |
| a code block with a language Jira knows | `{code:<language>}` · `js` is `javascript`, `sh` is `bash`, `py` is `python`, `yml` is `yaml` |
| a code block with another word, such as `http` | `{code}` without a language |
| a code block that holds `{code` | `{noformat}` |
| an indented code block | `{code}` without a language |
| a list, also one in another | a Jira list · `#*` is a bullet under a number · more than 20 lists deep the marks are text |
| a numbered list that does not begin at 1, or has an empty line, code, an HTML element or a second paragraph between its items | its numbers as text, such as `2. Send it` · Jira counts by itself and would begin at 1 again |
| a step without text, or one that begins with another list, as in `1. - Open` | the same · the number has a line of its own above that list |
| a bullet that begins with a numbered list, as in `- 1. Open` | the number as text, without the bullet |
| a line in a paragraph that begins with a number, such as `2021. Nobody` | text |
| a quotation, `> said` | as typed |
| a table | a Jira table · the line of dashes is left out |
| a code block's text | as written |
| raw HTML, such as `<tenant>` or `<br>` | its text, as written, as in the reports |
| an HTML comment | its text, as written · the reports leave it out, also one inside `<script>…</script>` or in an attribute of an element that starts a line: write it as code to keep it. One without its `-->` is text there too, and so is one with a blank line in it that stands behind text on its line or inside an element such as `<div>` |
| a link to an attached file | its name: `{{r.pdf}}` · `the report ({{r.pdf}})` when the link has another text · [with attachments on](#jira-attachments) a link to the file |
| a picture | `[image: <text>]` · [with attachments on](#jira-attachments) the picture |

## Jira attachments

With `attachments: true` under `jira:`, YARS uploads the pictures and the files that a finding's text uses to its issue.

```yaml
name: Jira
type: jira
jira:
  base_url: https://firm.atlassian.net
  project: PEN
  user_env: JIRA_USER
  token_env: JIRA_TOKEN
  attachments: true
```

In Export › Destinations it is the box Attachments. A new destination has it ticked. A file without the key sends no files.

| In the finding | In the issue |
|---|---|
| a picture, `![login](attachments/shot.png)` | `!F-001-shot.png!` and the file |
| a link to a file, `[log](attachments/log.txt)` | `[log\|^F-001-log.txt]` and the file |
| a BMP or WebP picture | sent as PNG, with `.png` at the end of its name |
| a link to a PDF, pcap, ZIP or video, or to a text over 10 MB | its name, without the file |
| a picture or a link in an HTML comment, in other raw HTML or in code | no file: only what the preview shows is sent |
| an attachment the text does not use | nothing |

| When | YARS |
|---|---|
| a file is as it was at the last send | does not send it again |
| a file changed | uploads it, then deletes its old copy in the issue |
| the text no longer uses a file | deletes it in the issue |
| someone added a file in Jira | never touches it |
| an upload or a deletion fails | shows the finding as failed, with the file's name · a file that is not uploaded keeps its old copy in the issue · does the other files all the same, unless Jira refuses the key or [asks for a pause](deploy.md#confluence-and-jira) · Retry does the rest |

The Jira account needs the permissions Create attachments and Delete own attachments in the project. A file that another account uploaded, such as with the server's key before an author had their own, takes Delete all attachments. When the account may not delete, delete the named file in Jira, then press Retry.

A moved finding gets a new issue with files of its own. The old issue keeps its files, and so does the issue of a finding that was merged into another or withdrawn.

## Jira status

YARS reads the status of the issues it made and shows it beside the issue's key: above the title of the finding, in the column Tracker of New retest, and over MCP in `read_finding` as `tracker`. It needs no setting. The key links to the issue. Of several issues the page shows the one sent to last. A status never changes a finding's workflow.

| When | Read with |
|---|---|
| after each send to Jira | the key of the send: the person's own, or the server's |
| every 15 minutes, at most 500 issues, one after the other | the server's key (`user_env`, `token_env`); without it this does not happen |
| once a day: an issue that is done or not found, and those of an archived engagement | the server's key |

The tag has the name the status has in Jira. Its colour comes from the key of the status's category in Jira's answer. The three keys were not confirmed on a real Jira:

| In Jira | Tag |
|---|---|
| To do (`new`) | plain |
| In progress (`indeterminate`) | yellow |
| Done (`done`) | green |
| a category YARS does not know | plain, never counted as done |
| Jira answers that there is no such issue (404) | `not found`, red |
| not read yet | none, only the issue's key |

- **Permission.** The account of the server's key must be allowed to see the issues (Browse projects). By Atlassian's documentation Jira answers 404 without it, as for a deleted issue: the tag says `not found`. The next send updates the issue when its key sees it, such as an author's own key. With one that does not, [it makes a new issue](deploy.md#confluence-and-jira). After a 403 the last status stays.
- **Limits of Jira.** When Jira answers that it had too many requests (429), YARS stops asking it and waits as long as the answer says, a day at most. Without a time it asks again 15 minutes later. One Jira is asked for 5 minutes at a time at most; the rest is first the next time.
- **Errors.** When a status cannot be read, the last one stays. The log says why ([deploy.md](deploy.md#logs)). A send asks no more after the first status it did not get.
- **Changed destinations.** The status of an issue is not read any more when its destination was removed or renamed (its file has another name), or has another address or project. The page goes on showing the last status, and nothing marks it as old. The next send to a destination replaces it on the page with the issue of that send.
- **Moved findings.** A moved finding starts without an issue. The status of the old issue is not read any more. The issue of a merged or withdrawn finding is read as before.

## Affected assets

The PDF, the Word report, the preview, the HTML downloads, Confluence and Jira list a finding's assets in the table under its heading, one row for each: `host:port (url)`. The first row has the label **Affected assets**. The note of an asset is not printed.

- In a retest where an asset has a result of its own, the rows are **Retest by asset** in place of Affected assets ([git.md](git.md#layout)).
- Jira takes 32,767 characters in a description. When the assets do not fit, the last row says how many are left out, such as `+120`.

## CWE, OWASP and CVE IDs

The IDs of a finding's Classification are in the table under its heading: one row for each, first the CWEs, then OWASP, then the CVEs. The first row of a kind has the label `CWE`, `OWASP` or `CVE`. The labels, the IDs and their names are the same in every language.

| Output | An ID is |
|---|---|
| PDF, Word, an issued version, the preview | a link to its page, then its name |
| Confluence, HTML ZIP, `report.html` in the Full ZIP, every other format of a pandoc destination | the same |
| Jira | the same, as `[CWE-89\|https://…]`; each row has its label |
| Scripts | an entry of `references` ([stdin](#stdin)) |

The names are those of MITRE's CWE list, in the version `NOTICE` gives, and of the OWASP Top 10 of 2021 and 2025. A CVE, an ID of the API Security Top 10 and a CWE that is not in that list, such as a category or a deprecated one, have a link and no name. Text under `references` in `finding.md` that is no ID is in none of these outputs. The Full ZIP has it only in `finding.md` itself.

## Finding numbers

A report numbers its findings 1 to N in the order it prints them.

| Output | A finding is shown as |
|---|---|
| PDF, Word, an issued version, the preview | number |
| Markdown and every other format of a pandoc destination | number |
| Confluence file, HTML ZIP, `report.html` in the Full ZIP | number |
| Confluence page of several findings (`yars export`) | number |
| Confluence page of one finding, as the website sends them | ID, in the title and the heading |
| Jira, scripts, data files | ID |
| The contents beside the preview | number, and the ID at the right |
| Export's list and History, webhooks, Activity | ID |

The numbers belong to one document. Other ticks, another severity or another order can give a finding another number in the next one.

An ID written in a text stays as it is: "see F-002" in a section names no finding of a numbered document. Write the finding's title instead.

A pandoc destination with `--number-sections` in `args` prints pandoc's number before the finding's.

## Which findings are ticked

Export opens with every complete and reported finding ticked. A download, the preview and an issued version have the ticked ones.

| Send to | With all ticked | With other ticks |
|---|---|---|
| Jira, a page sent to Confluence | those in the destination's `statuses` that you may send · the result lists each | a finding that does not fit refuses the send, by its ID |
| A file (pandoc, script, data, Confluence file) | a finding that does not fit refuses the send, by its ID | the same |

The author, a co-author, a director and a lead of the engagement may send a finding.

An engagement without a complete or reported finding has a report too: the preview, the downloads and Issue make it without one. When there is one and none is ticked, they answer `select at least one finding`. A send always needs one.

## Withdrawn findings

Export lists the engagement's withdrawn findings in a panel of their own. The ticked ones close the report as its last appendix, "Withdrawn findings". None is ticked at first.

| Column | Holds |
|---|---|
| Title | the finding's title |
| Type | Duplicate, False positive, Out of scope, Risk accepted, Not reproducible or Other · `—` when it was withdrawn before there were types |
| Duplicate of | the number of the other finding in this report · `—` when the report does not have it |

The reason, the ID and the text of a withdrawn finding are not in the report.

| Output | Appendix |
|---|---|
| PDF, Word, an issued version, the preview | yes |
| HTML ZIP, `report.html` in the Full ZIP | yes |
| The file of a pandoc destination, Confluence file | yes |
| Jira, scripts, data files, a page sent to Confluence | no: with a withdrawn finding ticked the export is refused |
| `yars export`, an export over MCP | no |
| Retry of a failed send | no: export again to have it |

PDF, Word and the file of a pandoc destination are made in the background: a finding that is restored while the export waits for its turn refuses it. The report in a ZIP and the Confluence file list the findings as they were when the button was pressed. A finding that is restored, or withdrawn as another type, before an issued version is ready refuses the version.

Activity says how many were listed: `pdf, 5 findings, 2 withdrawn`. They are not sent: they stay withdrawn, and History and the webhooks do not name them.

## Attached files

A document (PDF, Word, HTML, Markdown, Confluence) names an attached file and does not hold it. A link to the file reads as its name: `r.pdf`, or `the report (r.pdf)` when the link has another text. Pictures shown in a section are in the document, whatever their names: the content says what is a picture. A text called `x.png` is none and shows as `[image removed: …]`. A Jira destination can send files to the issue ([Jira attachments](#jira-attachments)).

Of the downloads, only **Full export** has the files. Its ZIP has two folders:

| Folder | Holds |
|---|---|
| `<engagement>/` | the git repository with its history, at most 100 MB · the workflow state as `workflow.yaml` ([git.md](git.md#layout)) · the report as `report.html` |
| `<engagement>-evidence/` | the files YARS keeps outside git: PDF, pcap, ZIP, video and large text ([git.md](git.md#evidence)) · a folder for each finding · no size limit · purged files are left out |

The repository, the workflow state and the evidence are those of the whole engagement, whichever findings are ticked. The report has the ticked ones.

This ZIP is not made for a client: it has the whole history, drafts and withdrawn findings, and the names of the team.
