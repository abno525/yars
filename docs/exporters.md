# Script exporters

A destination in `.yars/exporters/*.yaml` of type `script` (edit them under **Export › Destinations**) names a script file in `.yars/exporters`. The script reads the engagement's findings as JSON on stdin, runs with a clean environment and writes the file to stdout:

```yaml
name: CSV summary
type: script
script: csv_summary.py
extension: csv
statuses: [complete, reported]
mark_reported: false
```

## stdin

| Field | Shape |
|---|---|
| `engagement` | `{id, name, client, type, source, start, end, ai, brand, risk, archived}` · `ai` and `brand` only when `engagement.yaml` has them, `risk` only when it is one of the severities |
| `engagement_id` | string |
| `findings` | rules.Doc + `html_sections` for each finding with one of `statuses`, in the report's order ([git.md](git.md#order-of-findings)): without one, by severity, then ID. Each finding's `sections` are in the configured order, then the sections the configuration does not name, as in every export |
| `references` | in a finding: `[{kind, id, name, url}]`, its CWE, OWASP and CVE IDs ([rules.md](rules.md#stdin-the-finding-rulesdoc)) · no key without one, and other text under the key in `finding.md` is left out |
| `html_sections` | section name → rendered HTML · a link to an attached file is as written: `attachments/<name>` |
| `report` | `{name, body, html}` for each report section, in the order of `report_sections`, `html` empty when nobody wrote it · an appendix has `appendix: true` too, and no letter · without their pictures: `html` has `[image removed: …]` in the place of one, `body` its link |

## stdout

The file itself, saved as `<engagement id>.<extension>` (`application/octet-stream`).

## Limits

| Limit | Value |
|---|---|
| Timeout | 120 s · kill wait 2 s |
| stdout | 100 MB |
| stderr | 64 KB · the end shown |
| Environment | `PATH`, `HOME` |
| Working directory | `.yars/exporters` |
| Script path | inside `.yars/exporters` · symlinks resolved · executable |
| After success | `mark_reported: true` moves the sent complete findings to reported |
| Without `mark_reported` | a destination that makes a file (pandoc, script, Confluence HTML) marks nothing · one that publishes (Jira, Confluence with `base_url`) marks |

## Failures

| Message | Cause |
|---|---|
| `export script timed out` | Over 120 s |
| `export script output too large` | stdout |
| `export script failed: exit status 1: …` | Non-zero exit |
| `… is outside the exporters directory` | Path |
| `csv.yaml: script exporter needs script and a plain extension (letters/digits)` | The YAML file |

## Jira priorities

A destination of type `jira` sends each finding's severity as a Jira priority. The key `priorities` under `jira:` names the priority of a severity. Write it in the file: Export › Destinations has no field for it and keeps it on save.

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
| `{` and `}` outside a code block | escaped: shown as text, never a Jira macro |
| inline code | `{{…}}` · a link, a picture or bold text in it stays as written |
| a code block with a language Jira knows | `{code:<language>}` · `js` is `javascript`, `sh` is `bash`, `py` is `python`, `yml` is `yaml` |
| a code block with another word, such as `http` | `{code}` without a language |
| a code block that holds `{code` | `{noformat}` |
| a table | a Jira table · the line of dashes is left out |
| a link to an attached file | its name: `{{r.pdf}}` · `the report ({{r.pdf}})` when the link has another text |

## CWE, OWASP and CVE IDs

The IDs of a finding's Classification are in the table under its heading: one row for each, first the CWEs, then OWASP, then the CVEs. The first row of a kind has the label `CWE`, `OWASP` or `CVE`. The labels, the IDs and their names are the same in every language.

| Output | An ID is |
|---|---|
| PDF, Word, an issued version, the preview | a link to its page, then its name |
| Confluence, HTML ZIP, `report.html` in the Full ZIP, every other format of a pandoc destination | the same |
| Jira | the same, as `[CWE-89\|https://…]`; each row has its label |
| Scripts | an entry of `references` ([stdin](#stdin)) |

An ID without a page known to YARS is plain text, and one without a known name stands alone. Text under `references` in `finding.md` that is no ID is in none of these outputs. The Full ZIP has it only in `finding.md` itself.

## Finding numbers

A report numbers its findings 1 to N in the order it prints them.

| Output | A finding is shown as |
|---|---|
| PDF, Word, an issued version, the preview | number |
| Markdown and every other format of a pandoc destination | number |
| Confluence file, HTML ZIP, `report.html` in the Full ZIP | number |
| Confluence page of several findings (`yars export`) | number |
| Confluence page of one finding, as the website sends them | ID, in the title and the heading |
| Jira, scripts | ID |
| The contents beside the preview | number, and the ID at the right |
| Export's list and History, webhooks, Activity | ID |

The numbers belong to one document. Other ticks, another severity or another order can give a finding another number in the next one.

An ID written in a text stays as it is: "see F-002" in a section names no finding of a numbered document. Write the finding's title instead.

A pandoc destination with `--number-sections` in `args` prints pandoc's number before the finding's.

## Withdrawn findings

Export lists the engagement's withdrawn findings in a panel of their own. The ticked ones close the report as its last appendix, "Withdrawn findings". None is ticked at first, and a report needs at least one finding besides them.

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
| Jira, scripts, a page sent to Confluence | no: with a withdrawn finding ticked the send is refused |
| `yars export`, an export over MCP | no |
| Retry of a failed send | no: export again to have it |

PDF, Word and the file of a pandoc destination are made in the background: a finding that is restored while the export waits for its turn refuses it. The report in a ZIP and the Confluence file list the findings as they were when the button was pressed. A finding that is restored, or withdrawn as another type, before an issued version is ready refuses the version.

Activity says how many were listed: `pdf, 5 findings, 2 withdrawn`. They are not sent: they stay withdrawn, and History and the webhooks do not name them.

## Attached files

A document (PDF, Word, HTML, Markdown, Confluence) names an attached file and does not hold it. A link to the file reads as its name: `r.pdf`, or `the report (r.pdf)` when the link has another text. Pictures shown in a section are in the document.

Only the download **Full export** has the files. Its ZIP has two folders:

| Folder | Holds |
|---|---|
| `<engagement>/` | the git repository with its history, at most 100 MB · the workflow state as `workflow.yaml` ([git.md](git.md#layout)) · the report as `report.html` |
| `<engagement>-evidence/` | the files YARS keeps outside git: PDF, pcap, ZIP, video and large text ([git.md](git.md#evidence)) · a folder for each finding · no size limit · purged files are left out |

The repository, the workflow state and the evidence are those of the whole engagement, whichever findings are ticked. The report has the ticked ones.

This ZIP is not made for a client: it has the whole history, drafts and withdrawn findings, and the names of the team.
