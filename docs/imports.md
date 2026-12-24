# Imports

A file of Nessus, Burp Suite, Nmap or Nuclei, a SARIF file or a CSV file becomes findings in two steps. The tab **Scans** of an engagement lists the issues of the file with their hosts. **To drafts** makes one draft of each issue you tick.

Everyone on the engagement's team can import, make drafts and leads, and skip issues. In an archived engagement nobody can.

## Importing a file

Export the scan in Nessus as `.nessus`, or the issues in Burp Suite as XML. Run Nmap with `-oX` and Nuclei with `-jsonl`. Many code and image scanners write SARIF. For anything else, write a [CSV file](#csv). On **Scans**, choose the file and press **Import**. The line beside it says what came in: `42 issues, 42 new · 1,932 assets, 1,932 new`. YARS knows the scanner by the file's content, not by its name.

The server reads the file while it comes in. It does not keep the file.

The texts have no effect as Markdown or HTML on the page. A link that is no `http` or `https` address is left out.

## Nessus

| In the file | In YARS |
|---|---|
| A plugin found on some hosts | One issue, `Nessus` and the plugin's ID |
| The plugin's name | The title, at most 200 characters |
| Severity 4, 3, 2, 1, 0 | critical, high, medium, low, info; the highest when hosts differ |
| The CVSS 3 base score, else the CVSS 2 one | The score, shown on **Scans** only |
| The description, else the synopsis | Description |
| The solution (`n/a` counts as none) | Solution |
| The plugin's output on the first host that has one | Evidence, with that host and port above it |
| Links, CVE and CWE numbers | References, at most 50 |
| Each host and port | An affected asset; the host's IP address is its note when the host has a name |

Left out: open ports (plugin 0), compliance audits, and the scan's policy with its settings and credentials.

## Burp

| In the file | In YARS |
|---|---|
| Issues of one type | One issue, `Burp` and the type's number. The issues of extensions share one number: there each name is an issue |
| The name | The title, at most 200 characters |
| Severity High, Medium, Low, Information | high, medium, low, info; the highest when addresses differ. There is no critical, and no score |
| The issue background, else the detail | Description |
| The remediation background, else the detail | Solution |
| The first address that has a detail or a request | Evidence: the address, the detail, the first request and its response |
| References and CWE numbers | References, at most 50 |
| Each host and path | An affected asset with its URL; the host's IP address is its note |

Left out: issues marked as false positives, and issues without an `http` or `https` address.

Paragraphs, lists and code of Burp's texts are kept. Of bold and italic text only the words stay. Requests and responses are cut at 4,000 characters. A body that is no text is given by its size, such as `[1,204 bytes]`.

In the head of a request and a response, the values of `Cookie` and `Set-Cookie`, and what follows the scheme in `Authorization` and `Proxy-Authorization`, become `[REDACTED]`. The names stay. Other secrets are not masked: a token in an address, in a body, in another header such as `X-Api-Key`, or in the issue's detail. Read the evidence before you send a report.

## Nmap

The file is the XML that Nmap writes with `-oX`. Every open port is an info issue. After the import **Scans** shows all severities, since it leaves out info at first.

| In the file | In YARS |
|---|---|
| An open port with the same service on some hosts | One issue, `Nmap` with the port, the protocol and the service, such as `22/tcp ssh` |
| The port and the service | The title, such as `Open port 443/tcp (ssl/http)` |
| The product, the version and the extra info on the first host that has a product or a version | Evidence, such as `OpenSSH 8.9p1 (protocol 2.0)`, with that host and port above it |
| Each host | An affected asset with the port |

The host is the name you gave to Nmap, with its IP address as the note. A name that was scanned at several addresses is one host, and its note lists them, up to 2,000 characters. When you gave an address, the host is the address and the note is its name in DNS.

Left out: ports that are not open for sure, such as `open|filtered`, the output of scripts, the operating system, and the IP protocols of `-sO`.

Scan with `-sV` each time or never. Nmap can name a service differently with it, and the port is then another issue. The file of a scan that was stopped is broken and is refused.

## Nuclei

The file is JSON Lines: one object for each match, as Nuclei writes it with `-jsonl`. The list that `-json-export` writes is not read.

| In the file | In YARS |
|---|---|
| Matches of one template and matcher | One issue, `Nuclei` and the template's ID, with `:` and the matcher's name when it has one |
| The template's name | The title, with the matcher's name in brackets |
| The severity | The same; one that YARS does not know is info |
| The CVSS score | The score, shown on **Scans** only |
| The description | Description |
| The remediation | Solution |
| The first match that has a result, a request or a response | Evidence: the address, the extracted results, the request and the response |
| Links, CVE and CWE numbers | References, at most 50 |
| Each address or host that matched | An affected asset; the IP address is its note when the host has a name |

Left out: matches that Nuclei marks as failed.

Requests and responses are cut and masked as those of Burp are.

## SARIF

YARS reads SARIF 2.1.0, one tool in a file. On **Scans** the issues have the name of the tool.

| In the file | In YARS |
|---|---|
| The results of one rule | One issue, the tool's name and the rule's ID |
| The rule's short description, else its name, its ID or the first message | The title, at most 200 characters |
| The rule's `security-severity`, from 0 to 10 | The severity by the CVSS ranges, and the score |
| Without it the level error, warning, note, none | high, medium, low, info; the highest when results differ |
| The rule's full description, else its help, else the message | Description |
| The rule's help | Solution |
| The message of the first result | Evidence, with its place above it |
| The rule's help page, and the CWE, OWASP and CVE IDs in its tags | References, at most 50 |
| Each file | An affected asset with the file as its host and the lines as its note, such as `line 42` |
| Each web address | An affected asset with that URL |

Left out:

- results that passed or do not apply, and those that are gone since the scan before
- a result that names no rule and has no text of its own
- a place that has no address of its own, only its number in the file's list of `artifacts`; its issue comes in without it

The lines of code in the file are not copied: in the report of a secret scanner they are the secret. A message can still name one. A result that is suppressed in the tool comes in like the others.

The SARIF file that YARS itself writes on **Export** comes back as issues: title, severity, assets, references and the texts. An issue has the engagement and the finding as its ID, such as `acme/F-001`, so the files of two engagements stay apart. A finding of a retest that is fixed is left out.

## CSV

For a scanner YARS does not know, and for your own lists. The first row names the columns, in any order and letter case. A row is an issue on one asset; rows with the same `id` are one issue.

```csv
title,severity,host,port,description
Default password,critical,192.0.2.20,8443,The admin page takes admin and admin.
Old TLS version,medium,www.example.com,443,TLS 1.0 is on.
Old TLS version,medium,mail.example.com,993,
```

| Column | What it holds |
|---|---|
| `title` | The title, at most 200 characters. It is the one column a file must have |
| `severity` | critical, high, medium, low or info. Empty is info; the highest counts when rows differ |
| `host` | A host name, an IP address or a file |
| `port` | 1 to 65535, in a row with a host or a URL |
| `url` | An address with its scheme, such as `https://` |
| `id` | What tells the issue from others. Without it the title does, in any letter case |
| `description`, `solution` | Plain text |
| `references` | `http` and `https` links, and CVE, CWE and OWASP IDs such as `A03:2021`, with spaces between them. Nothing else can stand there. An issue has at most 50 |
| `evidence` | Shown as it is written, cut at 4,000 characters. Nothing in it is masked |

Commas or semicolons stand between the values, as a spreadsheet saves them. The file must be UTF-8. Of a text, the first row of the issue that has one counts.

A file with another column is refused with its name, such as `unknown column: owner`, and one with a bad value with its line, such as `line 12: unknown severity`. The CSV file that YARS writes on **Export** has other columns and is not read; take the SARIF file.

## Making drafts

**Scans** shows the new issues of severity low and up, the worst first. The filters show the others. A click on a row opens the issue beside the list.

Tick up to 50 issues and press **To drafts**. Each becomes a finding in draft, and you are its author:

| Of the issue | In the finding |
|---|---|
| Title and severity | Title and severity. There is no CVSS vector: set it yourself |
| Assets | Affected assets, all of them |
| Description | The section Description |
| Solution | Remediation, Recommendation, Recommendations or Solution |
| Evidence | Steps to Reproduce, Proof of Concept or Evidence |
| References | References |

With a [template](#a-template-for-an-issue) most of this comes from the template. The section is the first of these names that your engagement's sections have. When there is none, the text goes to the end of the first section, under a heading.

An issue that has a finding shows its ID and is under **Taken**. When the finding's folder is gone, the issue is new again. When the finding is merged into another one, the issue is that one's.

## A template for an issue

Open an issue and pick a [template](templates.md) beside **Template**. The tag at the end of the line is the severity the draft gets. **To drafts** then makes the finding from the template, as **New finding** does:

| Of the finding | From |
|---|---|
| Sections, CVSS, Classification, Details | The template |
| Severity | The template; the issue when the template has none |
| Title and affected assets | The issue |
| Evidence | The issue, after the template's text in the section named above |

The issue's description, solution and references are not copied.

The [placeholders](templates.md#placeholders) get the issue's title and the host and URL of its first asset. When the asset has only a URL, its host is taken from there. A title, host or URL that Markdown would show as something else is not put in: a title with a web address or a `|` in it, or one that starts like a list, such as `1. Login`. Its placeholder stays and holds Submit until you replace it. The URL itself, and a host that starts with `www.`, are put in and become links.

The pick is kept for the same issue of the same scanner, for everyone and in every engagement. Everyone on the team can change it; `—` takes it off. Findings that are there do not change. When the template is deleted, renamed or cannot be read, the issue has none. Admin › Activity has `eng.scan_template`.

**One draft** and **To team board** do not use the template.

In a CSV file without the column `id`, the title tells the issue from others, so the pick holds for the same title. The pick of a CSV file's issue, or of one in the SARIF file YARS writes, is deleted with the last issue that has the ID.

## One draft of several issues

Tick 2 to 50 issues, open **More** and press **One draft**, for example for ten issues about old TLS versions. The worst issue gives the title, the severity, the solution and the evidence; of equal ones it is the one with the most assets. The description has a part for each issue, under its title. References and assets are in the finding once.

It is all or nothing. When one of the issues has a finding already, or the texts are too long, nothing is made, the message says why, and your ticks stay.

## Leads

When you do not know yet whether an issue is real, tick it, open **More** and press **To team board**. Each issue becomes an open lead with you as its author:

- its title, its severity and its first asset as the host
- the description as the first message
- the number of assets, the solution and the evidence as the second message

A message is cut at the length the team board allows and then ends in `[cut]`. A name such as `@bob` in the scanner's text notifies nobody.

The issue shows the lead's ID, a link to it. **Make finding** on the lead takes every asset of the issue, not the lead's host alone, and the first message as the description. The issue then belongs to the finding.

## Skipping issues

Tick the issues that need no finding and press **Skip**, as many as you like. They leave the list of new issues, for the whole team, and are under **Skipped**. There, **Unskip** makes them new again, and **To drafts** and **More** work as they do for a new one. An issue that has a finding or a lead cannot be skipped.

## Importing again

Import a newer scan of the same hosts into the same engagement. Issues and assets that are there stay as they are, and only what is new is added. No finding changes. A skipped issue stays skipped, also with new hosts.

When an issue that has a finding or a lead gets more assets, its row shows how many, such as `+3`. Tick it under **Taken**, open **More** and press **Add assets**:

- A finding gets the assets it does not have, in one commit by you. What you changed in its list stays. The rules of an edit hold: in verification the sign-offs are void, and only a director or a lead of the engagement changes a complete finding. A withdrawn finding takes none, from nobody.
- A lead gets a message with the new hosts.

An asset you took out of the finding does not come back.

## In a retest

Import the new scan into the retest, not into the engagement it was made from. An issue that became a finding there is linked to the copy of that finding at once, and is under **Taken**:

- Hosts that the finding does not have show as `+3`. **Add assets** puts them into it.
- **Not seen** in the preview lists the finding's assets that no file of this retest has.

An asset under **Not seen** can be fixed. It can also be that the scan did not reach it. You set the result on the finding.

The issue is found by the scanner's own ID, so use the same scanner. A finding whose issue is not in the new file at all does not show on **Scans**. Test it by hand.

You must be on the team of the engagement the retest was made from. When you are not, the issue is new and nothing names a finding. A colleague who is can import the same file again.

## Removing an import

For a wrong file, press **Remove** in its row under **Imports**. The account that imported it can, or a director or a lead of the engagement; in the simple workflow everyone can. Only the newest import can be removed: a later one may have added to its issues. To remove an older one, remove the later ones first.

The issues and hosts that the import brought are deleted, the skipped ones too. What was there before stays. An issue that became a finding or a lead stays on **Scans** with the hosts it had then, and the finding does not change. An issue that a retest linked by itself goes with its import, unless you pressed **Add assets** on it.

## Limits

| What | Limit |
|---|---|
| File | 1 GB, sent within an hour |
| Issues in a file | 5,000 |
| Assets in a file, counted once for each issue | 250,000 |
| Text kept of a file | 64 MB |
| One value in a file | 32 MB |
| One tag with its attributes | 1 MB |
| Tags inside each other | 64 levels |
| Lists and objects inside each other, in JSON | 64 levels |
| One row of a CSV file | 32 MB |
| Rules of one tool in a SARIF file | 250,000 |
| Assets of one draft | 5,000 |
| Text of the assets of one draft | 512 KB |
| Text of several issues in one draft | 500 KB |
| The finding's file of one draft | 1 MB |
| Imports at a time, on the whole server | 2 |

A file over a limit is refused as a whole. Export a larger scan in parts, such as one file for each network, and import them one after the other.

An issue over a limit of a draft is skipped and stays on **Scans**. Its row has the reason as a tooltip: `more than 5,000 assets` or `too much text in the assets`. The second can come with fewer assets when their host names are long. The same limits hold for **Add assets** and for **Make finding** on a lead of an issue: then the finding or the lead stays as it is. **One draft** can also say `too much text: take fewer issues`.

The issues are in the database, not in git: a clone and a Full ZIP do not have them. A backup does, and an AI assistant reads and takes them over [MCP](mcp.md), and adds their assets. The drafts are findings like any other.
