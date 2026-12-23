# Imports

A file of Nessus or Burp Suite becomes findings in two steps. The tab **Scans** of an engagement lists the issues of the file with their hosts. **To drafts** makes one draft of each issue you tick.

Everyone on the engagement's team can import, make drafts and leads, and skip issues. In an archived engagement nobody can.

## Importing a file

Export the scan in Nessus as `.nessus`, or the issues in Burp Suite as XML. On **Scans**, choose the file and press **Import**. The line beside it says what came in: `42 issues, 42 new · 1,932 assets, 1,932 new`. YARS knows the scanner by the file's content, not by its name.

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

The section is the first of these names that your engagement's sections have. When there is none, the text goes to the end of the first section, under a heading.

An issue that has a finding shows its ID and is under **Taken**. When the finding's folder is gone, the issue is new again.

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

- A finding gets the assets it does not have, in one commit by you. What you changed in its list stays. The rules of an edit hold: in verification the sign-offs are void, and only a director changes a complete finding.
- A lead gets a message with the new hosts.

An asset you took out of the finding does not come back.

## Removing an import

For a wrong file, press **Remove** in its row under **Imports**. The account that imported it can, or a director; in the simple workflow everyone can. Only the newest import can be removed: a later one may have added to its issues. To remove an older one, remove the later ones first.

The issues and hosts that the import brought are deleted, the skipped ones too. What was there before stays. An issue that became a finding or a lead stays on **Scans** with the hosts it had then, and the finding does not change.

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
| Assets of one draft | 5,000 |
| Text of the assets of one draft | 512 KB |
| Text of several issues in one draft | 500 KB |
| The finding's file of one draft | 1 MB |
| Imports at a time, on the whole server | 2 |

A file over a limit is refused as a whole. Export a larger scan in parts, such as one file for each network, and import them one after the other.

An issue over a limit of a draft is skipped and stays on **Scans**. Its row has the reason as a tooltip: `more than 5,000 assets` or `too much text in the assets`. The second can come with fewer assets when their host names are long. The same limits hold for **Add assets** and for **Make finding** on a lead of an issue: then the finding or the lead stays as it is. **One draft** can also say `too much text: take fewer issues`.

The issues are in the database, not in git: a clone, a Full ZIP and the MCP tools do not have them. A backup does. The drafts are findings like any other.
