# Imports

A Nessus file becomes findings in two steps. The tab **Scans** of an engagement lists the issues of the file with their hosts. **To drafts** makes one draft of each issue you tick.

Everyone on the engagement's team can import, make drafts and skip issues. In an archived engagement nobody can.

## Importing a file

Export the scan in Nessus as `.nessus`. On **Scans**, choose the file and press **Import**. The line beside it says what came in: `42 issues, 42 new · 1,932 assets, 1,932 new`.

The server reads the file while it comes in. It does not keep the file.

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

The texts are taken as plain text: HTML and Markdown in them have no effect. A link that is no `http` or `https` address is left out.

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

## Skipping issues

Tick the issues that need no finding and press **Skip**, as many as you like. They leave the list of new issues, for the whole team, and are under **Skipped**. There, **Unskip** makes them new again, and **To drafts** works as it does for a new one. An issue that has a finding cannot be skipped.

## Importing again

Import a newer scan of the same hosts into the same engagement. Issues and assets that are there stay as they are, and only what is new is added. No finding changes. A skipped issue stays skipped, also with new hosts. When an issue that has a finding gets more assets, its row shows how many, such as `+3`: add them to the finding yourself.

## Removing an import

For a wrong file, press **Remove** in its row under **Imports**. The account that imported it can, or a director; in the simple workflow everyone can. Only the newest import can be removed: a later one may have added to its issues. To remove an older one, remove the later ones first.

The issues and hosts that the import brought are deleted, the skipped ones too. What was there before stays. An issue that became a finding stays on **Scans** with the hosts it had then, and the finding does not change.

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
| The finding's file of one draft | 1 MB |
| Imports at a time, on the whole server | 2 |

A file over a limit is refused as a whole. Export a larger scan in parts, such as one file for each network, and import them one after the other.

An issue over a limit of a draft is skipped and stays on **Scans**. Its row has the reason as a tooltip: `more than 5,000 assets` or `too much text in the assets`. The second can come with fewer assets when their host names are long.

The issues are in the database, not in git: a clone, a Full ZIP and the MCP tools do not have them. A backup does. The drafts are findings like any other.
