# Templates

A template is a finding to start from. It holds sections, a severity, a CVSS vector with its reasons, CWE, OWASP and CVE IDs, and Details. **Templates** in the top bar lists them.

## Making a template

On **Templates**, type a title and press **New template**. The template opens with the configured sections, empty.

A template's page is laid out like a finding's:

- **Template**: the title, the severity and the score. Without a CVSS vector you pick the severity here. With one, the vector sets the severity; a template takes no override.
- **Details**: the configured rows, such as Location and Cause. **Edit** opens them.
- **CVSS** with the version: **Calculate** opens the calculator (**Edit** once there is a vector). A metric off the team standard needs a reason. **All reasons** gives every metric a reason box. **Clear vector** removes the vector and its reasons. When the vector is of the version the team does not use, **Edit** has a switch between 3.1 and 4.0.
- **Classification**: CWE, OWASP and CVE IDs.
- The sections, each with **Edit**.

A template has no chat, no checks and no Comment.

## Save as template

On a finding, **More › Save as template** makes a template from it. Give it a title. Under Strip you can leave out:

- **Details**: the Details rows. They are left out unless you untick the box.
- **CVSS vector**: the vector and its reasons. An overridden severity stays as the template's severity; with the vector kept, the template has the CVSS rating.
- **Classification**: the CWE, OWASP and CVE IDs.

The template never takes the finding's id, author, affected assets or attachments.

## What a new finding takes

**New finding › Template** makes a finding from a template. The finding takes:

- the sections;
- the severity;
- the CVSS vector with its reasons;
- the CWE, OWASP and CVE IDs;
- the Details rows.

It never takes an id, an author, affected assets or attachments. The finding gets its own id, and you are its author. A later change to the template does not change findings made from it. The finding keeps the template's name and version: `template` and `template_commit` in `finding.md`. Its page shows them above the title: `missing-hsts v2`, or `missing-hsts v2 → v3` once the template has a newer version.

## When a template changes

Click `missing-hsts v2 → v3` on a finding to see what the template changed since the version the finding took. **Use** puts the new text of a section into the finding. It replaces the whole section; **Edited** marks a section that differs from the version the finding took. Use is for the finding's author and directors while the finding may be edited, and for everyone in the simple workflow. The title, severity, CVSS, Classification and Details are shown too; change them in their own editors. **History › Restore** undoes a Use.

The version turns yellow on a draft and on a finding in verification when a newer version changed something the finding took. A finding copied into a retest never turns yellow. **Dismiss** on that page takes the colour off for the team, until the next change. While the version is yellow, whoever may Use may Dismiss. A Use alone leaves the colour. Dismiss changes nothing in the finding, so sign-offs stay.

## Who may change templates

On the website, every account may make, change and delete templates and use Save as template: pentesters, reviewers and directors.

In git, only a director may push a change to `.yars/templates`.

## History

Each save is one commit in the main repository, in `.yars/templates/<name>.md`, by the account that saved. The commit is `templates: save <name>`. A delete is `templates: delete <name>`.

**History** on a template's page (Shift+H) lists its versions. **Used** is the number of findings made from each version. Findings made before 1.1 have no version.
