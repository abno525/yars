# Git

Everything YARS keeps as content is in git: the main repository (`/git/yars`) holds the settings (`.yars/`) and one submodule per engagement ([yours, or all](#cloning-and-pulling)); each engagement is its own repository (`/git/e/<id>`) with its findings. Sign in with your YARS username and password, or with a token made for Git (Settings › Tokens) as the password. With [two-factor login](deploy.md#two-factor-login) on, only a token works: replace the password git has saved, which `yars new` and the pre-commit hook use too. The same holds where an admin [requires it](deploy.md#two-factor-login) and the account has not set it up yet. A token restricted to some engagements cannot clone the main repository: clone each engagement alone (`/git/e/<id>`).

A clone is clear text on the pentester's machine. Encrypt that disk too ([deploy.md](deploy.md#disk-encryption)).

## Layout

```text
findings/                    /git/yars
├── .gitmodules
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

The result of a retest is in the copy's `finding.md`, as the key `retest_result`: `fixed`, `partially_fixed`, `not_fixed`, `risk_accepted` or `not_retested`. A push may set or change it. Without the key the copy has no result yet. A row of the copy's `assets` can have its own, with the same values, as the key `result`:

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

A co-author has the author's rights and cannot review the finding. The author and directors choose them, while the finding is in draft or verification.

`found_by` names who found it, when that is not the author alone. It is a list of up to 8 usernames too:

```yaml
author: pen2
found_by: [pen1]
```

It gives no rights: a finder can review the finding. The same people change it as `co_authors`. A new name is an enabled account, on the team or not. Somebody off the team gets no access and no notice.

**Hand over** in the workflow bar makes somebody else the author, in draft or verification. The old author goes into `found_by`. A push cannot change the author.

A change of the author, `co_authors` or `found_by` voids the finding's sign-offs, as every edit does.

Archiving an engagement commits that copy, `workflow.yaml`. It names the workflow, and who archived the engagement and when. For each finding it has the ID, title, status and author, the co-authors (`co_authors`), who found it (`found_by`), who signed it off, and who approved it, withdrew it (as what type, and for a duplicate which finding it repeats) or dismissed a check result (with the rule's ID and level), and when. In a retest it also has the source engagement and finding folder, and the result. A finding that YARS cannot read is there with its folder's name only. The file holds no chat and no reasons. YARS does not read the file, and a push cannot change it.

Reopening the engagement deletes the file with a commit; the history keeps it, and YARS cannot purge it there. An engagement archived before 1.1 has no file: reopen it and archive it again.

The key `references` of a finding or a template is a list of CWE, OWASP and CVE IDs, at most 50:

```yaml
references:
    - CWE-89
    - A03:2021
    - CVE-2024-3094
```

On the website it is the panel **Classification**. The OWASP IDs are those of the Top 10 of 2021 and of 2025 (`A01:2021`, `A10:2025`) and of the API Security Top 10 of 2023 (`API1:2023`). A report has each ID in a row of the finding's table ([exporters.md](exporters.md#cwe-owasp-and-cve-ids)). A file that already had something else under this name still opens, and its other parts can be changed.

A sign-off covers a finding's text and its attachments. A push that changes either while the finding is in verification drops its sign-offs, as an edit on the website does.

### Brands

A brand is how the PDF and Word reports of a firm look. It is the file `.yars/brands/<id>.yaml`, with the logo `<id>.png` beside it when there is one. Edit brands under **Export › Brands**, or push them:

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
- In a push, the file comes in the same commit as the brand that names it, or in an earlier one. Each commit is checked alone.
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

The cover of a report has a Testers line. A director or a lead of the engagement (in the simple workflow, every account) can type it on the engagement's **Settings** tab: the key `testers` in its `engagement.yaml`. A push may set it as a list of names too. Without the key YARS works it out, and the empty field in Settings shows it.

| Engagement | The cover names |
|---|---|
| `testers: Alice Example, Ben Smith` | That line |
| a pentest without the key | The pentesters on the team, and the authors who are pentesters or whose account was deleted |
| the same, when that is nobody | All authors |
| a pentest without the key in the simple workflow | Everyone on the team, and all authors |
| a retest without the key | All authors |

The authors are those of the engagement's findings that are not withdrawn, also of findings the report does not have. A co-author counts as an author, but on the server a name in `co_authors` that no account has or had is left out. The names are those of the accounts.

Without the key the cover also names everybody in the `found_by` of these findings, whatever their role. In a retest, the finders of the findings copied into it are left out: they tested its source.

### Pictures of the report sections

The report sections share one folder of pictures, `report/attachments/`. A section shows one with `![text](attachments/x.png)`. Add a picture in a section's editor on the **Report** tab, or push it. It is a PNG, JPEG, GIF, WebP or BMP of at most 10 MB. The website stores a BMP or WebP as a PNG.

### Order of findings

The team sets the order of the findings in a report on the engagement's **Report** tab, or with a push. It is the file `report/order.yaml` in the engagement's repository:

```yaml
findings:
  - F-003
  - F-001
```

The findings of the list come first, in that order. The others follow by severity, then by number. A finding that is not in the report is skipped. The order holds in the preview and in every download and destination that has several findings. The lists on the website and over MCP keep their own.

**Reset** on the Report tab deletes the file: without one, all go by severity. When YARS cannot read the file, the panel says why, and no file of several findings is made, nor a report issued ([exporters.md](exporters.md#parts-that-cannot-be-read)). `yars check` names such a file, and `yars export` stops at it.

A retest starts without an order. An issued report keeps the one it was issued with.

### Targets

The team lists what was tested, and what was not to be, on the engagement's **Report** tab (**Targets** and **Out of scope**), with a push or over [MCP](mcp.md). It is the file `report/scope.yaml` in the engagement's repository:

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

When YARS cannot read the file, the Report tab says so, and no file that has the lists is made, nor a report issued ([exporters.md](exporters.md#parts-that-cannot-be-read)). `yars check` names such a file, and `yars export` stops at it. Correct it with a push. New retest copies the file when **Targets** is ticked there; else a retest starts with empty lists.

The website cannot save a list that has a comment at the first column between its rows, or a file whose top keys do not each start a line at the first column. Change such a file with a push.

### Test coverage

The team says which tests of the OWASP Web Security Testing Guide it did on the engagement's **Coverage** tab, with a push or over [MCP](mcp.md). YARS has the list of release 4.2 built in. It is the file `report/coverage.yaml` in the engagement's repository:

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

When a later YARS has another release, tests that it does not know stay in the file, and YARS shows them nowhere. A push cannot add such a test. A retest starts without the file.

On the tab a finding's ID links to its page, also when the finding was merged or moved since. The ID of a finding that is gone, or that you cannot open, is plain text. The file is not changed.

When YARS cannot read the file, the Coverage tab says so and has no **Edit**, and no file that has the chapter is made, nor a report issued ([exporters.md](exporters.md#parts-that-cannot-be-read)). `yars check` names such a file, and `yars export` stops at it. Correct it with a push.

A save by YARS writes the list `tests` anew, without the comments in it. It cannot save a list that has a comment at the first column between its rows, or a file whose top keys do not each start a line at the first column. Change such a file with a push.

## Cloning and pulling

```sh
git clone --recurse-submodules https://<server>/git/yars findings && cd findings &&
git submodule foreach -q git switch -q main
```

Directors and admins (in the simple workflow, every account) get every engagement. A pentester or reviewer gets the engagements whose team they are on, and the clone does not name the others. An admin who is no director gets the same as they do once **Admin › Users › Admins see every engagement** is Off ([deploy.md](deploy.md#what-admins-see)).

That is so with **Admin › System › Other engagements in clones** on Hidden, as it is in a new data folder. One from before 1.1 has it on Shown until an admin changes it. With Shown the main repository names every engagement to everyone, and git stops a recursive clone at the first one the account may not fetch. A pentester or reviewer then names their own; the other engagements stay empty folders:

```sh
git clone https://<server>/git/yars findings && cd findings &&
git submodule update --init engagements/<id> engagements/<id2> &&
git submodule foreach -q git switch -q main
```

The Clone panel on the Engagements page has the command that works for your account. The Clone panel clones into `yars`, git's default name for that address; the examples here use `findings`. Either name works.

Each line but the last ends with `&&`, so a paste stops at the first failure instead of running the rest in the current folder. Git checks submodules out on a detached HEAD: a commit made there is on no branch, and the push of `main` leaves it out. The last line puts every engagement on `main`. To pull, run `git pull` in the top folder, then `git submodule foreach -q git pull -q`: each engagement pulls its `main`. `git pull --recurse-submodules` (and `git submodule update`) detaches them again, and switching back to `main` after it lands on the `main` of the previous pull: pull there too. A pull touches only the engagements the clone checked out.

A new engagement is checked out with `git submodule update --init engagements/<id>`, then switched to `main` as above.

An engagement you were taken off is gone from the clone's list with the next `git pull`. Your files stay in `engagements/<id>`. A clone that had not pulled its last change can stop once with `no such engagement, or you are not on its team`: run `git pull --no-recurse-submodules`. To take the files away, delete `engagements/<id>` and `.git/modules/engagements/<id>`, with any commits not pushed in it.

A deleted engagement answers a pull, a push and a clone of it with `no such engagement, or you are not on its team`, or git's own `not found`. The next `git pull` in the top folder takes it off the clone's list. Your files stay, and they are the client's data: delete `engagements/<id>` and `.git/modules/engagements/<id>` too.

With Shown, two things are different:

- Without the path, a pentester's or reviewer's `git submodule update --init` stops at the first engagement they are not on. A plain `git pull` leaves that one alone, but `git pull --recurse-submodules` and `git submodule update` try it again each time.
- An engagement you were taken off, while checked out, stops `git submodule foreach -q git pull -q`, and `git pull` fails each time it moves. Take out such an engagement, or one registered by mistake, with `git submodule deinit engagements/<id>` (it may warn that it could not unset `core.worktree`, which does no harm). For one you were taken off, also delete `.git/modules/engagements/<id>`, with any commits not pushed in it: git keeps fetching it while that repository is there.

With a clone URL that holds your user name, as Developers › Git shows it, git prints `warning: redirecting to …/git/yars/`: it compares the URL it was given with the one it reached, which has no user name. Nothing is redirected, and the clone is whole.

### When a pull stops after a change

With Hidden, a pentester or reviewer clones another history than a director. Lead on an engagement does not change that. So `git pull` in the top folder stops once when an admin changes **Other engagements in clones**, or when your role changes to or from director or admin. For an admin who is no director it also stops once when **Admins see every engagement** changes. Git says `Need to specify how to reconcile divergent branches`, `Not possible to fast-forward` or `refusing to merge unrelated histories`. Run this in the top folder:

```sh
git fetch && git reset --hard origin/main
```

The engagement folders stay as they are, with commits not pushed yet and changed files. A change to the settings in the top folder that is not pushed is lost: keep a copy first.

### Settings of an admin with such a clone

With Hidden, and **Admins see every engagement** on Off, an admin who is no director cannot push the top folder. The server answers `the settings are a director's to push`. Change `config.yaml` and the rules on **Admin › Structure**, **AI** and **Rules**. A `config.yaml` that is broken is repaired by a director who is an admin, with a push, or in the data folder on the server ([config.md](config.md#a-file-that-is-refused)).

### What a clone still says about other engagements

Hidden leaves out the other engagements' folders, IDs and history, and the rules that list only them. Of a rule file with such a rule the clone has the other rules, without the file's comments.

A rule file that the server cannot load, or that holds a second YAML document, is not in such a clone. A rule with an unknown key is taken out of its file. So `yars lint` in the clone can find less than the server. The push is checked with all the rules the server runs.

These still can name a client:

- a clone, a backup or a fork made before, and the clone of a director or of an admin who sees every engagement
- the names of destinations and brands, templates, `config.yaml`, rule messages, scripts, and the comments of other rule files
- every other file under `.yars/rules`, which is copied as it is: a rule file in a subfolder, or one with another ending such as `x.yaml.off`, keeps its whole `engagements` list
- a retest's `engagement.yaml`, which names its original as `source`

### A clone from before engagements had their own repositories

Engagements were once folders of the main repository; `yars migrate` makes each a repository of its own. A clone from before that with commits not pushed yet: push them before the server is upgraded. After the upgrade such a clone's next pull meets modify/delete conflicts, since the engagement folders left the main repository. Then clone again (as above), copy the files you changed from the old clone into the new one's `engagements/<id>/`, and commit and push them there.

## A new finding

In an engagement's folder of your clone:

```sh
cd engagements/<id>
yars new "SQL injection in the export"
```

The server reserves the next number for you ([below](#reserved-numbers)). `yars new` then makes `findings/F-012-sql-injection-in-the-export/finding.md` with you as the author and the team's sections, and prints its path. It commits nothing: write the finding, commit it and push. `yars` is the one the [pre-commit hook](#check-before-you-commit) uses, and it signs in the same way, with the login git has saved.

| Option | What it does |
|---|---|
| `--template <slug>` | Starts from the template `.yars/templates/<slug>.md` of the main clone, as last committed there. A clone of one engagement has none |
| `--host <host>`, `--url <url>` | With `--template` only: fill its [placeholders](templates.md#placeholders) and are the first affected asset |
| `--count 5` | Reserves five numbers and prints them, one a line. It makes no file |
| `--id F-012` | Uses this number and does not ask the server: for one you have reserved, or without a connection. The sections are those of the main clone's `.yars/config.yaml`, or YARS's own in a clone of one engagement |
| `--data <dir>` | The engagement's folder, when it is not the current one |

A number you take offline with `--id` is not reserved. When somebody else has it by the time you push, the push is refused: rename the folder, and the `id` in the file, to a number that `yars new --count 1` gives.

| Output | Exit code |
|---|---|
| the path, or the numbers | 0 |
| the server's refusal, such as `20 numbers are reserved for you already: F-012, …`, or `this clone has a finding with the number of F-012 already` | 1 |
| wrong arguments, or `… is not an engagement's clone: run yars new in engagements/<id>` | 2 |
| `could not ask <host>: …`, `no saved login for <host>; …`, `this clone's origin is not a YARS engagement (/git/e/<id>)` or `<host> gave an answer yars cannot read; …` | 3 |

`--id` asks no server, so it never gives exit code 3: without a saved login, or with another origin, it is 1. `a number may be reserved for you` means that the request went out, but no answer that `yars` can read came back. Such a number counts toward your 20 for 30 days.

A 1.0 server answers `this server cannot reserve numbers`.

## Push rules

Only `refs/heads/main` can be pushed. A push to an engagement is judged by its result: what a finding (its `co_authors` and `found_by` too), an evidence pointer, a report section, the order of the findings, the targets, the test coverage or `engagement.yaml` says is checked as the last commit has it, and so is whether each attachment has its finding. Fix a mistake there with a new commit, then push again. The hash in the refusal is the last commit that changed the file.

Some rules hold for every commit, since history keeps each one:

- the author's email and name
- whose finding it is: the `id` and `author` of one the server has, and a new one in a colleague's name
- a file's path, name, type, mode and size
- a file that was purged from the history
- an unknown key, a second YAML document or more than 4 MB in `report/scope.yaml` (1 MB in `report/coverage.yaml`), or text in either that is not valid YAML or not UTF-8
- a finding you may not change, its attachments too, and a deleted finding
- who may change `engagement.yaml`, and what a token may do

A later commit does not help there. Change the commit that the hash names: `git commit --amend` for the last one, `git rebase -i <hash>~1` (mark it `edit`) for an earlier one. Where the table says "in the commit itself", a new commit is not enough.

In the main repository every rule holds for every commit: change the commit itself, whatever the table says.

A token pushes what its actions allow: Edit findings changes an engagement's files, Create findings adds a finding. The main repository holds the settings, and a push there takes a token with every action. A password has them all.

A refusal of a file reads `commit <hash> <file>: <rule>` (the author check and a purged original read `commit <hash>: …`). Only the parts a push changes are checked, so a finding that already broke a rule on the server can still have its other parts edited. Up to 50 problems are listed, then their count.

In an engagement's repository a lead of that engagement counts as a director, whatever a message says ([deploy.md](deploy.md#roles-on-an-engagement)). In the main repository only a director's account does.

| Message | Reason | Fix |
|---|---|---|
| `commit 1a2b3c4: authored by … <…>, but the account … has the email …` | The author email is not your account's email (the name may differ; directors too) | `git config user.email <account email>` · `git commit --amend --reset-author` |
| `commit 1a2b3c4: the author name … is another account's` | The commit has your email and a colleague's username as its name; History shows the name | `git config user.name <you>` · `git commit --amend --reset-author` |
| `the email … of account … is also the email of account …` | Two accounts share an email (from before emails had to be unique) | one of them changes it in Settings › Account |
| `…/finding.md: CVSS vector … is not written as this server's CVSS 3.1 vector; write …` | Another version (3.0) or metric order | the vector the message gives |
| `…/finding.md: CVSS vector …: this server scores in CVSS 3.1` | A vector of another version, and the finding did not have one of that version | a vector of the version the message names |
| `…/finding.md: cvss_reasons C: not a CVSS 4.0 metric; remove it` | The vector moved to the other version and the reason stayed | delete that key under `cvss_reasons` |
| `…/finding.md: CVSS vector …: missing metric A (Availability): add A:N, A:L or A:H` | Incomplete vector | one of the values the message names |
| `…/finding.md: CVSS vector …: invalid value Q for I (Integrity): use N, L or H` (also `no value for …`, `invalid component …: write metric:value`) | A metric with a value it does not take, or a part that is not `metric:value` | one of the values the message names |
| `…/finding.md: severity … does not match the CVSS vector (score … is …)` | The website derives the severity from the vector | `severity: <the rating named>`, or keep it and say why in `severity_reason` |
| `…/finding.md: severity … is the CVSS rating; remove severity_reason` | A reason is only for a severity other than the rating | delete the `severity_reason` key |
| `…/finding.md: severity_reason needs a CVSS vector; add cvss or remove severity_reason` | Without a vector the severity is free and needs no reason | add `cvss`, or delete the `severity_reason` key |
| `…/x.md: a template takes no severity_reason; remove it` | A template takes no override | delete the `severity_reason` key |
| `…/finding.md: retest result must be fixed, partially_fixed, not_fixed, risk_accepted or not_retested` | Another value in `retest_result` | one of the five |
| `…/finding.md: retest_result is only for a finding copied into a retest; remove it` | The finding is new, or not a copy | delete the `retest_result` key |
| `…/finding.md: F-001 is complete: a finding keeps its retest_result; put it back` | A complete or reported copy needs its result; a director may change it | put the `retest_result` key back |
| `…/x.md: a template takes no retest_result; remove it` | A finding made from a template is no copy | delete the `retest_result` key |
| `…/finding.md: asset 1: retest result must be fixed, partially_fixed, not_fixed, risk_accepted or not_retested` | Another value in an asset's `result` | one of the five, or no `result` |
| `…/finding.md: an asset's result is only for a finding copied into a retest; remove it` | The finding is new, or not a copy | delete the `result` keys of its assets |
| `…/x.md: a template takes no asset results; remove them` | A finding made from a template is no copy | delete the `result` keys of its assets |
| `…/finding.md: asset 2: port must be 1–65535` | An asset row the website refuses (also: host or URL, URL with scheme and host, one line) | correct the row |
| `…/finding.md: references must be a list of IDs, one per line` | `references` is YARS's own key, in a template too | one `- CWE-89` per line · another name for a key of your own |
| `…/finding.md: references: item 2: write CWE-89` | Another spelling | the one the message gives |
| `…/finding.md: references: item 2: … is not a CWE, OWASP or CVE ID` (also `… is not in the OWASP Top 10 …`, `… is listed twice`, `the ID is empty`, and `references: at most 50 IDs`) | A list the website would not write | correct or delete the item |
| `…/finding.md: the title must be one line of 1–200 characters` | Empty, multi-line or long title | one line |
| `…/finding.md: the title has … hidden text-direction characters` | Bidi controls (they can disguise `gnp.exe` as `exe.png`) | retype the title |
| `…/attachments/x: only images, text, PDF, pcap, ZIP and video files can be attached` | Program, other archive … | in the commit itself: attach a screenshot or text instead · take the file out, put it in a ZIP and add that on the website |
| `…/attachments/x: PDF, pcap, ZIP and video files go up on the website; git keeps a pointer` | The file itself in a commit, under any name | in the commit itself: take it out · Add file on the website, then `git pull` |
| `…/attachments/x: evidence sha256:1a2b… is not on the server; upload the file on the website` | A pointer to bytes this engagement does not hold: purged, another engagement's, or its size is wrong. A renamed pointer is checked as a new one | upload the file on the website · delete the pointer |
| `…/attachments/x: the evidence pointer does not parse` | The pointer was edited | `git checkout origin/main -- <file>` |
| `…/attachments/x: attachment for a finding that does not exist` | Its folder has no `finding.md` | add the `finding.md` · delete the attachment |
| `…/attachments/x: attachments cannot be executable` | Mode 755 | in the commit itself: `git update-index --chmod=-x <file>` |
| `…/attachments/x: attachment names are letters, digits, . _ -` | Spaces, sub-folders | in the commit itself: rename the file |
| `…: 11.0 MB; files over 10 MB are not accepted …` | Any file over 10 MB, even one a later commit deletes; in `attachments/` it ends with `; upload it on the website` | rebase it out of the commit |
| `commit 1a2b3c4: …/attachments/x.png brings back x.png, which was purged from this engagement's history; …` | The clone was made before a director purged the file's original (Purge from history); its old commits still hold it | clone the engagement again and redo your change |
| `engagement.yaml: name is required` · `dates are YYYY-MM-DD` · `the end is before the start` | The engagement's Settings tab rules | correct the value |
| `engagement.yaml: type is fixed when the engagement is created; keep type: …` | Type or source changed | restore `type` / `source` |
| `engagement.yaml: ai must be on or off …` | The AI switch has another value ([rules.md](rules.md)) | write `ai: off`, or remove the key |
| `engagement.yaml: brand must be the id of a brand (lowercase letters, digits, - and _)` · `engagement.yaml: brand acme: .yars/brands/acme.yaml not found` | The engagement names a brand the server does not have | push the brand to the main repository first, or correct the value |
| `engagement.yaml: risk must be one of: critical, high, …` | The overall risk is not in `severities` | one of the configured severities, or remove the key |
| `engagement.yaml: testers must be one line of at most 200 characters, without hidden characters (or a list of names)` | The testers cannot print on the cover ([Testers](#testers)) | `testers: Alice Example, Ben Smith`, or remove the key |
| `report/order.yaml: F-099 is no finding of this engagement` · `F-001 is there twice` · `unknown key …` · `findings is not a list` | The order of the findings (above) | correct the list, or delete the file |
| `report/scope.yaml: targets row 2: a target is required` · `out_of_scope row 1: one line, at most 500 characters` · `targets: at most 500 rows` · `cannot parse: …` | The two lists ([Targets](#targets)) | correct the row, or delete the file |
| `report/scope.yaml: not valid YAML: …` | The file has a typing mistake, such as a bracket or quote not closed, or a `: ` in a target without quotes. YARS cannot tell its keys then | in the commit itself: correct the line. A new commit is not enough |
| `report/scope.yaml: unknown key "password" (line 4)` · `only one document is allowed (remove what follows ---)` · `the file is too large (at most 4 MB)` · `the file is not UTF-8 text` | A row has `target` and `note` only. Another key may be a secret, and git keeps every commit | in the commit itself: take it out. Taking out the key in a new commit is not enough. Passwords belong in the team's password manager |
| `report/coverage.yaml: WSTG-INFO-01: a state is required` · `tests row 2: "WSTG-INFO-99" is no test of the WSTG 4.2` · `WSTG-INFO-01: the test is there twice` · `wstg: the release of the guide is required, such as "4.2"` · `cannot parse: …` | The coverage ([Test coverage](#test-coverage)) | correct the row, or delete the file |
| `report/coverage.yaml: not valid YAML: …` · `unknown key "password" (line 4)` · `only one document is allowed (remove what follows ---)` · `the file is too large (at most 1 MB)` · `the file is not UTF-8 text` | As for `report/scope.yaml`: git keeps every commit | in the commit itself: correct the file. A new commit is not enough |
| `report/attachments/x: report pictures are PNG, JPEG, GIF, WebP or BMP` · `a report picture's name ends in .png, …` · `picture names are letters, digits, . _ - …` · `report pictures cannot be executable …` | Only pictures go there (above), without folders | in the commit itself: take the file out, rename it, or `git update-index --chmod=-x <file>` |
| `refs/heads/wip: only refs/heads/main can be pushed` | Other branch | `git push origin wip:main` |
| `refs/heads/main: deleting the branch is not allowed` | Branch delete | — |
| `engagements/demo: engagement pointers are managed by the server` | Submodule pointer in the main repo | push inside `engagements/demo` · top: `git pull` |
| `…/finding.md: findings live in the engagement's own repository` | Finding pushed to the main repo | commit inside `engagements/<id>` |
| `notes.txt: not allowed here` | Path outside a finding | in the commit itself: `git rm --cached notes.txt` |
| `…/poc.txt: not allowed here; a finding's files go in findings/<finding>/attachments/` | A file beside `finding.md` | in the commit itself: `git mv` it into `attachments/` |
| `…: F-005 is in verification; only its reviewers (bob), a director or a lead can change it` | Submitted: locked for its author too, text and attachments (stricter than the website, where the author may still edit) | a reviewer returns it, then push again · or in the commit itself: take the change out, and a reviewer pushes it |
| `…: F-005 is complete; only a director or a lead can change it` | Approved, reported or withdrawn, text and attachments | in the commit itself: take the change out, and ask a director or a lead of the engagement |
| `…: F-005 is being moved; it can no longer be changed here` | A director is moving the finding to another engagement, and the move is not finished. It holds for directors too, and for a deletion and a renamed folder | `git pull` once the move is done; the finding is gone from this engagement then |
| `…/finding.md: workflow state is managed in YARS, not in the file` | Workflow keys in the file | delete the keys |
| `…/finding.md: text before the first section heading is not shown or exported; move it under a ## heading` | Text between the front matter and the first `## ` heading (a template too); an unclosed code fence there hides every heading after it | move the text under a heading · close the fence |
| `…/finding.md: the front matter must be written one key per line (title: X), not between { }` · `front matter key title is indented; …` · `front matter key assets: indent every line of its value after the first …` | A front matter the website cannot edit (a template too): the whole of it between `{ }`, an indented top-level key, a value that goes on at the first column, a comment at the first column inside a value. A value on one line may use `[ ]` or `{ }` | one `key: value` per line from the first column; indent the lines of a longer value |
| `…/finding.md: id F-005 does not match the directory …` | id ≠ folder | rename the folder or the id |
| `…/finding.md: duplicate id …` | Two folders, one id | rename yours, folder and `id`, to a number that `yars new --count 1` gives ([above](#a-new-finding)) |
| `…/finding.md: id F-012 belonged to a deleted finding; use a new number` | The number was used before, also written in another way (`F-12`) | rename yours, folder and `id`, to a number that `yars new --count 1` gives |
| `…/finding.md: F-012 is reserved by bob; yars new gives a free one` | The server keeps that number for bob ([below](#reserved-numbers)) | rename yours, folder and `id`, to a number that `yars new --count 1` gives |
| `…/finding.md: author must be you` | New finding, other author | `author: <you>` · a colleague's username: in the commit itself |
| `…/finding.md: author cannot change` · `id cannot change` | Edited author or id | in the commit itself: restore it · a finding you made in a folder a colleague's has since: give yours the next free number |
| `…/finding.md: template, template_commit and template_fields are set when the finding is made; keep them or remove them` | The push adds or changes one of the keys that say where a finding came from | put the values back, or delete the keys |
| `…/finding.md: template must be a template name` · `template_commit must be a full commit id` · `template_commit needs template` · `template_fields needs template` · `template_fields must be host, url, client, engagement or title, each with one line of at most 2000 characters` | A new finding with other values than the server writes, or `template` removed alone | copy the keys from the finding, or delete them |
| `…/finding.md: only the author, a director or a lead can change co_authors` | You are none of them; a co-author does not change the list | put the list back, or ask the author |
| `…/finding.md: co_authors can only change in draft or verification` | The finding is complete, reported or withdrawn | put the list back · a director reopens the finding |
| `…/finding.md: co_authors: eve is not an enabled account on this engagement's team` | A name added to the list | correct the name · a director or a lead adds the account to the team |
| `…/finding.md: co_authors: bob reviews this finding; remove them as a reviewer first` | Nobody reviews their own finding | take the name out · remove the reviewer on the finding's page |
| `…/finding.md: co_authors names the author` · `co_authors takes at most 8 names` · `co_authors: "…" is not a username` · `co_authors names pen2 twice` | A list the website would not write | correct the list |
| `…/finding.md: only the author, a director or a lead can change found_by` · `found_by can only change in draft or verification` | As for `co_authors` | put the list back, or ask the author |
| `…/finding.md: found_by: eve is not an enabled account` | A name added to the list | correct the name |
| `…/finding.md: found_by takes at most 8 names` · `found_by: "…" is not a username` · `found_by names pen2 twice` | A list the website would not write | correct the list |
| `…/x.md: a template takes no co_authors; remove it` | The author of a finding made from a template is who makes it | delete the `co_authors` key |
| `…/finding.md: unknown severity …` | Not in `severities` | one of the configured severities |
| `…: this token cannot edit findings` · `this token cannot create findings` | The token does not have that action | a token with it (Settings › Tokens) |
| `.yars/…: this token cannot change the settings; use one with every action` | A push to the main repository with a token that has some actions only | a token with all of them ticked · your password |
| `.yars/…: only a director can change .yars` | Exporters or templates, not a director | ask a director · change a template on the website (**Templates**) |
| `README.md: only a director can change README.md` | The main repository's `README.md` or `.gitignore`, not a director: both land in every clone | ask a director |
| `.yars/config.yaml: only an admin can change .yars/config.yaml and .yars/rules` | Not an admin (the website keeps Structure, AI and Rules to admins); every file under `.yars/rules/`, scripts in subfolders too | ask an admin |
| `.gitattributes: only an admin can change .gitattributes` | Not an admin: its lines set how files are checked out, the rule scripts and `config.yaml` too | ask an admin |
| `.yars/CONFIG.yaml: spell it .yars/config.yaml` · `.yars/exporters/jira.YAML: spell it .yaml` | `config.yaml`, `rules`, `exporters`, `templates`, `brands` or `languages`, or the extension the server reads there (`.yaml`, `.yml`, `.md`, `.png`), in another case: a case-insensitive checkout takes it for the real one (removing such a file is accepted) | fix the commit itself (`git commit --amend`, or `git rebase -i` for an earlier one); every commit is checked on its own, so a rename in a later commit does not save it |
| `.yars/ruleſ/x.yaml: .yars names are plain ASCII, without ~` | A letter outside ASCII or a `~` in a name under `.yars`: some file systems take `ſ` for `s` or `CONFIG~1.YAM` for `config.yaml` | fix the commit itself, as above |
| `.yars/config.yaml: Sections: "impact" twice` · `Severities: "Urgent" must be one lowercase word` · `cannot load: …` | A value Admin › Structure refuses, or a file that does not load | correct the value |
| `.yars/config.yaml: section "Impact" is still used by: acme/F-001, … (+N more). Change those findings first, then remove the name.` | A section, severity or details row removed (or renamed) while findings of any engagement, archived ones too, a template (`template x.md`) or, for a severity, an overall risk (`engagement acme`) still use it | change those findings (or templates, or engagements) first, then push again |
| `.yars/config.yaml: cannot be deleted` | Every setting would fall back to its default | push the settings you want |
| `.yars/config.yaml: workflow is set by yars init (this server runs the simple workflow) and cannot change` | The pushed file's `workflow` key is not the workflow the server runs: changed, removed or added (each commit is held to the server's workflow, not to its parent's file) | put the key back to the server's workflow (`workflow: simple`, or none for the standard workflow) |
| `.yars/rules/x.yaml: rule invalid (x.yaml): …` | A rule Admin › Rules refuses (regex, unknown field, duplicate id); problems the folder already had don't block | correct the rule |
| `.yars/exporters/x.yaml: …` · `address, space, parent page, project, issue type and key variables: admin only` | An exporter the export setup refuses; a service's address, key variables or target set by a non-admin | correct it · ask an admin |
| `.yars/brands/acme.yaml: cover: write it in quotes, like "#102A43"` · `.yars/brands/acme.png: logo: at most 1 MB` | A brand or a logo Export › Brands refuses (Brands, above) | correct it |
| `.yars/brands/acme.yaml: brand acme is still used by: demo, … (+N more)` | A brand deleted while engagements name it, archived ones too | pick another brand in their Settings first (reopen an archived one for that), then push again |
| `.yars/brands/acme.yaml: delete acme.png too` · `.yars/brands/acme.png: there is no acme.yaml` · `.yars/brands/notes.txt: brands are <id>.yaml and <id>.png` | A logo without its brand, or another file in the folder | push or delete the two together · `git rm --cached` the other file |
| `.yars/brands/acme.yaml: language: there is no .yars/languages/de.yaml` | A brand names a language the commit does not have | in the commit itself: add the language's file |
| `.yars/languages/de.yaml: chapter.scop: there is no such word` · `…: chapter.scope: one line of 1 to 80 characters` · `.yars/languages/notes.txt: languages are <code>.yaml` | A language file that a report could not use (Languages, above), or another file in the folder | in the commit itself: correct it · `git rm --cached` the other file |
| `.yars/languages/de.yaml: language de is still used by: acme` | A language deleted while brands name it | take `language` out of those brands first, or in the same commit |
| `.yars/users.yaml: accounts, tokens, keys, issued reports and the database stay on the server …` | Server-only file, also everything in `.yars/issued` | `git rm --cached .yars/users.yaml` |
| `.yars/evidence/…: evidence files stay on the server; upload them on the website` | Server-only folder | `git rm --cached -r .yars/evidence` |
| `.yars/views/…: clone views stay on the server` | Server-only folder | `git rm --cached -r .yars/views` |
| `.yars/work/…: working copies of a backup stay on the server` | Server-only folder | `git rm --cached -r .yars/work` |
| `403`: `the settings are a director's to push; findings are pushed in engagements/<id>` | A pentester or reviewer pushed the top folder, with Other engagements in clones on Hidden. So did an admin who is no director, with Admins see every engagement on Off | push inside `engagements/<id>` · ask a director for a change of the settings · an admin: Admin › Structure, AI and Rules |
| `…: only regular files are allowed (no symlinks or submodules)` | Symlink | in the commit itself: copy the file |
| `…/finding.md: only a director or a lead can delete a finding` | Deleted finding, also one that a later commit puts back | in the commit itself: `git checkout HEAD~1 -- <path>` |
| `the engagement is archived (read only)` | Archived engagement | a director or a lead reopens it, then `git pull` and push again |

Settings pushed to the main repository take effect on the website as soon as the push is accepted, as a save on the Admin pages does: `config.yaml` is read again; rules, exporters, templates, brands and languages are read from disk each time they are used. A push can't tell a rename from a removal, so a `config.yaml` that drops a section, details row or severity that a finding or a template still uses is refused, and so is one that drops a severity an engagement has as its overall risk: change those first.

A director's Purge from history (an attachment's Purge on the finding page, a report picture's on the Report tab) rewrites the engagement's history: every commit from the first one that held an earlier version gets a new id, so existing clones must be cloned again, and the main repository's older commits point at engagement commits that no longer exist. Backups made before the purge still hold the original. So can the files of issued reports: the purge page names the versions with the finding, and for a report picture every version. When the same file is uploaded again later, the server holds those bytes again, and a pre-purge clone's old commits are no longer refused.

A redaction also reaches the retests made from the engagement, and their retests: each copy of the file that still holds an earlier version of it (the original, or one an earlier redaction did not reach) gets the redacted file, in a commit of its own there, as the redactor's change. A copy changed since is left as it is. So is a copy in an archived retest, one that only a director may edit there (complete or reported), and one in a retest the redactor is not on the team of. The redaction names the first two, and a copy it could not change, and counts the last. A purge is per engagement: its page lists the retests whose files or history still hold the original, to purge there too, also a retest whose copy was deleted since. A lead sees only the number of the retests they are not on, such as `1 hidden`: a director purges there.

### Moved findings

A director, or a lead of both engagements, can move a finding to another engagement (**More › Move to** on its page, or `move_finding` over [MCP](mcp.md)). In the old engagement that is one commit, `F-003: moved to another engagement`, which deletes the finding's folder. Its number is used up, as a deleted finding's is: a push of a new finding under it is refused. The old text and files stay in that engagement's history. In the new engagement it is one commit too, `F-007: moved here`, with a new number and none of the old history. Neither commit names the other engagement.

The text goes along as it is, also the names of the old client and the old engagement that a template put in. The Move page lists where they stand, as **Client name** and **Engagement name**: change them after the move. The values kept in `template_fields` are the new engagement's from then on, so a later version of the template is compared and filled with the right names. An engagement without a client has no name to give: `{{client}}` stays in that text until the finding moves to one that has a client.

`git pull` in both clones after a move. A commit of yours to the old folder that is not pushed yet cannot be pushed any more: put the change into the finding in the new engagement.

### Reserved numbers

The server can keep a finding number for the finding you will push. Until then the website and everyone else skip the number. A push under it is accepted from you, and from a director when you are the `author`. The number is free again after 30 days. An account can have 20 numbers in an engagement at a time. A number nobody used stays a gap once a higher one is taken.

`yars new` reserves one ([above](#a-new-finding)), and so does `create_finding` of `yars mcp` ([mcp.md](mcp.md#local-work-on-your-clone)). For a program of your own, `POST /git/e/<id>/reserve` reserves the next number, `?count=5` the next five (20 at most). Sign in as for git. A token needs the Create findings action. The answer is JSON: the numbers (`ids`), your username (`author`) and the section names of a new finding (`sections`).

| Status | Why |
|--------|-----|
| `403` | the token may not create findings, or is for other engagements |
| `404` | no such engagement, or you are not on its team |
| `409` | the engagement is archived |
| `422` | the count is not 1 to 20, or you would have more than 20 numbers; `error` names those you have |

Admin › Activity has each reservation as `finding.reserve`.

### Evidence

PDF, pcap, ZIP and video files (MP4, MOV, WebM) are evidence, and so is a text file over 10 MB. The server keeps them outside git, in `.yars/evidence/<engagement>/`. Git has a pointer in their place, a small text file in the finding's `attachments/`:

```text
version https://git-lfs.github.com/spec/v1
oid sha256:1a2b…
size 48211034
```

The hash and the size name the file. A clone has the pointer, not the file: press **Download** on the finding page. The pointer has the form of Git LFS, but YARS is no LFS server, so `git lfs pull` gets nothing.

Add evidence on the website, or over MCP up to 10 MB ([mcp.md](mcp.md)). A commit may rename, copy or delete a pointer. Do not edit one: it then names no file, and the push is refused.

Deleting a pointer does not delete the bytes: they stay on the server. Purge the file first, then delete the pointer.

A director's **Purge from the server** (the file's Purge on the finding page) deletes the bytes for every finding of the engagement that has the same file, under any name. Its page lists the file's names in this finding and the other findings. It makes no commit. The pointers stay, and the file can no longer be downloaded. A pointer whose file was purged can be deleted in a commit, not renamed or copied. Backups made before the purge still hold the file. When the same file is uploaded again, its pointers work again.

A retest holds its own copy. A purge leaves the copies in other engagements; its page lists the retests that have one. The one exception is a finding that was moved from another engagement: the purge also deletes the file there, unless another finding there has the same file. When that fails, nothing is deleted here, and Purge can be pressed again.

## Check rules on push

Once a push passes the rules above, the server's check rules (`.yars/rules` as the server has them, never the pushed ones) run on each finding the push changes, as its last commit has it: the regex, built-in and script rules the Check button runs. AI rules don't run on push, since they wait on the AI provider; Check on the finding page runs them, and the push lists them as `(could not run)`.

| Output | When | Push |
|---|---|---|
| `commit 1a2b3c4 findings/F-005-…/finding.md: check <rule> (error): <message>` | An error on a finding in verification, complete or reported | refused; fix it in a new commit |
| `… check <rule> (error; blocks Submit): <message>` | An error on a draft (the website saves drafts with errors too; Submit is gated); `blocks Complete` in the simple workflow | accepted |
| `… check <rule> (warning): <message>` | A warning | accepted |

Errors and warnings dismissed on the finding's Checks panel don't count. The results are not stored as a check run; press Check to see them on the finding page.

## Check before you commit

```sh
yars hook install --data <clone>
```

The hook runs the `yars` on your machine: a release binary or one built with Go ([deploy.md](deploy.md#install)). Run it once in each clone (a main clone or an engagement clone), and again after a new engagement is checked out in a main clone (`git submodule update --init engagements/<id>`): it puts a `pre-commit` hook in every engagement repository. Each commit then sends the `finding.md` files it adds or changes (as staged, not the work tree) to the server, which checks them with the pattern and built-in rules and the finding's workflow state. Scripts and AI rules do not run, so a commit does not wait for them. Nothing of it is kept on the server (no commit, no check run).

`yars lint --staged --all`, run by hand, asks for the scripts and AI rules too, as the Check button runs them. It can take as long as a Check does (at most two minutes), and the server then keeps what Check keeps too: the AI usage records, under your account, and the stored script and AI results (Script rules › Stored results).

The hook signs in with the login git has saved for the clone and never asks for one: the login in the clone URL (a Git token from Settings › Tokens works there, and failed tokens never lock the account), or the one git's credential helper keeps. Stock git keeps none: set a helper once (`git config --global credential.helper store`, or `cache`, or your system's keyring helper), then `git fetch` once to save the login. A login the server refuses is forgotten by the helper, as git does. The hook reaches the server as git does (`http.sslCAInfo`, `http.sslVerify`, `http.proxy`).

Signed in with a token, `--all` runs script and AI rules only when the token has the Run checks action. With any other token, a read-only one too, the server runs the pattern and built-in rules and leaves the others out of the answer.

| Output | When |
|---|---|
| `findings/F-005-…/finding.md error <rule>: <message> ("<quote>") [<target>]` | A rule the finding breaks; `warning` for a warning |
| `findings/F-005-…/finding.md could not run <rule>: <message> [ai]` | A rule the server could not run (no AI provider, a broken script); not counted |
| `yars: 1 errors, 0 warnings in 1 findings (commit not blocked)` | The last line |
| `yars: could not ask <host>: <reason>; nothing checked` | The server is down, slow or refused the login |
| `yars: no saved login for <host>; …` | git has no login for the server (see above) |
| `<hook>: a pre-commit hook exists already; add this line to it: …` | At install: a hook you wrote is kept; add the line yourself |
| `<engagement>: core.hooksPath is set (…); add this line to its pre-commit hook: …` | At install: your hooks live elsewhere; add the line there |

The hook never blocks a commit: the push is checked again by the server (see above). `yars lint --staged` runs the same check by hand. Without `--warn-only` it exits 1 when there are errors and 3 when the server could not be asked ("nothing checked", no saved login); 0 means checked and clean.
