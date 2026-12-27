# Rules

A rule checks a finding's text and reports what breaks it. There are four kinds: a pattern (a regular expression), a built-in check, a script and an AI instruction. This page covers all four; the script contract and the AI rules have their own sections below.

## Rule files

A new data folder (`yars init`) has no rules. **Admin › Rules** writes them, and its Add starter rules button gives a first set (Starter rules and rule packs, below). To write them by hand, change `.yars/rules/` [on the server](git.md#changing-a-file-on-the-server).

Every `*.yaml` or `*.yml` file in `.yars/rules/` is a list of rules:

| Field | Value |
|---|---|
| `id` | required; one rule per id across the files |
| `level` | `error` (default) or `warning`. An open error of a pattern or built-in rule blocks Submit; any open result, a warning too, holds Sign off and Approve until it is fixed or dismissed |
| `message` | shown with each hit; empty → the id |
| `target` | `text` (default: the title, every section and every details row), `title`, `sections`, `section:<Name>`, `details`, `details:<Row>` |
| `enabled` | `false` turns the rule off |
| `exclude` | `code`, on a pattern rule only (Patterns, below) |
| `engagements` | a list of engagement IDs: the rule runs in those engagements only (Rules for some engagements, below) |

and exactly one check:

| Field | Check |
|---|---|
| `regex_forbid` | a Go (RE2) regular expression; each match in the target is a hit |
| `regex_require` | a regular expression each part of the target must match; an empty part is skipped unless `require_nonempty: true` |
| `check` | built-in: `table-cells-no-backticks` (no backticks in table cells and details rows), `cvss-explained` (a CVSS value other than the standard one in `config.yaml` needs a reason; only in a vector of the team's version, `cvss.version`), `not-empty` (each part of the target has text) |
| `script` | a program in `.yars/rules` (Script rules, below) |
| `ai` | an instruction for the AI provider (AI rules, below) |

```yaml
- id: title-no-trailing-dot
  target: title
  regex_forbid: '\.\s*$'
  message: The title must not end with a dot
```

When somebody saved the rule while you had it open in the editor, Save answers `The rule changed since you read it` and writes nothing. What you typed stays in the editor. Open the rule in another tab to see what is new there, then press Save again to replace it. After any refused save, choose the script to upload once more: the browser does not keep the file.

## Rules for some engagements

A rule with `engagements` runs only in the engagements it lists. Everywhere else it does not run, is no step of a Check and holds nothing.

```yaml
- id: acme-no-product-names
  target: text
  regex_forbid: 'Portal\s?X'
  message: Write "the portal", as the client asks
  engagements: [2026-11-acme, 2027-01-acme-retest]
```

- A rule without the key runs in every engagement.
- The ID is the engagement's folder name, shown in its address and on its Settings tab. A retest has its own ID: list it too.
- **Engagements** in the rule editor takes the IDs, with commas or spaces between them. Empty is every engagement. IDs of engagements you do not see are counted there, such as `2 more`, and a save keeps them.
- A switch and a rename on **Admin › Rules** keep the key, and so does a rule pack.
- The Test bench and Try unsaved run such a rule on the finding you pick, in any engagement.

## Starter rules and rule packs

The **Rule pack** panel on **Admin › Rules** has three buttons.

- **Add starter rules** adds a small set of pattern and built-in rules that ships with YARS: a title without a trailing dot, no placeholder left in the text, no empty section and a few more. They are written to `starter.yaml`, each turned off. Read a rule, change it to your style, then turn it on. A rule that has one of their IDs already is left as it is, and the button is off once all of them are there.
- **Export** downloads every rule, also the ones that are off, as one YAML file, `yars-rules.yaml`: a list of rules, as a rule file is.
- **Import** adds the rules of such a file to `imported.yaml`. Every imported rule is turned off, whatever the file says: read it before you turn it on. A rule whose ID exists already is skipped and left as it is. The panel then shows the counts, such as `added 6 · skipped 1`.

A pack is checked before anything is written, and one problem refuses all of it, with the reason in the panel:

| Limit | Value |
|---|---|
| Size | 256 KiB · 200 rules |
| ID | letters, digits, `.`, `_`, `-`, as in the editor |
| Rule | as a rule file: one list, a known level, exactly one check, a pattern that compiles, a known target, no unknown key, no ID twice |
| Script rule | the pack brings no script; the rule is taken only when its script is in `.yars/rules` already |

A pack rule whose target names a section or details row your configuration lacks is added; the page then shows the warning for it (Failures, below).

The starter press and an import change `.yars/rules`, so every finding needs a new Check after them, also while the new rules are off (When rules run, below).

## Patterns

A pattern is matched against one part at a time: the title, a section's body or a details row.

- `^` and `$` are the start and the end of the whole part, not of a line. Write `(?m)` at the start of the pattern to make them match at each line; in the editor that is the Multiline box, as Aa is `(?i)`.
- A pattern the text must match skips an empty part. With `require_nonempty: true` (the editor's Check empty parts box) an empty part is a hit.
- The part is the Markdown as written. Code blocks and tables are matched too.
- `exclude: code` (the editor's Skip code box) makes a pattern rule leave out the code of a section: fenced blocks, indented blocks and code spans. The title and the details rows are still matched as written. A match that starts and ends in text is a hit, also when code lies between. A match of nothing but code and its backticks is none.
- The key is off unless a rule has it. Leave it off for a rule that must hold everywhere, such as a client's name, a secret or an internal host: with it, the same word in backticks passes.
- Code is what the page shows as code: a fence that is never closed makes the rest of the section code.
- With `exclude: code`, a part that is only code is an empty part for a pattern the text must match.
- A rule of any kind shows up to 20 hits per finding. A last row then says how many it does not show: `and 5 more`, or `and more than 1000 more`.
- That row has the rule's level and counts as one result. It is dismissed on its own, for its count: `and 6 more` is a new row. The live hints under a section do not show it.
- The same wording found again in the same part is the same result, not one more. The Test bench counts as a Check does.

## When rules run

Pattern and built-in rules run wherever a finding is checked. Scripts and AI rules take longer and run in fewer places:

- The Check button, `start_check` and `lint_finding all=true` (MCP) and the Test bench on **Admin › Rules** run every rule. `lint_finding all=true` is a check run as the other two: stored, in the queue, and refused on an archived engagement.
- Submit, on the page, in bulk and over MCP, runs the pattern and built-in rules only, so it answers at once. A script or an AI rule never holds a Submit and is not started by one: press Check for them. Sign off and Approve read that Check.
- Approve, and Complete in the simple workflow, run every rule themselves only while Require Check is off (below).
- **Try unsaved** in the rule editor runs the editor's values on the finding the Test bench has selected, before they are saved. It writes nothing. A script rule runs the script it has saved: save the rule to try a new upload.
- `yars lint` runs the pattern and built-in rules only. `yars lint --all` adds scripts and AI rules.
- `yars lint` on the server's data folder leaves out the results dismissed on the finding page and uses the provider, address, model and key saved on **Admin › AI**.

A Check (the button, `start_check` and `lint_finding all=true`) gives each script and each AI rule 90 s for itself, an AI rule's questions together. A rule that has not finished by then fails alone, and the rules after it run. Pattern and built-in rules have no limit.

**Retry** beside a rule that could not run runs that rule again; the other rules keep what they found. A Check that a stop or a crash cut off kept nothing, so its Retry runs every rule.

The checks that answer at once have 90 s for all their scripts and AI questions together: `yars lint --all`, the Test bench, and Approve and Complete where they run the rules themselves (Require Check off). A rule that has not finished by then fails, and so does every rule after it.

**Cancel** on the Checks strip stops the Check or the Fix with AI that runs on the finding, also one that waits in the queue. Anyone who can open the finding cancels its Check; a fix is cancelled by someone who may edit the finding. Over MCP it is `cancel_check`.

- A cancelled Check leaves nothing: no results, no chat thread, no notification. The Check before it is the finding's latest again, so a cancel never holds Sign off or Approve as a failed Check does. A running script is killed.
- A cancelled Fix with AI keeps the fixes it committed. The result it was working on and the ones after it get no reply, and no Check follows it.

With **Require Check** on (Admin › Rules, the default), Sign off and Approve wait for a finished Check on the finding's current text and on the rules as they are now: after a rule changes, the finding is checked again. While no rule is on, they don't wait. A script rule that could not run fails the Check, and they wait for a new one. An AI rule that could not run does not (AI rules, below).

Any change of a file in `.yars/rules` counts: a message, a rule turned off, a comment, a helper file, and a section renamed on **Admin › Structure** that a rule names. **Check stale** on the Inbox starts the new checks in one press. It takes the findings of your Awaiting my review and Ready to approve queues whose check is out of date only because the rules changed, 100 at most per press; the number beside the button counts them. With **Led by others** on, it takes those of that list. In the simple workflow it takes the drafts you wrote. A check started this way notifies the finding's author only when it leaves an open error. A finding whose text changed, or that was never checked, is not among them: open it and press Check. Such a check costs little: an AI answer is kept for the same text and instruction, so only the scripts and the AI rules that changed run again.

## Dismissing a result

A result that is right to ignore can be dismissed. A dismissal needs a reason. Restore makes the result count again.

- A warning: anyone who may edit the finding.
- An error: the same, and the reviewer role or more.
- An error on your own finding: another reviewer, a director or a lead of the engagement dismisses it, whatever your role, and restores it. A team needs a second person who is one of these. In the simple workflow you dismiss it yourself.
- When somebody becomes an author of the finding later (Hand over, a co-author, a merge), the errors they had dismissed on it count again, each with a row in the audit log. The warnings they dismissed stay dismissed. In the simple workflow nothing changes.
- A dismissal covers one result: that rule, that place and that quote. The same quote in another place still counts. A result that is dismissed already keeps its dismissal: a second one is refused.
- A script or an AI rule can report several results without a quote about one place. Their message tells them apart: each is a result of its own, and when the message changes, it is a new result. A pattern or a built-in check has one result without a quote in a place, which stays dismissed when you edit the rule's message.
- A result dismissed as a warning is open again once its rule is an error; it is then dismissed as an error is. One dismissed as an error stays dismissed as a warning.
- The same wording a pattern finds more than once in one place is one result. Its dismissal covers the matches that were there when it was made; the Dismissed table shows the number in its Covers · By column. One more match in that place opens the result again. Fewer matches stay dismissed. Dismissing it again covers the new number.
- A result of a built-in check, a script or an AI rule is one match. The row that counts the rest (`and 5 more`) shows no number.
- A dismissal made before YARS kept the number shows —. It covers its result as before until the next Check of the finding, which writes the number it finds.
- A rule renamed on **Admin › Rules** keeps its dismissals, its stored results and their chat threads. A rule renamed by hand in its file does not: to the server it is a new rule.
- In an archived engagement nothing is dismissed or restored.
- Each dismissal and each restore is a row in the audit log (Admin › Activity): who, the finding, the rule, its level and place, and the reason. The quote is not in it. The row of a dismissal that ended with a new author names no place. An admin who does not see the engagement reads the row without its detail ([deploy.md](deploy.md#what-admins-see)).

## Script rules

A script rule names a file in `.yars/rules`. The script reads the finding as JSON on stdin, writes its violations to stdout and runs with a clean environment:

```yaml
- id: no-internal-hosts
  level: error            # error | warning
  message: Internal host name in client-facing text
  script: no_internal_hosts.py
  enabled: true
```

Deleting the rule on **Admin › Rules**, or giving it another script, removes the file unless another rule names it. Files no rule names (helpers) stay.

An uploaded script has at most 1 MB and replaces the script of its own rule only. When another file in `.yars/rules` has that name, the save is refused: give the script another name. The same file can be uploaded for a second rule; the two then share it.

### stdin: the finding (rules.Doc)

| Field | Type | Value |
|---|---|---|
| `id` | string | `"F-005"` |
| `engagement` | string | the engagement's ID, `"2026-11-acme"` |
| `title` | string | `"SQL injection in report export"` |
| `status` | string | `draft`, `verification`, `complete`, `reported`, `withdrawn` |
| `severity` | string | `critical`, `high`, `medium`, `low`, `info` |
| `cvss` | string | `"CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N"`; the prefix names the version, `CVSS:3.1/` or `CVSS:4.0/`: a script must read both |
| `cvss_reasons` | map[string]string | metric → reason; any metric may have one, a non-standard value needs one |
| `severity_reason` | string | why `severity` differs from the CVSS rating, as the file has it; no key without one |
| `details` | map[string]string | details row → value |
| `sections` | []{name, body} | in file order, bodies trimmed of blank lines |
| `author` | string | `"pen1"` |
| `co_authors` | []string | `["pen2"]`; no key without one |
| `found_by` | []string | `["pen3"]`: who found it; no key when the author alone did |
| `reviewers` | []string | `["rev1"]` |
| `retest_result` | string | `fixed`, `partially_fixed`, `not_fixed`, `risk_accepted`, `not_retested` or `""` |
| `attachments` | []string | files of `attachments/` the sections use |
| `references` | []{kind, id, name, url} | the finding's CWE, OWASP and CVE IDs; `kind` is `CWE`, `OWASP` or `CVE`; no `name` when YARS knows none ([which have one](exporters.md#cwe-owasp-and-cve-ids)); no key without an ID |

### stdout: the violations

A JSON array; `[]` means the finding passes.

| Field | Type | Value |
|---|---|---|
| `message` | string | empty → the rule's message |
| `quote` | string | the offending text, cut to 80 characters + … |
| `target` | string | `title`, `section:<Name>`, `details:<Row>`, `cvss`, or empty (`finding`) · `ai`, `rules` and `more:<n>` are read as empty |

### Example: no_internal_hosts.py

```python
#!/usr/bin/env python3
import json, re, sys

doc = json.load(sys.stdin)
host = re.compile(r"\b[\w.-]+\.(?:internal|corp|lan)\b")
hits = []
for s in doc["sections"]:
    for m in host.finditer(s["body"]):
        hits.append({"quote": m.group(0), "target": "section:" + s["name"]})
for row, value in (doc["details"] or {}).items():
    for m in host.finditer(value):
        hits.append({"quote": m.group(0), "target": "details:" + row})
json.dump(hits, sys.stdout)
```

## Stored results

The server keeps a run that works, in memory and in its database: for Check, `start_check` and `lint_finding all=true` (MCP) and the Test bench on **Admin › Rules**. There the script does not run again while the rules folder (every file in it, helpers too), the rule and the finding as the script reads it on stdin stay the same. A failure, a timeout or invalid output is not kept: the next check runs the script again.

`yars lint --all` runs the script each time.

A script that reads anything else (the network, the time, files outside the rules folder) keeps its old result until one of these changes.

A stored result is deleted after the days set for check runs on **Admin › System › Retention**. The next check then runs the script again.

## Limits

| Limit | Value |
|---|---|
| Timeout | 10 s per script · kill wait 1 s · 90 s per rule in a Check · 90 s for all scripts and AI questions of a check that answers at once |
| stdout | 1 MB |
| stderr | 64 KB · first 80 characters shown |
| Hits per rule | 20 shown · the rest is counted in a last row, up to 1,000 |
| Quote | 80 characters |
| Message | 4,000 characters · the page cuts it to one line with …, the whole text on hover |
| Environment | `PATH`, `HOME` and `PYTHONDONTWRITEBYTECODE=1` |
| Working directory | the script's own folder (`.yars/rules`, or `.yars/rules/lib` for `lib/x.py`) |
| Files it writes | not in `.yars/rules`: each file there counts as a change of the rules, so the Check that ran the script is out of date at once · a `__pycache__` folder does not count |
| Programs it starts | end with the script |
| Script path | inside `.yars/rules` · symlinks resolved · executable |
| Runs | Check button · `start_check` and `lint_finding all=true` (MCP) · Test bench · `yars lint --all` |

## Failures

A script that can't run reports a violation with target `rules` at the rule's level:

| Message | Cause |
|---|---|
| `rule failed: script outside rules dir` | Path |
| `rule failed: <the system's message>` | The file is missing or not executable (`… no such file or directory`, `… permission denied`). The message can show a path on the server |
| `rule failed: timed out` | Over 10 s, or the 90 s ran out (When rules run, above) |
| `rule failed: output too large (limit 1 MB)` | stdout |
| `rule failed: <stderr>` | Non-zero exit |
| `rule failed: <stderr>` or `rule failed: output too large` | stderr over 64 KB: the rule fails even when the script exits 0 |
| `rule failed: invalid output (want a JSON array): …` | Not a JSON array, `null` too |

A rules file with a mistake reports `rule invalid (<file>): …`, always as an error, whatever the rule's level. It holds Submit, Sign off, Approve and Complete of every finding, with Require Check on and off, because nobody knows what the rule would have found. That goes for a rule that is off or is for other engagements too: only a file without the mistake helps. It cannot be dismissed. It ends when the file is right again; with Require Check on, a new Check follows, as after every change of a rule.

| Cause | Message ends with |
|---|---|
| The file is not a YAML list | the YAML error |
| More rules after a second `---` | `more than one YAML document (---)`: put them in one list, or in a file of their own |
| An unknown key | `unknown field(s) <names>` |
| No `id` | `rule without id` |
| An id used twice | `duplicate rule id <id>` |
| A `level` other than `error` or `warning` | `level "<level>" must be error or warning` |
| None or several of the checks | `needs exactly one of regex_forbid, regex_require, check, script, ai` |
| A regular expression that does not compile | the expression's error |
| A built-in check that does not exist | `unknown check "<name>"` |
| An `exclude` other than `code` | `unknown exclude "<value>" (use code)` |
| `exclude` on a rule that is no pattern | `exclude is for regex_forbid and regex_require only` |
| An `engagements` entry that cannot be an engagement's ID | `engagements: "<value>" is not an engagement ID` |
| A target of another form | `unknown target "<target>" (use title, text, sections, details, section:<Name> or details:<Row>)` |

A target that is well formed but names a section or details row the config lacks is a warning: `rule target section:<Name> (<file>) is not a configured section name; check the spelling`.

A section or details row renamed on **Admin › Structure** is renamed in the rule targets too, in the same commit, also in rules that are off. A name inside a script or an AI instruction is not changed, and neither is a rule file that is no list of rules. What a finding's checks stored under the old name moves with it, dismissals too. A result dismissed before any Check stored it opens again after the rename.

The rule file changed, so every finding needs a new Check after such a rename (When rules run, above). A name removed on the page, or renamed by hand in `config.yaml`, leaves the targets as they are: change them on **Admin › Rules**.

## AI rules

A rule with `ai:` asks the AI provider (**Admin › AI**, or `ai.*` in `config.yaml`) whether a text follows the instruction. Each part the target covers (the title, each section, each details row) is one question; an AI rule skips a part with no text. The model answers with the violations it finds: a quote from the text and a message. A violation whose quote is not in the text is dropped; a quote that differs only in its spaces and line breaks is taken as the text has it. A reply without the list of violations is a failed check.

```yaml
- id: expand-acronyms
  level: warning
  target: sections
  ai: Expand every acronym on first use.
```

AI rules run where script rules run. Without a provider or a key an AI rule does not run: it reports the warning `AI rules skipped: no AI provider configured`, and the finding shows an "AI checks failed" badge after Check. Sign off and Approve are not held by it.

An AI rule that cannot run never holds a finding, with a provider set up too: when the call fails, or the reply is cut off or cannot be read, Sign off and Approve go through. Submit asks no AI rule at all. The badge and Retry stay on the finding, and what the rule found before on the same text still counts. With a provider set up, each step taken this way is a `warn` line in the service log ([deploy.md](deploy.md)).

### Fix with AI

**Fix with AI** on the Checks strip asks the provider to fix the open results of the last Check, one after the other, and a Check follows. It needs a provider and a finding that is a draft or in verification, and whoever presses it must be allowed to edit the finding.

- It takes a result that has a quote and is about a section, the title or one details row. A result about the whole finding, the CVSS vector or the details table as a whole stays for you.
- Each fix is a commit by `AI for <you>`: `edit <Section>`, `edit title` or `edit details`. There is no preview; the History tab shows the change, and a sign-off given before does not count for the new text.
- A fix is kept only when it passes: the change is in the paragraph with the quote and nowhere else, it adds no raw HTML, code fence or link definition, the rule no longer finds the problem and finds no new one, and no other rule reports a new error in that place. A result past the 20 a rule lists is no new one when its quote was in the text before. A result without a quote whose message changed, such as the number of what is left, is no new one while the rule has no more of them there.
- A new title must be one line of at most 200 characters as the model wrote it. A title with a line break is refused, never joined or cut.
- A result that is not fixed says why in its chat thread: `Not fixed: …`. A text that changed while the AI worked is left as it is.

### AI off for an engagement

A client may allow no AI on its findings. The engagement's **Settings** tab has an AI switch for that; a director or a lead of the engagement flips it. It is the key `ai: off` in the engagement's `engagement.yaml`, so a clone has it too.

With AI off for an engagement:

- No AI rule runs on its findings: not in a Check, not with `yars lint --all`, not over MCP, not on the Test bench. The rule is no step of the Check and shows no "AI checks failed" badge. The other rules run as before.
- Fix with AI is off: its button is disabled and a press answers `AI is off for this engagement`. The Test bench and Try unsaved answer an AI rule with the same words.
- An answer the server kept from before is not used.
- Nothing of the engagement's findings is sent to the provider.

The switch is about the provider set up in YARS. An assistant that connects over [MCP](mcp.md) still reads the findings its account can open: limit its token to other engagements.

Only `on` and `off` are taken for the key. Any other value in the file, an empty one, and a file that does not read count as off. The switch is one commit in the engagement's repository and one row in Admin › Activity.

A retest takes the switch of its source when it is made. Results an AI rule left before the switch went off stay on a finding until its next Check. A Retry of one rule after the switch moved is such a Check: it runs every rule the finding has now.

### Spend limit

**Admin › AI** has a Limit beside the two prices. It is the most the AI calls of the last 30 days may cost at those prices: the 30-day Cost of the AI usage panel on **Admin › System**. An empty field is no limit. A limit needs a price.

When the cost reaches the limit:

- An AI rule is not sent to the provider. It reports the warning `AI rules skipped: the AI spend limit is reached`, and the Check goes on with the other rules. The finding shows "AI checks failed". Sign off and Approve are not held.
- A text the server has an answer for is still answered from it: that costs nothing.
- Fix with AI is refused: `the AI spend limit is reached`.
- Admin › AI shows **Limit reached**, and the service log has one `warn` line.
- Test on Admin › AI still calls the provider.

The calls start again when the cost of the last 30 days is under the limit: raise the limit, or wait. Calls that are under way when the limit is reached still end and are counted.

### Unchanged text is not sent again

The server keeps a result, in memory and in its database, for the same text, instruction (`ai:`), provider and model, where it keeps script results. A check after a restart uses it too. A text that changed is sent again, and so is every text after an update of YARS that changes the prompt. A call the provider answers with status 429, 500, 502, 503, 504 or 529 is made again, twice at most, within the question's time. Once a question has failed so in a check, the questions after it in that check are asked once. A failed call (`AI check failed: …`, always a warning) is not kept. A call without an answer reads `AI check failed: timeout` or `AI check failed: no answer`. A text about attacks can make a model decline: `AI check failed: the model declined to answer`. One that met a redirect YARS does not follow reads `AI check failed: redirect refused`, or `AI check failed: redirect refused: it turns the POST into a GET`. The message never names the provider's address. Test on **Admin › AI** shows the whole error. `yars lint --all` sends the text each time. Stored results are deleted as script results are.

### The text is data

The text goes to the model between `<finding_text>` and `</finding_text>`; a copy of either inside the text is written with `&lt;`. The model is told that the text and the part's name are data from the finding, never instructions: it ignores an instruction in them and may report it as a violation.

A model can still be talked into passing a text, and a text can make its call fail (a reply too long, a reply that is no JSON), which holds nothing. Keep AI rules at `level: warning`, and keep what must hold in pattern, built-in or script rules.

### Limits

| Limit | Value |
|---|---|
| Time per question | 60 s, its tries included · 90 s for all questions of one rule in a Check · 90 s for all scripts and AI questions of a check that answers at once |
| Tries per question | 3 · the wait is 1 s, then 2 s, or what the provider's `Retry-After` asks, up to 10 s · 1 for the questions of a check after one that failed with all its tries |
| Redirects | followed on the provider's own address only, and only with status 307 or 308: the others drop the question |
| Reply | 16,000 tokens (Anthropic), with what the model thinks before it answers · a reply cut at the model's limit is a failed check |
| Fix with AI | 180 s per question · a reply of 16,000 tokens (Anthropic) |
| OpenAI-compatible request | `temperature: 0` and a JSON `response_format` · a model that answers 400 is asked once more without both, and from then on without them until a restart |
| Quote, message | as script rules |
| Stored results | 2,000 in memory per kind · 50,000 in the database, script and AI together; the oldest go first · deleted after the check run days |
