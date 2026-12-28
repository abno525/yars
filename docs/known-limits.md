# Known limits

What YARS does not do, or does in a way that can surprise. Each row states today's behaviour.

## Install and operation

| Limit | Note |
|---|---|
| `yars check` does not compare the database with the finding files | Each start and Admin › System › Run integrity do ([deploy.md](deploy.md#health)). |
| `yars check` does not compare evidence pointers with the files in `.yars/evidence` | A pointer without its file shows as purged on the finding page: no size, no Download. |
| The deletion of an engagement reaches the server's own data only | Clones, backups, the copies `yars.db.before-v<n>`, downloaded reports, sent mails and pages in Confluence or Jira stay ([deploy.md](deploy.md#deleting-an-engagement)). So does a file `yars-full-*.zip` or `yars-backup-*.zip` or a folder `yars-backup-*` that a killed server left in `TMPDIR`. |
| Text that was edited or deleted before can stay in unused pages of the database file | The deletion of an engagement overwrites the rows it deletes, but not older copies of them. No page of YARS shows such text, and a backup does not have it. |
| On a disk that cannot sync a folder, such as some network disks, a power loss right after a deletion can bring the engagement's folder back | The log has `the deletion of an engagement is not finished`, and nothing of the folder is removed. It reads as archived: a director deletes it again. |
| When the disk is full or read-only, a save that failed can leave its text on the page | The person sees the error, and the log has `a save failed and what it wrote could not be taken back`. The text is in no commit, and the next start puts the last committed one back. A new file in `.yars/` or in an engagement's `report/` folder has none and stays. Free the disk, start YARS again, and save again. |
| An approval whose database write failed can come back in an engagement that was archived meanwhile | The next start makes the write ([deploy.md](deploy.md#install)). The finding is approved again on the website, and `workflow.yaml` still has the status from before. Reopen the engagement and archive it again. |
| The retention of archived engagements believes the server's clock | A clock that runs a year ahead deletes a year early ([deploy.md](deploy.md#retention)). |
| YARS does not encrypt findings, chat, evidence or issued reports on the server | Only the keys and secrets it stores are encrypted, and their key is in the same data folder. Encrypt the disks ([deploy.md](deploy.md#disk-encryption)). Backups are encrypted once an admin sets backup keys ([deploy.md](deploy.md#backup-keys)). |
| `yars backup` checks an encrypted backup before it is encrypted | The server has no key that opens the file. Restore one now and then where the secret key is ([deploy.md](deploy.md#backup-keys)). |
| What is in a download of Admin › System is not checked | Only the names in it are: one that a restore refuses stops the download. `yars backup` unpacks its ZIP and checks the database and every repository. |
| YARS 1.0 does not know the backup keys | It writes plain backups again after you go back to it ([deploy.md](deploy.md#upgrade)). |
| The Full ZIP of an engagement is not encrypted | The backup keys are for backups. The other downloads and exports are not encrypted either. |
| YARS 1.0 cannot restore an encrypted backup | Decrypt it first, then restore it with 1.0 ([deploy.md](deploy.md#upgrade)). A folder that a newer YARS restored does not open with 1.0. |
| The Restore panel sends the secret key to the server | It is in memory only, until the restore ends. To keep it off the server, use `yars restore --backup-key` on another machine ([deploy.md](deploy.md#backup-keys)). |
| The macOS binaries are not signed or notarised | macOS refuses a downloaded one until `xattr -d com.apple.quarantine yars-v1.3.0-darwin-arm64` ([deploy.md](deploy.md#install)). |
| The Windows binary is built, not tested | It is for the machine that keeps the backup key, not for the server ([deploy.md](deploy.md#install)). |
| The Docker image has no pandoc and no xelatex | The PDF and Word downloads are off, and pandoc destinations fail. Rule and exporter scripts have `sh` only. An image of your own adds them ([deploy.md](deploy.md#docker)). |
| MCP and Git tokens are not asked for a code when their account has two-factor login | They work without a person there, also while an account still has to set it up. Revoke them when somebody leaves or a laptop is lost (Settings › Tokens, Admin › Tokens). |
| Nobody is told that the token of an MCP account ends soon | The notice goes to the account, and no mail is sent. Admin › Tokens shows the day ([mcp.md](mcp.md#an-mcp-account)). |
| The Testers line names an MCP account that was deleted | Without the account it looks like a person who left. Disable it instead, or type the line ([git.md](git.md#testers)). |
| The commit address of a deleted account can be taken by another one | YARS goes by the name, which no other account gets. A tool that sorts commits by address, such as `git shortlog -e`, puts the two together. A disabled account keeps its address. |
| **Admins see every engagement** on Off is no wall | An admin can still reach every text: with a backup, a webhook with the full payload, a rule script, a new password for somebody else, a token of an MCP account, or the director role for themselves. Only the last one is told to the directors; all but what a script reads are in Admin › Activity ([deploy.md](deploy.md#what-admins-see)). |

## Checks and rules

| Limit | Note |
|---|---|
| An AI rule without an AI provider shows an orange "AI checks failed" badge on every finding after Check | Its step fails with the warning "AI rules skipped: no AI provider configured". Sign off and Approve are not held by it. `yars init` writes no rules, so a new data folder has none of this until someone adds an AI rule. Set a provider or turn the rule off. |
| An AI rule whose call failed holds nothing: Sign off and Approve go through, at level `error` too | The finding shows "AI checks failed" with Retry, and the service log has a `warn` line for each step taken so. Keep what must hold in pattern, built-in or script rules ([rules.md](rules.md)). |
| Submit runs no script and no AI rule | It runs the pattern and built-in rules, so it answers at once. An error a script would report does not hold a Submit; it holds Sign off and Approve once a Check found it. A Submit starts no Check: with Require Check on, the reviewer presses Check first. The author's bar still counts a script's error from the last Check as "to fix" while Submit is enabled. |
| With Require Check off, Approve and Complete run every rule in the request, up to 90 s | Also per row of a bulk Approve. With Require Check on they read the Check and run nothing. |
| With Require Check on, Sign off and Approve ask for a Check also where no rule runs for the engagement (AI is off and every rule is an AI rule, or every rule is limited to other engagements) | That Check has no steps and ends at once. |
| When the last rule is turned off, what it found in the finding's latest Check still holds Sign off and Approve, named by its message only | With no rule on, Require Check no longer asks for a run, and the latest run's results stay open, as with Require Check off. A Check clears them; so does dismissing them. |
| Stored rule results have no engagement, so neither a purge nor the deletion of an engagement clears them | They age out with the check-run retention. With Check runs at 0 days they stay until 50,000 newer ones push them out. |
| `yars lint --all` runs every script and sends the text to the AI provider each time | Stored results serve Check, MCP and the Test bench only ([rules.md](rules.md)). The plain `yars lint` runs neither scripts nor AI rules. |
| Two OpenAI-compatible endpoints serving the same model name share stored AI results | The base URL is not part of the key. |
| A Check has no time limit of its own | Each script has 10 s and each AI rule 90 s, so a Check with ten slow AI rules can take 15 minutes. It holds one of the `checks.max_running` places for that time. Cancel on the Checks strip stops it ([rules.md](rules.md)). An AI rule with more parts than fit in 90 s fails; give it a narrower `target`. |
| The AI spend limit can be passed by what is under way | A call that runs when the limit is reached ends and is counted, and so does one of each Check running at that time. |
| The AI spend limit is never reached with a provider that reports no tokens | The cost is worked out from the tokens the provider reports. Some OpenAI-compatible servers report none. |
| `yars lint --all` on the server's data folder is not held by the AI spend limit, and its calls are not counted | It calls the provider with the stored key on its own. |
| A cancelled Check holds its `checks.max_running` place until its running rule has stopped | A script is killed at once. A provider that does not close the connection is waited for until the AI time limit. |
| A Fix with AI that is cancelled keeps what it committed | Each fix is its own commit. The item it was on and the items after it get no reply, and no Check follows: press Check. |
| Fix with AI can keep a fix that brings a new result without a quote | It passes for a changed message when such a result went away with the same fix, or with one of another rule before it in the same press. The Check that follows shows the new one. |
| Admin › Rules sets `checks.max_running` from 1 to 32 | A larger number written in `.yars/config.yaml` works and shows as it is; the page's Save refuses it. |
| A rules file restored with its old size and time (`cp -p`, `rsync -t`) more than 2 s after an earlier change is not seen as a change | The engine's reload, the stored script results and a check run's "+changed" go by size and time (and by content within 2 s of a write). A plain copy or a git checkout sets a new time. |
| A run that started right after a rules save may be marked "+changed" once when nothing changed | Only when a file was written within 2 s of its start and changed again during it. Check again clears it. |
| A built-in check's configured message near the 4,000-character cut loses its detail | None of the built-in messages is that long; the whole message shows on hover. |
| The starter rule `no-double-space` does not find two spaces right after code in backticks | Its match starts at the backtick, and the rule skips code. |
| A program that a rule or export script puts into a session of its own (`setsid`) goes on when the script has ended | Everything else a script started ends with it ([rules.md](rules.md)). |

## Review

| Limit | Note |
|---|---|
| A finding with a CVSS 3.1 vector needs no reasons on a server that scores in 4.0 | The usual values are of the team's version (`cvss.standard`). The same holds for a 4.0 vector on a server that scores in 3.1. |
| A director may sign off their own finding, and a second director may then approve on that sign-off alone | The approver is someone other than the author. No third person is required. The sign-off of one author does not count for another. |
| Taking the role Reviewer or Lead away leaves the account's sign-offs and its place as a reviewer | An assigned reviewer signs off whatever the role is now, as after `yars role`. Take the reviewer off the finding. |
| A co-author taken off the list can review | The change is in the finding's history. |
| An author who handed the finding over can review it | As above. A director still approves. |
| An Approve can land while an attachment upload is being committed | The approval then stands for a file the director did not see; the upload, in verification, drops sign-offs. |
| The bulk bars (the inbox's and the findings list's) sign off and approve without a viewed version | Their rows show no finding text to have read. |
| The Inbox's bulk bar cannot withdraw findings as duplicates | The Inbox holds findings of several engagements, and a duplicate repeats one of its own. The findings list's bulk bar and the finding's page can. |
| A workflow bar opened before a change refuses a sign-off of the content the page now shows | The refusal says why, and a second click works. |
| A very long rewrite is not compared line by line | When the lines from the first to the last change of a section, old times new, are over 4 million (2,000 on both sides), History, an edit conflict and `diff_finding` show them all as removed, then all as added. The lines before and after are shown as kept. |
| History › Since my sign-off compares the finding's text only | An attachment added, replaced or removed since the sign-off is not in it, so a sign-off voided by an attachment alone offers no Since my sign-off. |
| Since my sign-off is gone for a reviewer taken off the finding's reviewers | What an account signed is kept with its place on the list. A sign-off from before the upgrade is kept only while it still stands. |
| Since my sign-off shows an empty diff when the signed version is no longer in the history | A purge rewrites the history. The base is found by its content, never by a commit's date. |
| History reads at most 32 MB of one finding's text | The first version and the newest ones are read. An older row shows the commit's subject, and its diff is a dash. Git has it all. |
| A merge of two branches that was pushed to an earlier version has no row in History | The commits it brought have theirs. Text written in the merge itself is in no row; Since my sign-off shows it. |

## Git

| Limit | Note |
|---|---|
| A clone is for reading: the server takes no push | Change a finding on the website or over MCP ([git.md](git.md#cloning-and-pulling)). |
| There is no clone of all engagements | Each is cloned alone. A clone of everything that was made with an earlier version stays on its machine, with the IDs and the findings in it. |
| A finding cannot be deleted on the website or over MCP | Withdraw it: it is then in no report. An admin of the server can delete its folder ([git.md](git.md#changing-a-file-on-the-server)). |
| A deleted attachment stays in the git history and in every clone | Redact it and purge the original before you delete it ([git.md](git.md#deleting-an-attachment)). An older text lacks the picture it shows, after Restore in History and in a retest's Original when the source is gone or not yours to see. |
| A save writes a section heading in its canonical form (`## Name`, spaces after it trimmed) | An unchanged save writes nothing, so only a real change rewrites the heading. |
| A finding that was made from a template in a clone and pushed to an earlier version can have the template's name but no version | The clone had commits of its own, which the server does not know. A finding made on the website has the version. |
| A merge of two changed copies of a template that was pushed to an earlier version is no version of it | Findings made from the template have no version until its next save. Until then an older finding is compared with one side's text, not the merged one, and Use takes that text. |
| A section, Details row or severity renamed in Admin › Structure is a new version of each template that has it | A finding made before shows `v1 → v2`, and the page it opens shows a dash: nothing but the name changed. The version does not turn yellow for it. |
| A template's placeholders are filled once, when the finding is made | A host, title or client changed later does not change the finding's text. A finding that has its template's `{{host}}` written as text on purpose cannot be submitted: write `{{ host }}` ([templates.md](templates.md#placeholders)). |
| Save as template can leave a numbered list that starts with 2 | The box Attachments takes the pictures out. An item that was only a picture goes, and the others keep their numbers. A picture written with a reference (`![login][shot]`) stays. |
| An open finding page does not follow a save of its template at once | The new version and its colour show at the next change of a finding in the engagement, or after a reload. |
| The number of a finding deleted before the upgrade to 1.1 can come back | Only when nothing in the database names it: a draft without chat, reviewers, a check or a lead. A number deleted since is kept. |
| A lead whose deleted finding's number went to another finding before the upgrade to 1.1 is linked to that one, and stays read-only | Nothing in the database tells the two findings apart. Write a new lead. |
| A clone holds the pointers of evidence, not the files | Download them on the finding page ([git.md](git.md#evidence)). |
| An attachment stored by an earlier version can have a name that Windows or macOS does not take | Such as `aux.log`, or `Shot.png` beside `shot.png`. YARS leaves it as it is. For a clone there, add the file again: it gets another name ([git.md](git.md#names-of-attached-files)). Then change the link in the text and delete the old file. |
| Deleting a finding with the last pointer to an evidence file in the data folder leaves the file on the server, and no page can purge it | Purge it first, then delete the finding. The website and MCP refuse to delete the last pointer. An admin of the server can remove `.yars/evidence/<engagement>/<sha256>`; the hash is in the deleted pointer. |
| A retest archived before the upgrade has its results in the database only | The website, exports and MCP on the server show them; a clone does not. Reopen the engagement to write them into the files. |

## MCP

| Limit | Note |
|---|---|
| MCP over HTTP has no OAuth protected-resource metadata | YARS has no authorization server to name; the bearer token is described in [mcp.md](mcp.md). |
| Argument names a tool does not know are ignored | Refusing them would break working clients. |
| `transition`'s `base` covers `finding.md`, not the attachments | Send `attachments_base` too, the `attachments_hash` from `read_finding`: a changed attachment is then refused. Without it the change is not refused; in verification it drops sign-offs anyway. |
| `set_field assets` takes the port as a string | An agent sending a number is refused with the format and corrects it. |
| No MCP tool writes rules | An admin writes them on **Admin › Rules**, or imports a rule pack there: an agent can write that file ([rules.md](rules.md#starter-rules-and-rule-packs)). |
| An image or a text file added over MCP (`add_attachment`) is not redacted | The website opens Redact before it sends one; an agent sends the file as it is. Take secrets out of it before it is sent, or redact it on the website after: the original then stays in the history until it is purged. |
| An `idempotency_key` stays taken for 24 hours when the server stopped between the call's write and its answer | A retry is `busy` until then, never a second write: whether the write was made is not known. Read the finding, the chat or the team board (`list_leads`, `read_lead`), then go on with a new key. |
| The number of a revoked token can come back | A token's number is the next free one: after the newest token is revoked, the next one made gets its number. History and the chat then show that number on both tokens' writes; Admin › Activity names the account of each, also where the token is revoked. |
| A token limited to some engagements cannot create an engagement or a retest | The new one would be outside the token's engagements. Use a token for all engagements. |
| `diff_finding` gives at most 2,000 lines | The changed parts share them. Kept lines far from a change are left out first, then the end of a part; with `full: true` only the end. `lines_more` counts what is missing. Read the rest with `read_finding` or on the History page. The limits of History and of Since my sign-off hold for it too: it answers `unread` where the page shows a dash. |
| `read_lead` gives at most 200 entries of a thread | The first and the newest 199; `messages_more` counts those between. The team board shows more of them. |
| The team board does not show that a lead or a message came through a token | It names the account. The notice of a mention names the token, and Admin › Activity has a row for each write. |
| The file of an export is not in an MCP answer | `get_export` gives its address, which the token opens within 10 minutes ([mcp.md](mcp.md#the-file-of-an-export)). An assistant that can make no web request leaves it to you: it is on the Export page too. The text in the file is not marked as written by other people. The Full export is on the website only. |
| The export history does not show that a token sent | It names the account. Admin › Activity has a row `mcp.export` with the token for each. |
| Admin › Activity has no row for the download of an export's file | As on the website. The service log has the request, with the account and the number of the token. |
| A commit that was pushed to an earlier version can carry the trailer `Via: token #12` | History then shows `#12` on it, as it shows any author name such a commit has. Only a write over MCP gets the chat row's number and the audit row. |
| A Check finished notice has no token mark | It names who started the run, also when a token started it: the run keeps no token. A webhook's payload names the account only. |

## Export

| Limit | Note |
|---|---|
| The findings list, the Overview and `list_findings` do not show a finding whose `finding.md` cannot be read | Export has it, marked `Unreadable` ([exporters.md](exporters.md#parts-that-cannot-be-read)). `yars check` names it with the reason, and so does the line `skip finding` in the service log. |
| Some pandoc builds cannot write docx under `--sandbox`; the fallback runs without it | The text pandoc gets is already cleaned: raw HTML is escaped, and there are no pictures but those of the findings and the report sections. A static pandoc release keeps the sandbox ([deploy.md](deploy.md)). |
| Sending to Confluence and Jira was tested against fake servers only | The fakes follow Atlassian's documentation: Confluence Data Center 7.19 and 10.2, Jira Data Center, and the Cloud APIs of December 2026. Unconfirmed on a real one, above all where a self-hosted Confluence lists an attachment's comment, which its documentation leaves open: if YARS does not find it, every send uploads the page's pictures again and leaves those no longer shown. |
| An upload that fails leaves a new Confluence page empty | The page is remembered, and the next send fills it. Where nothing is remembered (`yars export` without the server's database), the next send is refused for the title: remove the empty page first. |
| Jira Cloud's search can lag behind a new issue | It only matters where no issue is remembered: with `yars export` without the server's database, or after a send that was cut off before Jira's answer arrived. A second send right after such a first one can make a second issue. |
| `yars export` does not wait for a send that runs on the server | The website and MCP wait for each other, one finding at a time. A command that sends a finding to Jira for the first time while the website does so can make a second issue. |
| How a real Jira shows a finding's text was not tried | YARS escapes it by Atlassian's public pages on the wiki notation. They leave open: whether a mark in the middle of a word is markup (YARS leaves `_`, `-` and `+` between two letters or digits as they are); whether an escape holds inside inline code; whether Cloud reads `&#92;`, which YARS writes for a backslash before anything but a letter or digit; what a numbered list in a bulleted one (`*#`) looks like; and what `@name` does when it is not typed in Jira's editor. A few character pairs, such as `:)` or `(x)`, can turn into icons, and a word such as `SEC-12` into a link to that issue. An invisible character stands before `h1.` or `bq.` at the start of a line when a space follows; a host such as `h1.example` has none. Text in a code block is not touched ([exporters.md](exporters.md#jira-text)). |
| Some numbered steps are plain text in a Jira issue | Jira counts a list by itself, and by Atlassian's page an empty line can end it. A list with an empty line, code, an HTML element or a second paragraph between its steps, one that does not begin at 1, and one with a step that has no text or begins with another list have their numbers written out as the pages count them, and the steps are not set in. Only a step whose mark stands alone on its line, or that is a table or a code block, keeps its number as typed: with every step typed as `1.` it says 1. Two numbered lists with only an empty line between them, such as `1. a` and then `1) b`, stay Jira lists, and Jira may count on ([exporters.md](exporters.md#jira-text)). |
| A quotation (`> said`) and a backslash at the end of a line stand as typed in a Jira issue | The reports show a quotation and a line break. |
| A code block that begins on the line of a list's mark, as in `` - ```sh ``, is not read as code in a Jira issue | The text behind it becomes code instead. Put the block on a line of its own under the item. |
| The Jira attachments were tried against a fake server only | Unconfirmed on a real Jira: that `!name!` and `[text\|^name]` show the file, also while two files have one name; how an issue lists its files; the answers of Data Center to an upload; the permission to delete; and the search address of Cloud at another host than `atlassian.net` ([exporters.md](exporters.md#jira-attachments)). |
| A send does not wait by itself when Confluence or Jira answers that it had too many requests (429) | The send stops there, and an issue can have some of its files only. The error says how long to wait when the service does; Retry sends the rest ([deploy.md](deploy.md#confluence-and-jira)). |
| The status of Jira issues was tried against a fake server only | Unconfirmed on a real Jira: the form of the answer on Data Center and Cloud, the keys of the categories (`new`, `indeterminate` and `done` are expected; any other key gives a plain tag), and the answer for an issue the account may not see ([exporters.md](exporters.md#jira-status)). |
| The status of a Jira issue is up to 15 minutes old | The server reads at most 500 issues in 15 minutes, one after the other, and asks one Jira for 5 minutes at most: with more issues or a slow Jira it takes longer. After 20 answers 403 in a row a destination waits for the next time. A done or missing issue, and one of an archived engagement, is read once a day. |
| The last status of a Jira issue stays when its destination is removed, renamed or pointed elsewhere | It is not read any more, and nothing marks it as old. Send the finding again to the destination it has now. |
| An issue that Jira does not find may be there | Jira answers 404 for a deleted issue and for one that the account of the key may not see. Atlassian documents this for reading an issue, and on Cloud for changing one; it was not tried on a real Jira. YARS shows `not found` beside the issue, and a send whose key does not see it makes a second one and says so. Give the account Browse projects in the project ([deploy.md](deploy.md#confluence-and-jira)). |
| A Jira issue gets its text before its files | Until a failed upload is sent again with Retry, the issue names a picture it does not have. |
| An upload whose answer is lost leaves a copy in the Jira issue that YARS does not know | The next send uploads the file again. Delete the extra copy in Jira. |
| A restored database does not know the files sent to Jira after its backup | The next send uploads them again and leaves the earlier copies: delete them in Jira. The same holds for a destination whose file got another name, address or project. |
| Files sent to Jira stay when they are not sent any more | Turning `attachments` off, removing the destination, or moving, merging, withdrawing or deleting the finding or its engagement deletes nothing in Jira. |
| A Jira issue can have fewer affected assets than the finding | Jira takes 32,767 characters in a description. The last row then says how many are left out, such as `+120`; the reports and the CSV have them all. YARS does not know a limit that an admin of Jira changed. |
| A file larger than Jira takes fails the finding | An admin of Jira sets that size. Make the file smaller, or do not use it in the text. |
| `yars export` without the server's database sends no files to Jira | It could not tell later which files are its own. The text names them, as without `attachments`. |
| A Jira destination at `api.atlassian.com` links to the gateway | The issues are made and updated, but their links do not open in a browser. Use the site's address with an API token without scopes for links that do. |
| A Confluence push updates only the page it made before | The page is remembered per destination, engagement and finding; a push of several findings (`yars export`) has one page of its own. With no page remembered, or when it was deleted or moved to another space, a new page is made. Confluence refuses that when the space has a page of the same title: rename or remove that page. `yars export` without the server's database remembers nothing. |
| Text behind an HTML element at the start of a line stays as typed, `**bold**` too | The finding's page and the reports show it as raw HTML: up to the next blank line, and behind `<script>`, `<pre>`, `<style>` or a `<!--` without its `-->` up to its end or the end of the section. Write the element as code: `` `<script>` ``. |
| The text of a picture lacks what stands in angle brackets | Of `![the <svg> file](attachments/a.png)` the finding's page and the reports have "the file". One sees it where the picture is missing. A Jira issue has all of it. Write `\<svg>` or `` `<svg>` `` in such a text. |
| A picture over 64 megapixels is left out of the PDF and the Word report | It shows as `[image removed: …]` there and in the preview; the other downloads and destinations keep it. A full-page screenshot 2880 pixels wide is one past 23,301 pixels of height: cut it in two. |
| A table of more than 60 columns runs off the PDF's page | The columns past the margin are not on the page. The Word report and the preview have them all. |
| A table row higher than a page is cut at the foot of the PDF's page | A row does not go on over the next page. Put a long text or a tall picture under the table instead. The Word report and the preview have them all. |
| More than nine bulleted or nine numbered lists in each other, or more than nineteen lists and quotes in all, stop the PDF | The error is LaTeX's `Too deeply nested` and does not name the finding. A code block in the last level still works. From the fifth numbered list in each other on, the numbers begin at 1, whatever the text says. The Word report and the preview have every level. |
| A report made in the background is kept in memory | A restart loses the PDFs and Word reports, and every export over MCP, queued, being made or waiting for their download. Over MCP the `idempotency_key` of a lost export stays taken: use a new one ([mcp.md](mcp.md#retries)). The file is for the pressing account and its MCP tokens alone, for 10 minutes ([deploy.md](deploy.md)). An issued report is kept on the server once it is made. |
| An issued version is one file, a PDF or a Word file | For the other format, issue the next version. |
| A purge leaves the files of issued reports as they were sent | The purge page names the versions with the finding. For a report picture it names every version: YARS does not know which show it. Only the newest version can be removed (**Export**, Issued): to remove an older one, remove the newer ones first. |
| Issued reports of the old engagement keep a moved finding under its old number | They stay as they were sent. The Move page names the versions. After the move the purge page of the new engagement does not name them. |
| The commit of an issued report can be gone | A purge rewrites the history. The file stays. |
| An issued report cannot be made again from its commit | The brand, the structure and the names of the severities are not in that commit. The stored file is the record. |
| A power loss right after Remove can bring the version back without its file | `yars check` names it. Press Remove again. |
| Reports are issued on the website only | No MCP tool and no `yars` command issues or removes one. |
| The Full export has no issued reports | Download them on Export. |
| Admin › System › Current state and `yars status` do not show the reports being made | The page that pressed shows its own; the log has one `export job ended` line for each. |
| The report's first chapter is headed "Executive summary" whatever the first report section is called | The first report section that is no appendix (Admin › Structure) is the summary: its text stands above the severity counts. The others that are none open "Scope and overview". |
| The letter of an appendix can change | An appendix without text, or with an HTML comment alone, is not printed and takes no letter. Once it is written, those after it move on by one: a text that says "see Appendix B" does not follow. Issued reports stay as they are. |
| A text that says "see F-002" names no finding of a report | A report numbers its findings 1 to N, and an ID in a section stays as it was written. Write the finding's title instead ([exporters.md](exporters.md#finding-numbers)). |
| Issued does not say how many withdrawn findings a version lists | Admin › Activity does ([exporters.md](exporters.md#withdrawn-findings)). |
| The appendices are the same for every engagement | Leave one empty to leave it out of an engagement's report. |
| The contents of a Word report have no page numbers until **Update Table** | Only Word knows its pages. Its contents have the headings and links to them; a right click on them, or F9, adds the numbers. |
| The preview has no page numbers, and no page break within a finding | A page of it is as long as what it holds. The PDF breaks it and numbers the pages. The fonts differ when the server has no IBM Plex for the PDF. |
| YARS comes with no language but English | Upload a file with the words of another one under **Export › Brands** ([git.md](git.md#languages)). There is no page to write it. |
| A CSV holds no section text | Use JSON or SARIF for the full text ([exporters.md](exporters.md#data-formats)). |
| The JSON names the author, the co-authors, the finders and the reviewers and holds the notes of the assets | The CSV and the SARIF do not. Read it before it goes to a client. |
| A data file names attached files and does not hold them | The Full ZIP has them ([exporters.md](exporters.md#attached-files)). |
| Jira, script and data destinations and the website are in English | The language and the date format of a brand are for its reports, the HTML downloads and Confluence. |
| A date in a report is digits only | No format has the name of a month. |
| The PDF breaks words by the rules of English | In another language a word can break at a wrong place. |
| The Confluence HTML and a destination with a template of its own carry nothing of a brand but its language and date format | PDF report, Word report, the preview and a pandoc destination of format `pdf` or `docx` without `template` do ([git.md](git.md#brands)). `report.html` in the Full ZIP has the name, the logo and the classification, not the colours. |
| The overall risk is not in the HTML ZIP, Confluence, Jira, and a pandoc destination with a template of its own or of a format other than `pdf` and `docx` | They have no cover and no summary. PDF report, Word report, the preview, `report.html` in the Full ZIP and a pandoc destination of format `pdf` or `docx` without `template` have it, and a script destination and the JSON file get it as `engagement.risk`; the CSV and the SARIF do not have it ([exporters.md](exporters.md)). |
| A finding added after the order of findings was saved stands after the others | On the Report tab, move it and save again ([git.md](git.md#order-of-findings)). |
| A retest starts without an order of findings | Its findings go by severity until the team sets one. |
| A retest starts without the report sections' pictures | Its report sections start empty too. Add the pictures again on its Report tab. |
| A retest starts without the source's test coverage | No test has a state, and its report has no such chapter. Set them on its Coverage tab. |
| The test coverage of a report always counts every chapter of the guide | The client sees how many tests a chapter has and how many have a state. The tests without one are not listed. |
| The names of the tests are in English in every report | They are the guide's. A language file has the headings and the states ([git.md](git.md#languages)). |
| The test coverage is not in the CSV, the SARIF and Jira | They hold findings. The JSON file and a script destination have it ([exporters.md](exporters.md#stdin)). |
| The Report tab does not refresh itself | A picture a colleague adds shows after a reload, or once you add one. |
| An order of findings that is not saved is not kept as a draft | It is lost when the session ends or the page is left. |
| A long word in a brand's name can run off the cover of the PDF | A name breaks only between words. A word of about 30 letters fills the line; beside a classification of 40 characters, one of about 22. A logo takes the name's place. |
| The classification `false`, in any case, prints nothing in the PDF, and `TRUE` prints `true` | pandoc takes those words for no and yes. The preview shows them as written. |
| A letter that the PDF's font does not have is missing there, without an error | The font is IBM Plex when the server has it, else TeX Gyre Heros, which has no Cyrillic or Japanese. The preview shows every letter. |
| On a server with neither IBM Plex nor TeX Gyre Heros the PDF prints some characters as others | A straight quote as a curly one, a backtick as a quote, and `<<`, `>>`, `,,`, `` ?` `` and `` !` `` as one character each. Text in code is right. Install one of the two fonts ([deploy.md](deploy.md)). |
| Deleting the brand `default` is not refused when engagements print it without naming it | Their reports have YARS's own cover from then on. Export › Brands says how many they are before it deletes it. Deleting a brand an engagement names is refused. |

## Webhooks and mail

| Limit | Note |
|---|---|
| A webhook with a list of engagements gets nothing of an engagement made later | Only All engagements takes new ones, so only such a webhook gets `engagement.created`. Add the engagement to the list ([webhooks.md](webhooks.md)). |
| A reply that reopens a resolved thread is a `chat.posted`, not a `chat.resolved` | `chat.resolved` comes from Resolve and Reopen, on the page or over MCP, and from a dismissal that resolves a result's thread. |
| A Check resolves and reopens its own result threads without a `chat.resolved` | The Check's `check.finished` is sent. A Check's comments and a dismissal's reason in the thread send no `chat.posted` either. |
| At most 8 webhooks are sent to at once | A sender keeps its place until its webhook has nothing due. Eight dead receivers with deliveries due (up to 50 a pass, 10 s each) hold a ninth webhook for minutes. |
| A retry of a webhook delivery can come after later events | It waits while they go on. `at` in the payload orders them ([webhooks.md](webhooks.md)). |
| `yars userdel` takes an account off every team without an `engagement.team` event | Editing or deleting a chat message, and the team board, send no webhook event either. |
| The mails waiting are kept in memory | A crash loses them. A stop gives them 10 s once the requests and checks are over, and drops the rest with a log line; so does a full queue. A mail that failed is not sent again. A token's notice whose mail was lost is not mailed again either. |
| A notice's mail can come up to a minute late | An account's notices within a minute are joined into one mail. |
| `smtp.link_only` changes mail only | The Notifications page, the Inbox and MCP's `list_notifications` keep the title and the text. A webhook keeps them unless it is set to Metadata. A link-only mail of a notice taken by email only links to its page, whose address names the engagement ID. |
| Mail without TLS goes only to a relay on the same machine | `smtp.plain_local_relay` refuses any other host. A relay on another host needs STARTTLS or port 465 ([config.md](config.md)). |
| A Metadata payload still names accounts, engagement IDs and section names | `actor`, `author`, `co_authors`, `found_by`, `engagement`, `changed` and `message.section` stay. Where an ID would name a client, choose one that does not. |

## Redaction

| Limit | Note |
|---|---|
| A redaction does not reach a retest copy the redactor may not edit (a complete or reported copy for a non-director, a retest they are not on) | Those copies are reported after the redaction and listed on the purge page. A director's redaction reaches them: open **Redact** on the masked file and press **Save**, a new box or mask is not needed. |
| A file that 1.3.0 or an earlier version redacted while the database could not be written has no **Purge** | The original is in the history. Draw one more box or mask in **Redact** and save, then purge. |
| A redaction or a purge does not reach a file already sent to Jira | The next send uploads the masked file and deletes the earlier copy. Until both are done the issue has the original: while Jira refuses the upload or the deletion, the finding shows as failed, and the file is to be deleted in Jira by hand. |
| A redaction finds retest copies by the file's git object id | That assumes the source and the retest use the same object format, as every repository YARS makes does. |
| A retest the redactor cannot see is counted under "no access" when its repository cannot be read, also if it holds none | Counted, never named. |
| The purge page lists a retest whose repository cannot be read as "(could not be read)" | It may hold the original; its own page tells. |
| Redact masks exact matches in a text | Every place with the same characters is masked. The same secret in another form (Base64, URL-encoded, in capitals, with a line break in it) stays: select that too. |
| Redact masks nothing under 3 characters | A shorter value would be masked all over the file. Select the name before it too. |
| A masked text is saved as UTF-8 | Binary data in it, such as a picture in a saved request, is changed. A byte order mark may stand in front. Without a mask the file stays as it is. |
| Redact shows the first 1 MB of a text | A mask works in the whole file. A secret that stands only after the first 1 MB cannot be selected: take it out before the file goes up. |
| A text file over 50 MB goes up without Redact | The page says so. Take secrets out of it before it goes up. |
| A PDF, pcap, ZIP or video file is not redacted, nor is a text file over 10 MB once it is stored | Take secrets out of it before it goes up. A director or a lead of the engagement can purge it from the server. |
| A PNG, JPEG or GIF that goes up without a box keeps what the camera or the program wrote into it, such as the place or the author | It is in every clone, and can be in the client's report. Take it out before the file goes up, or draw a box in Redact: the picture is then made anew without it. When the picture is stored already, purge its original too. |

## Website

| Limit | Note |
|---|---|
| On Admin › Structure a name cannot go from one row to another in one save | The page refuses the save and shows the name. Save the rename or the removal of the first row, then give its name to the other. To swap two names, use a third one between. |
| A report section taken off Admin › Structure leaves its text in the engagements | No page and no report shows it. The name added again as a new row shows it again. When the name was taken off on the page, with no new name in the same save, another section can be renamed to it: the older text is then deleted and is in the git history only. |
| Admin › Structure can refuse to rename a report section to a name that still has text in an engagement | It does so when the text may be another section's own: a new name came onto the list in the save that took this one off, the name was taken off by hand in `config.yaml` or by YARS 1.3 or earlier, or it was never on the list. Only the section that had the name itself gets the text, where it has no other. For any other, add the name as a row, save, and look at the text on the Report tab. Then take the row off, save, and rename. It also does so when the text is in no commit ([deploy.md](deploy.md#install)): git could not keep it. While the name is a row, press Save on the text too; in an archived engagement, reopen it first. Of a change by hand or by an earlier version, YARS knows which section had the name only when one name was changed at a time. |
| A rename of a report section that stops in an engagement leaves the text under the old name there | The page says where it stopped. The section is empty in that engagement until you finish the rename: remove the cause, rename the section back, save, and rename it again. |
| In the assets editor, Add row after someone else saved asks before Cancel although nothing was typed | The rows on screen are not what is saved any more; asking is the safer side. |
| An asset list of more than 2,000 rows (1,600 in a retest's copy), or one too large for a 2 MiB form, cannot be edited on the website | Its editor sends four fields a row, five in a retest's copy (the result), and the server reads at most 10,000 fields and 2 MiB of one form; Save all sends the fields of every open editor in one. The panel's Edit is off, and Edit all leaves the list closed. Change such a list over MCP. |
| A Classification list of more than 500 rows, or one too large for a 2 MiB form, cannot be edited on the website | The panel's Edit is off, and Edit all leaves the list closed. Change such a list over MCP. |
| An ID of the OWASP API Security Top 10 (`API1:2023`) has a link and no name | Its site states no licence to copy the names. A CVE has no name either, nor has a CWE that is a category or deprecated. |
| After a merge a finding can have more than 50 CWE, OWASP and CVE IDs | A merge does not stop at 50. The next Save of the list asks for at most 50. |
| A merge leaves some CWE, OWASP and CVE IDs with the merged finding | It adds none when the target's `references` is a text and not a list: that text stays as it is. An ID written by hand in another spelling (`cwe-89`) is not added either. The Merge page counts the IDs of the finding you merge, whatever the target has. Add the missing ones in the target's Classification. |
| The tables of one text have at most 50,000 cells together | A table that goes past them shows as it was typed, on the page, in the previews and in every report. The head counts, and so do the empty cells that Markdown adds to a short row. Put a longer list into an attached file. |
| A section has at most 128 KB of text, in a finding, a report and a template | A longer one is refused, on the website and over MCP, and the previews say so. A letter such as ä counts twice. Put a long output into an attached file. A section that is longer already stays: the page shows it as it was typed, the reports have it as before, and everything else of the finding can be saved. The section itself can be saved or merged once it is shorter, and Fix with AI leaves it out. |
| In the inbox, Search and Go to, a long engagement ID is cut at 96 px | Two date-prefixed IDs (2026-11-acme-webapp, 2026-11-acme-api) can look alike there. On hover, Go to shows the whole ID, the inbox and Search the engagement's name. |
| Search reads the saved text as it is written | A phrase split by `**` or a link is not found, and the name of a picture in the text is. Text in an open editor, the chat, attachments, report sections, targets, the test coverage, contacts, test accounts, templates and the team board are not searched. |
| The client's contacts and the test accounts are on the Overview tab only | They are in the server's database: no clone, report, export, search or MCP tool has them. A backup has them ([deploy.md](deploy.md#backup)). |
| Test accounts have no field for a password | **Password in** is where it is kept, such as an entry in the team's password manager. YARS does not notice a password typed there: the whole team and all directors and admins would read it, and the database is not encrypted, nor are its backups without backup keys. |
| A retest starts without the source's test accounts | Fill them on its Overview tab. New retest copies the contacts when they are ticked there; the retester sees them, also one from outside the first team. |
| The editors of the contacts and the test accounts keep no draft | They are personal data and the client's accounts, so the browser does not store them. What is not saved is lost when the page is left or reloaded. After the session ended it stays in the open editor: sign in again in another tab, then save. |
| The Overview tab does not refresh itself | A contact or a test account a colleague saves shows after a reload. |
| The Coverage tab does not refresh itself | What a colleague saves shows after a reload. Two people can save two chapters at the same time; a save over a newer one of the same chapter is refused first. |
| The Coverage tab has the tests of one guide in one release | They are those of the OWASP Web Security Testing Guide 4.2. Tests of your own cannot be added. |
| Search leaves out the findings copied into a retest | They start as the original's text. What a retester adds to a copy is not found; a retest's own findings are. |
| A retest that ends does not refresh the original's page or list | They listen to their own engagement. The result shows after a reload. It also shows on the page when the finding's text or status changes, and in the list with the next change in its engagement, unless rows are ticked or more were loaded. |
| "is editing" stays up to 150 s after an editor's tab was closed | Cancel and Save end it at once. A closed tab sends nothing; the server forgets the editor after 150 s without a sign of it. |
| The History page still scrolls when a selected change's diff is taller than the window | The list column fits the window; the diff panel has no height limit. |
| A notice about a chat message opens the finding at the top, not at the thread, when the chat is hidden, the thread is under Show older, or it is a resolved thread you hid | The link names the thread; the page has no element to go to then. Notices stored before the upgrade lead to the top too. |
| Opening a finding marks your notices of that finding read, also those you did not look at | Every notice of the finding counts as seen with its page. A part of the page that refreshes itself marks nothing. |
| What you type in an editor is kept as a draft in the browser, as plain text, for up to 14 days | It is in the browser's profile on that computer and is never sent. Save, Cancel, a confirmed Discard and Log out remove it. Save all keeps a draft that an editor offers with Restore and you did not take. On a shared computer, log out. |
| An editor that holds more than 200,000 characters gets no draft while you type | It gets one when the session expires. Save long text often. An account keeps its 20 newest drafts. |
| A details row whose name holds "passw", "token", "secret" or "api key" gets no draft | The draft leaves out every field named like a secret. The leave warning still asks. |
| The Inbox badge does not update on a page that has no live part (Admin, Settings, Search, the engagements list, Notifications, the docs) | It shows the count of the page's load. A finding, the findings list, the team board and the Inbox update it. |
| A finding merged into another is told by its withdraw reason, "merged into F-002", and the target's merge event | Its page opens the target. A finding withdrawn by hand as a duplicate opens its own page, which links to the other. Restore the merged finding, or withdraw the target, and its page opens itself again. `?source=1` on its address always opens it. |
| An editor that was open when the finding was approved, completed, withdrawn or merged cannot be saved any more | The page says what happened, and the text stays in the editor. A file sent from it is refused too. Copy the text and open the finding again, or the one it was merged into. A chat message still goes into the closed finding. |
| What you type into a finding that is moved or deleted meanwhile is not carried along | The page stays with your text and says where the finding is now, if you may see it there. It saves nothing any more: copy the text and open the finding at its new place. The draft belongs to the old address, and no page offers it again. |
| Undo in a chat reply does not go back past a new message | The chat is drawn again when a message comes. Your text, the caret and the place of the box stay; the browser's list of undo steps does not. |
| Save all sends at most 16 MiB | It carries the whole text of every open editor. A larger one is refused, and nothing is written; save each editor alone. One editor's Save sends at most 2 MiB. |
| Save all does not save a CVSS calculator left as it opened | On a finding without a CVSS vector the calculator opens at the team's standards. Its own Save writes them once all metrics are picked, 8 in CVSS 3.1 and 11 in 4.0. The impact metrics open unpicked unless the team set a usual value. Save all writes the whole vector once you change a metric, a reason or the severity. If a metric is still unpicked then, it refuses and writes nothing, the other editors included. |
| The git history of the old engagement keeps the text and the pictures of a moved finding | A move is no purge. Who is on that team, or has a clone, can still read them there. |
| The evidence of a moved finding stays on the server for the old engagement too, until it is purged in the new one | No page shows it there. The bytes are there twice on a disk without hard links, and in a backup. |
| When the engagement a finding was moved to is deleted, the finding's evidence stays on the server for the old engagement | No page shows it or purges it there. Purge it before you delete the new engagement. It goes when the old engagement is deleted, or with a purge of the same file in any engagement. |
| Redacting or purging a picture after the move does not reach the old engagement's history | A redacted picture's original is purged before a move: the Move page asks for it. Purging evidence does reach the old engagement ([git.md](git.md#evidence)). |
| A move does not change the old client's name in the text | The Move page lists where a template put it, and the engagement's name. A name somebody typed in a finding without a template is not listed ([git.md](git.md#moved-findings)). |
| A move does not change "F-002" or a full address in a text | The old address of a moved finding opens it, for who can open the new engagement. An address of its History or of a file does not. |
| A finding that somebody deletes in the engagement it was moved to does not come back | Its old address then answers as one that never was. So it does after the new engagement is deleted, unless the finding was moved on from there before. |
| A move leaves pages and issues in Confluence and Jira with the old number | The next send from the new engagement makes a new one; Confluence refuses it while the space has a page of the same title. The Move page links the old ones. |
| A renamed finding keeps its folder name | The folder (`F-001-sql-injection`) is named from the first title. The page's address is the number (`/e/acme/f/001`), so links keep working. |
| Times follow the browser's zone on the pages only | Admin › Activity and the lines of Admin › System › Log show the server's zone; a mail, an export, the text of a token notice and the command line are the server's too. A time in a tooltip is UTC and marked so. With JavaScript off every page shows UTC. |
| No account setting picks a time zone | The zone is the browser's. Two people looking at one screen share its zone. |
| "Today" on the team board is the viewer's day | A lead posted at 23:30 shows a clock to one viewer and a date to another, further east. |
| A paste or a drop of files is taken in a section's editor only, 10 files at once | Elsewhere it is the browser's own. A paste that also carries text is pasted as text: add the picture with Add file. A dropped folder is skipped. |
| Several files are stored one after the other, a commit each | On a finding in verification each one drops the sign-offs, as one file does. Redact opens for each picture and each text file; the files after it wait. A file refused in the Redact dialog (too large for the server, a lost connection) keeps the dialog open: Cancel goes on to the next. |
| An upload cannot be cancelled or resumed | Leaving the page stops it, and the file must be sent again. |
| A section saved or cancelled while a file goes up gets no link to it | The file is stored. Open the section again and press Insert. The files that still waited are not sent, and the page says how many: add them again. |
| Evidence is downloaded, never shown on the page | A PDF or a video opens in a program on your computer. |
| Make finding copies a lead's title, host, severity and first message only | The later messages stay on the team board, which never leaves the database. The finding's head links to the lead. |
| The team board does not refresh itself while something is typed or a menu is open on it | The lead can be shown as it was. A reply or a Dismiss is refused then if the lead became a finding or was changed: a message says so, and your text stays. Empty the box, or load the page again, to see the lead as it is now. |
| The team board draws at most 2,000 leads and 2,000 entries of a thread | Past that the table says how many it shows; filter or search to reach the others. |
| A lead's first message cannot be edited | Title and host can. Post a reply to correct the text. |
| A deleted chat message is gone from the chat, the kept earlier texts and the in-app notices only | An edit or a delete empties the in-app notices of every message of that writer in that thread, not only the one changed. A notification mail that was sent, a webhook delivery until it is pruned, a backup taken before and the database copy kept before an upgrade still hold the text. A leaked password must be changed all the same. |
| An edited chat message keeps its earlier texts in the database until the message is deleted | No page shows them, and the in-app notices of the message lose their text at the edit. Delete the message to remove the kept texts. A mail that was sent, a webhook delivery and a backup still hold the first text. |
| Only its writer edits a chat message, and a workflow event, a check's thread and an AI reply are nobody's to edit or delete | A director or a lead of the engagement deletes another account's message; the chat then says `Deleted by` with their name. |
| An edit of a chat message notifies nobody and reads no `@name` | Names are read when a message is posted. |
| YARS reads no scanner's file | An assistant or a script can write the findings over MCP ([mcp.md](mcp.md)). |
| After the login a page is opened again, a typed form is not sent again | The login comes back to the page the form was on. The reasons of the workflow bar stay in their box; other forms are filled again. |

## Simple workflow

| Limit | Note |
|---|---|
| The workflow is chosen once, at `yars init`; a data folder cannot switch between simple and standard | `serve` refuses to start when a committed `config.yaml` disagrees with the database; an uncommitted hand edit is undone at start. |
| Every account has a director's rights: merge, move, purge, archive, deleting an engagement, retests, export setup, editing complete findings | On purpose: the simple workflow has no chain of command. Admin stays separate (the Admin pages). |
| A webhook consumer keyed on `approve` does not see a simple-workflow finding completed | `finding.status_changed` carries the action `complete` there ([webhooks.md](webhooks.md)). |
