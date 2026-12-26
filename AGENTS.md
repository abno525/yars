# For agents working on YARS

YARS is one Go program: a web app, an MCP server and a command line over one data folder. A finding is a Markdown file in the git repository of its engagement, which people clone to read. The server takes no push. Everything that is not text of a finding is in SQLite.

Read [README.md](README.md) for what it does and [CONTRIBUTING.md](CONTRIBUTING.md) for how a change gets in. This page is what the code does not tell you.

## Where things are

| Folder | Holds |
|---|---|
| `cmd/yars` | The commands. `usageText` in `main.go` lists them, `serve.go` starts the server, the accounts are in `users.go`, and most others have a file of their name. |
| `internal/store` | Every change to an engagement or a finding: rights, locks, commit and database in one place. The website, MCP and the commands all go through it. |
| `internal/workflow` | The states of a finding and who may move it. |
| `internal/gitserve`, `internal/gitrepo` | Clones over HTTP, and the wrapper around the `git` command. |
| `internal/db` | SQLite and its migrations (`migrations.go`). |
| `internal/finding`, `internal/index` | One `finding.md`, and the table of all of them in memory. |
| `internal/web` | The website: handlers, `templates/`, `static/`. No build step, no framework but htmx. |
| `internal/mcp` | The tools for AI assistants. |
| `internal/export` | PDF, Word, HTML, Confluence, Jira, CSV, JSON, SARIF, scripts. |
| `internal/rules` | Style rules. |
| `internal/program` | Runs what is not YARS's own: rule and export scripts, pandoc. |
| `docs/` | The guides. The website serves them too. |

The first line of each package's comment says what it is for.

## Commands

[CONTRIBUTING.md](CONTRIBUTING.md#build-and-test) has them all. While you work:

```sh
go test ./internal/rules/              # the package you touched
go test -run TestSaveShortcut ./internal/web/
```

- The whole run takes many minutes and a lot of memory. On a small machine: `GOMEMLIMIT=2GiB go test -p 1 -parallel 2 ./...`, and never two `go` commands at once.
- `internal/web`, `internal/store`, `internal/export` and `cmd/yars` are the slow ones: one to four minutes each.
- Tests in `docs/` compare the guides, the changelog, `NOTICE` and the release workflow with the code. Run `go test ./docs/` after any change of text.
- To see a page: `yars seed --data demo`, then `yars serve --data demo`. `seed` prints the passwords.

## Rules of the code

- **Change data through `internal/store`.** A handler, a tool or a command does not write a file, a commit or a row itself. The rights are checked there, and a second way in is a hole.
- **A rule holds everywhere.** What the website refuses, an MCP tool refuses too. Look at `internal/mcp` when you change `internal/store`.
- **A new address or MCP tool says who may use it.** Add its line to `whoMay` in `internal/web/whomay_test.go` or `internal/mcp/whomay_test.go`. The test then calls it as everybody else.
- **The state of a finding is in the database, its text is in the file.** Sign-offs and approvals belong to one version of the text.
- **A schema change is a new migration** at the end of the list in `internal/db/migrations.go`. Never edit an old one. Name the new schema in `CHANGELOG.md`.
- **The log holds no private text.** IDs and account names only: no title, text, chat, password or token. A log message is a constant string.
- **Text from others is marked in MCP answers.** It goes under `untrusted`.
- **Outside addresses are called through `internal/outbound`.** Read the vendor's documentation before you change a call to Jira, Confluence or an AI provider.
- **A comment says why**, in plain words. No ticket numbers, no plan codes, no history.

## Rules of the pages

- Labels and values only. No sentence that explains the page; that is what `docs/` is for.
- Nothing moves. A button that does not apply is disabled in its place, a message has a place of its own, and buttons of one row have one width.
- A button's colour says what it does: orange (`primary`) is the page's one main step, navy (`save`) saves or sends a panel, red (`danger`) deletes or drops something, an outline is the rest. Cancel stands left of the action.
- A column or a place that no one on the page can use is left out; one whose button comes and goes stays.
- Only the page scrolls, not a panel in it.
- Square corners, the colour tokens at the top of `static/style.css`, light and dark. No colour is written outside the token blocks.
- No inline style and no inline script: the content security policy refuses them.
- An action people use often has a key, and the `?` dialog lists it. `static/keys.js` finds a key by the button's `aria-keyshortcuts`.
- Look at a changed page in a browser, at 1296 and 1440 px and wider, in both themes. Small screens are not supported.

## Tests

- Write the test first and see it fail for the right reason.
- `internal/web` has helpers: `setup(t)` for a server with accounts, `styleSheet(t)` for rules of the stylesheet, and those in `helpers_test.go`. Look there before you write another one.
- A test runs git through `internal/testgit`: it fails when git fails, and needs no git settings of the machine.
- Scripts have no engine in the tests. They are compared as text (`script(t, "app.js")`, without a server), so try them in a browser.
- When a test pins an old look or text on purpose, change the test in the same commit and say why.

## Before you hand over

- `gofmt`, `go vet`, staticcheck and the tests of what you touched pass.
- `CHANGELOG.md` has a line for whoever runs or uses YARS, and `docs/` says what is now true. `docs/known-limits.md` lists what does not work.
- Say what you did not check.
- Do not merge, tag, release or rewrite history unless you were asked to.
- A security problem never goes into an issue, a commit message or a pull request: see [SECURITY.md](SECURITY.md).
- Client data never goes into the repository. Keep downloads, plans and scratch files in `work/`, which git ignores.
