<p align="center"><img src="docs/assets/hero.svg" alt="YARS: pentest reports in Markdown, kept in git" width="100%"></p>

<p align="center"><b>Yet Another Reporting System.</b> One finding, one Markdown file. A web app on top.</p>

<p align="center"><img src="docs/assets/screenshot.png" alt="An engagement's findings in YARS" width="100%"></p>

## Three ways in

<p align="center"><img src="docs/assets/paths.svg" alt="Git, MCP and Review" width="100%"></p>

- **Git.** Each engagement is a repo. Clone it, write, push. The server checks every push. → [git.md](docs/git.md)
- **MCP.** AI agents write and fix findings. They follow the same rules as people. → [mcp.md](docs/mcp.md)
- **Review.** Draft → verification → signed off → complete → reported. Reviewers sign off. A director approves.

## What it does

- **Reports.** PDF, Word, Confluence, Jira, CSV, JSON, SARIF. Your logo, your colours, your language. → [exporters.md](docs/exporters.md)
- **Scanner imports.** Nessus, Burp, Nuclei, Nmap, SARIF, CSV. Pick issues, get drafts. → [imports.md](docs/imports.md)
- **Checks.** Patterns, scripts or AI read every finding against your style rules. → [rules.md](docs/rules.md)
- **Retests.** A new engagement from the old one. Each finding gets a result.
- **Teams.** Roles per engagement, two-factor login, encrypted backups. → [deploy.md](docs/deploy.md)

## Install

Download `yars` for your system from [Releases](https://github.com/abno525/yars/releases). Put it on your `PATH`.

Or run it in Docker, from a clone:

```sh
docker build -t yars .
docker run --rm -v yars-data:/data yars init /data
docker run -d --name yars --stop-timeout 75 -p 8080:8080 -v yars-data:/data yars
docker logs yars   # the setup code for the first visit
```

Or build it. Needs Go 1.27.2 or later.

```sh
go install github.com/abno525/yars/cmd/yars@latest
```

`go install` puts `yars` in `$(go env GOPATH)/bin`. Have that folder on your `PATH`.

Checksums, Docker and a service: [deploy.md](docs/deploy.md#install).

## Start

```sh
yars init data
echo 'change-me-now' | yars useradd --data data --role director --admin alice
yars serve --data data
```

Open <http://localhost:8080>. The first login asks for a new password.

## Simple mode

Working alone, or in a team of two? Skip the roles.

```sh
yars init --simple data
echo 'change-me-now' | yars useradd --data data --admin alice
```

Draft → complete → reported. Admin or not. That's all.

## Handy commands

| Command | Does |
|---|---|
| `yars help` | Lists every command. `yars --version` names the build. |
| `yars use data` | Makes `data` the default, so `--data` can go. |
| `yars new "<title>"` | In a clone: start a finding under a number of its own. |
| `yars hook install` | In a clone: the server checks each commit. |
| `yars unlock alice` | Ends a lockout after 5 wrong passwords. |
| `yars 2fa alice off` | Turns off two-factor login after a lost phone. |
| `yars users` | Lists the accounts. `yars disable alice` locks one out. |
| `yars backup --out yars.zip` | Backs up everything. Safe while it runs. |
| `yars restore --from yars.zip --data new` | Makes a data folder from a backup. |
| `yars keygen --out backup.key` | Makes a key for encrypted backups. Keep it off the server. |
| `yars check` | Checks config, database, repos and rules. Safe while it runs. |
| `yars seed --data demo` | Fills a demo folder (`--simple` too). |

The demo accounts are `dir1` (admin), `rev1` and `pen1`; with `--simple`, `dir1` (admin) and `dir2`. `seed` prints their password: a random one each run. It makes 2 engagements of 20 findings; `--engagements`, `--findings` and `--messages` change that.

## Docs

[Wiki](https://github.com/abno525/yars/wiki) · [Deploy](docs/deploy.md) · [Git](docs/git.md) · [MCP](docs/mcp.md) · [Rules](docs/rules.md) · [Config](docs/config.md) · [Exporters](docs/exporters.md) · [Webhooks](docs/webhooks.md) · [Templates](docs/templates.md) · [Imports](docs/imports.md) · [Known limits](docs/known-limits.md) · [Changelog](CHANGELOG.md)

Want to change YARS? [Contributing](CONTRIBUTING.md). AI agents start at [AGENTS.md](AGENTS.md).

## License

[AGPL-3.0](LICENSE). Run a changed YARS for others, and you share your changes with them.
