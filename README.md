<p align="center"><img src="docs/assets/hero.svg" alt="YARS: write, review and deliver pentest reports" width="100%"></p>

YARS is a web app for penetration testers. Write your findings in the browser, have them reviewed, and give the client a finished report.

It works for a team or for one person. It runs on your own server, and it is free and open source.

<p align="center"><img src="docs/assets/findings.png" alt="The findings of one pentest, with severity, status, author and reviewer" width="100%"></p>

## How it works

### 1. Write

Each problem you find gets its own page: what is wrong, what it means for the client, how to repeat it and how to fix it. Start from a [template](docs/templates.md) for the ones you meet often.

### 2. Review

A colleague, the reviewer, reads the finding, comments next to the text and signs it off. Then the person in charge, the director, approves it. Only approved findings go into the report.

<p align="center"><img src="docs/assets/workflow.svg" alt="Draft, verification, signed off, complete, reported" width="100%"></p>

<p align="center"><img src="docs/assets/finding.png" alt="A finding in review: the text on the left, the chat on the right" width="100%"></p>

### 3. Report

Press **Export** and download the report as PDF or Word, with your logo and your colours. Or send the findings to Jira or Confluence. [All formats](docs/exporters.md)

<p align="center"><img src="docs/assets/report.png" alt="Three pages of a report: cover, summary and a finding" width="100%"></p>

## What else it does

- **Your text stays yours.** Every finding is a Markdown file in git. Clone it whenever you like. [Git](docs/git.md)
- **AI agents can help.** They connect over MCP and follow the same rules as people. [MCP](docs/mcp.md)
- **It can check your style.** Set up rules that find missing parts, wrong words and secrets. [Rules](docs/rules.md)
- **It does retests.** Copy the old findings into a new test and mark what is fixed.

## Install

YARS runs on Linux and needs git. PDF reports also need pandoc and XeLaTeX, Word reports only pandoc.

**Download it** from [Releases](https://github.com/abno525/yars/releases), make it executable and put it on your `PATH` as `yars`.

**Or build it.** Needs Go 1.27.2 or later.

```sh
go install github.com/abno525/yars/cmd/yars@latest
```

It lands in `~/go/bin`. Have that folder on your `PATH`.

**Or use Docker**, from a clone of this repository. The image has no pandoc, so it makes no PDF or Word reports until you [add it](docs/deploy.md#docker).

```sh
docker build -t yars .
docker run --rm -v yars-data:/data yars init /data   # working alone? init --simple /data
docker run -d --name yars --stop-timeout 75 -p 127.0.0.1:8080:8080 -v yars-data:/data yars
docker logs yars   # shows the setup code
```

Now YARS runs, and you can skip Start. Open <http://localhost:8080>, enter the setup code and make your account.

For a team, set up a service, HTTPS and backups: [the deploy guide](docs/deploy.md#install).

## Start

**Just looking?** Fill a folder with sample findings:

```sh
yars seed --data demo
yars serve --data demo
```

Open <http://localhost:8080> and log in as `dir1`. The first command printed the password.

**For real:**

```sh
yars init data
yars serve --data data
```

The second command prints a setup code. Open <http://localhost:8080>, enter it and make your account.

**Working alone?** Use `yars init --simple data` instead. You need no reviewer: you write a finding, complete it and report it. Choose now, you cannot change it later.

`yars help` lists all commands.

## Read more

- [Wiki](https://github.com/abno525/yars/wiki): how to use YARS, step by step
- [Deploy](docs/deploy.md) and [Config](docs/config.md): run it for a team
- [Git](docs/git.md), [MCP](docs/mcp.md), [Rules](docs/rules.md), [Exporters](docs/exporters.md), [Templates](docs/templates.md), [Webhooks](docs/webhooks.md): every detail
- [Known limits](docs/known-limits.md): what it does not do
- [Changelog](CHANGELOG.md): what is new
- [Contributing](CONTRIBUTING.md): change YARS yourself. AI agents start at [AGENTS.md](AGENTS.md).

## License

[AGPL-3.0](LICENSE). If you change YARS and let others use it, you share your changes with them.
