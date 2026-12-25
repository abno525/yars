# Contributing

## Before you start

- A bug or an idea: open an issue first. Small fixes can go straight to a pull request.
- A security problem: report it in private, see [SECURITY.md](SECURITY.md).
- Use made-up data in issues, tests and screenshots. Never a real finding, client name, host, engagement ID or token.

## Build and test

Needs Go 1.27.2 or later and git.

```sh
go build -o yars ./cmd/yars
go mod tidy -diff
test -z "$(gofmt -l .)"
go vet ./...
go run honnef.co/go/tools/cmd/staticcheck@v0.8.2 ./...
go test ./...
```

CI runs the same commands on every pull request. staticcheck is pinned to the version CI uses (release 2026.2.2); its checks are set in `staticcheck.conf`. The tests make git commits, so git needs a name, an email and `main` as the default branch:

```sh
git config --global user.name you
git config --global user.email you@example.com
git config --global init.defaultBranch main
```

The tests that make real PDF and Word reports need `pandoc`, `xelatex` and `pdftotext`, and skip without them. With `YARS_REPORT_TOOLS=1` they fail instead:

```sh
YARS_REPORT_TOOLS=1 go test ./internal/export/
```

CI runs that on `master` and by hand, not on pull requests. When you change a report, run it yourself. On Ubuntu the packages are those of the job `reports` in `.github/workflows/ci.yml`; on another system see [docs/deploy.md](docs/deploy.md) for what LaTeX needs.

The whole test run is heavy. While you work, run the package you touched: `go test ./internal/rules/`. A test of the stylesheet reads it as rules through `styleSheet(t)` (`internal/web/cssrules_test.go`), never as text.

## Pull requests

- One change per pull request.
- A fix comes with a test that fails without it.
- Commit messages say what is now true: `fix(web): the switch keeps its size`.
- Behaviour that changes is changed in `docs/` too.
- A module added or updated in `go.mod` is changed in `NOTICE` too, with its licence. A test compares the two.
- Add a line to [CHANGELOG.md](CHANGELOG.md) under the release not yet out: the top section when its heading says `(unreleased)`, else a new `## <next version> (unreleased)` above it.

[AGENTS.md](AGENTS.md) has the layout of the code and the rules of the pages. It is for people too.

## Release

1. Make `internal/refs/cwe.csv` anew: download <https://cwe.mitre.org/data/xml/cwec_latest.xml.zip>, unzip it and run `go run ./internal/refs/mklists <cwec.xml>` in the top folder. Put the version and date of the list's first line into `NOTICE`. A test compares the two.
2. Put the date in place of `(unreleased)` in `CHANGELOG.md`. Check the schema it names.
3. Change the last version's name to the new one in `Dockerfile`, `docs/deploy.md` (its example of `yars version` has the schema too), `docs/known-limits.md` and the tests of `docs/` that name it.
4. Merge, and wait until every job on `master` is green: the race test and the real reports run only there.
5. Push the tag, such as `v1.2.0`. `.github/workflows/release.yml` builds the files and makes a draft. Look at it, then publish it.

## License

YARS is licensed under [AGPL-3.0](LICENSE). Your contribution is under the same license.
