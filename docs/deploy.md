# Deploy, back up, upgrade

Running YARS for a team: one server, one data folder, a proxy for HTTPS.

## Requirements

- **git 2.30 or later**, on the server's `PATH`. An older git lacks an option YARS reads refs with: `yars serve` and `yars init` check the version first and do not start with an older git, or without git. YARS keeps every engagement in a git repository and serves the clones itself. Removing a file from history (Purge) uses `git filter-branch`; some small images package it apart from git.
- **Go 1.27.2 or later**, to build the binary. Build with the newest patch release: it has the security fixes of Go's own packages, which end up in the binary.
- **pandoc** (optional), for the PDF, Word and other pandoc downloads and destinations. Without it, those are refused; the ZIP and Data downloads and the Confluence HTML destination still work.
  - Some packaged pandoc builds cannot load their own data files under `--sandbox`. YARS then runs pandoc without the sandbox: what it is given is already sanitised and has no pictures but those of the findings and the report sections. A static release from pandoc's website keeps the sandbox.
- **xelatex** (optional), for PDF: the report theme is a LaTeX template. It needs the LaTeX packages fontspec, xcolor, geometry, graphicx, longtable, booktabs, array, calc, etoolbox, fancyhdr, fvextra and hyperref and the font zapfding (on Debian and Ubuntu in `texlive-fonts-recommended`), and looks as designed with the IBM Plex fonts installed (else TeX Gyre). The packages soul (struck text) and multirow (table cells over several rows) are used when they are there. Without xelatex, PDFs fail with pandoc's message, and the other formats still work.

## Install

Each [release](https://github.com/abno525/yars/releases) has `yars` for Linux and macOS on amd64 and arm64, and for Windows on amd64, built without cgo. `SHA256SUMS` lists their sums. Download your binary and `SHA256SUMS` into one folder, then check and install it:

```sh
sha256sum -c SHA256SUMS --ignore-missing
sudo install -m 0755 yars-v1.3.0-linux-amd64 /usr/local/bin/yars
yars version
```

On macOS the check is `shasum -a 256 -c SHA256SUMS --ignore-missing`. The server runs on Linux. The macOS and Windows binaries are for the machine that keeps your [backup key](#backup-keys): `yars keygen` makes it, and `yars restore` opens a backup with it. To run YARS in a container, see [Docker](#docker).

To build it yourself:

```sh
go build -ldflags "-X main.version=v1.3.0" -o yars ./cmd/yars
sudo install -m 0755 yars /usr/local/bin/yars
yars version
```

`yars version` prints the version, the database schema it writes and the Go release, for example `yars v1.3.0 (schema 59, go1.27.2)`. `yars --version` prints the same. `yars help` lists every command, and `yars <command> -h` a command's flags. Built in a clone without `-ldflags`, it shows the git revision; installed with `go install` without them, the release it installed, such as `v1.3.0`.

Without a clone, one command builds the newest release. The binary lands in `$(go env GOBIN)`, or in `$(go env GOPATH)/bin` when `GOBIN` is not set.

```sh
go install github.com/abno525/yars/cmd/yars@latest
sudo install -m 0755 "$(go env GOPATH)/bin/yars" /usr/local/bin/yars
```

Settings › About shows the version, the license and a Source link. A changed YARS must offer its own source to its users: build it with `-X main.source=https://your.host/your-yars` in the same `-ldflags`.

Create the account the service runs as, its data folder and the backup folder:

```sh
sudo useradd --system --user-group --home-dir /var/lib/yars --create-home --shell /usr/sbin/nologin yars
sudo install -d -o yars -g yars -m 0700 /srv/yars
sudo install -d -o yars -g yars -m 0700 /backups
sudo -u yars yars init /srv/yars
echo 'change-me-now' | sudo -u yars yars useradd --data /srv/yars --role director --admin alice
```

The account's home is outside the data folder: rule and exporter scripts run with it as `HOME`, and anything in the data folder goes into every backup. The last line makes the first admin; the password (at least 10 characters and at most 72 bytes, as on the website) is read from standard input. A piped password is a temporary one: the first login on the website asks for a new one, and until then the account's git logins and tokens are refused. `yars passwd` follows the same rule. On a terminal, without the `echo`, both commands ask for the password twice and do not show it; a password typed there stays. Without the last line, `yars serve` logs a setup code at each start while there is no account, and the first visit to the website opens `/setup`, which asks for that code and creates the admin. Read the code in the service log (`journalctl -u yars`). A server that started with an account never opens `/setup`.

Both folders are `0700`: only the service account reads the findings and the backups. YARS writes its own folders `0700` and its files `0600`, and the commands that work on the data folder run git with a umask of `077`. A data folder made by an older YARS keeps the modes it has: a file gets the new mode when it is next saved, and `sudo chmod -R go= /srv/yars` closes the rest at once.

The umask is that of everything these commands start: rule scripts, script destinations and pandoc, as well as git. A file a script makes is `0600`, and a folder `0700`, also outside the data folder. A script whose files another account or a web server reads sets its own umask (`umask 022` at its start).

An account with the admin flag can add a rule script, and any director can upload an exporter script ([exporters.md](exporters.md#script-destinations)); in the simple workflow every account is a director. Scripts run on the server as the service account, with its `HOME`. So admins and directors can run commands on the server. Give the flag and the director role only to people who may.

The accounts from the shell. These commands work while the server runs:

```sh
sudo -u yars yars users --data /srv/yars            # name, role (not in the simple workflow), admin, disabled, created, 2fa, mcp
sudo -u yars yars disable --data /srv/yars bob
sudo -u yars yars enable --data /srv/yars bob
sudo -u yars yars admin --data /srv/yars bob on     # or off
sudo -u yars yars userdel --data /srv/yars bob
```

`yars disable` is the usual way to take access away. The account cannot log in, its sessions end at once and its tokens are refused. A change by this account that still waits for another one to end is refused too. Its name and its work stay, and `yars enable` brings it back. `yars userdel` deletes the account for good: its name stays taken and no new account gets it. What the account did stays under its name: sign-offs, chat, dismissals and check runs. It is taken off the drafts and the findings in verification it had not signed off yet. The command prints how many, and the IDs of the findings in verification that now have no reviewer. Their author or a director assigns another. It also prints the findings in verification that only deleted accounts signed off: such a sign-off stays, but an edit voids it, and then nobody can sign off again. Assign another reviewer there too.

One admin who can sign in always remains. `yars admin <user> off`, `yars disable` and `yars userdel` refuse the last one: `bob is the last admin: the admin flag stays`. Give another account the flag first. Admin › Users follows the same rule.

`yars useradd --mcp` makes an account for an assistant: it has tokens and no password ([mcp.md](mcp.md#an-mcp-account)).

For a solo reporter or a team of two, `sudo -u yars yars init --simple /srv/yars` sets up the simple workflow instead: draft → complete → reported, with no roles, reviewers or sign-off; `useradd` then takes no `--role` (`yars useradd --data /srv/yars --admin alice`), and `yars role` is refused. The workflow is fixed at init: it is written to `.yars/config.yaml` and the database, and `yars serve` does not start when the two disagree. In the simple workflow every account has a director's rights, so the Team panel does not limit who sees an engagement: every account sees them all.

A new data folder has no check rules. Add the ones you want in Admin › Rules ([rules.md](rules.md)). A file put straight into the server's `.yars/rules/` is not in git until you [commit it](git.md#changing-a-file-on-the-server) or press Save on one of its rules.

Put no file of your own into an engagement's `findings/` folder on the server. Each start of `yars serve` removes what is there and in no commit: a stop between a file's write and its commit leaves such files, and they would read as real findings. The start logs the engagement and a count.

A stop can leave a new file in an engagement's `report/` folder and in `.yars/` too, such as the first text of a report section or a new template. The start removes one that is staged (`git add`) and in no commit. It leaves the others: a person may have put the file there. The page shows such a file, but no commit and no clone has it. Press Save on it once, also without a change, and it is in git, with the script, the logo or the template it names. A language has no Save: upload its file again. Nor has a picture of the report: delete it, and add it again. **Delete**, where the page has one, makes no commit for such a file: it is gone then, and git has no copy. The same goes for a file that a Save replaces. A new brand without a logo is refused while a picture of its name is there: upload the logo with it, or take another ID.

A git that is killed while the server runs, for example because the machine has no memory left, can leave a lock file such as `index.lock`. On Linux YARS removes it at once, so the next save works. It leaves the lock when another git works in that repository, or when it cannot tell; saves there then fail until the next start of `yars serve`. YARS in a container does not see a git that runs outside it: stop the service before you run git by hand in the data folder. A power loss can leave a lock file too. The start removes one once it is 2 minutes old: no git of YARS holds one that long. A start right after the stop waits for that, up to 2 minutes, and logs that it waits. In Docker the container can read `unhealthy` until then. Do not run git by hand in the data folder while the server starts.

`yars serve` starts only on a data folder that `yars init` made: one whose `.yars/config.yaml` is in its last commit. On any other folder, such as the root of another git repository, it stops with `<dir> is not a YARS data folder` and changes nothing. A `config.yaml` that is there but not committed stops it too: each start puts the main repository back to its last commit. It also refuses a clone: a folder with a git remote and without `.yars/yars.db`. So do `yars useradd`, `yars token`, `yars backup` and the other account commands. If the folder is the server's and lost its database, put the database back from a backup, or remove the remote to start with an empty one. Without a remote, `yars serve` starts with an empty database, which has no accounts. The account commands, `yars token` and `yars backup` make none: they stop with `.yars/yars.db is missing`, as `yars check` says it. If the folder is from before YARS had a database, run `yars migrate` first. `yars migrate` refuses a folder that is no data folder, and a clone with nothing to migrate.

When `yars init` fails, for example because a hook of the project refuses its commit, it takes back what it wrote: the folder is as it was.

One `yars serve` runs on a data folder. It holds a lock on the file `.yars/yars.db.lock` while it runs. A second `yars serve` on the same folder stops at once with `another yars serve runs on this data folder` and changes nothing. The lock goes when the server's process ends, however it ends; the file stays, and is no sign of a running server. The other commands (`yars useradd`, `yars disable`, `yars token`, `yars backup` and the rest) work beside the server. They do not bring the database of a running older server up to date: a command that would have to stops with `a server runs on <dir> with an older database` and changes nothing ([Upgrade](#upgrade)). Without a server the command does it, and a start waits for it meanwhile. A start that cannot take the lock for another reason, such as a file system without `flock`, stops too.

A change to a finding is a commit, and for some changes a write to the database after it: the approval that follows a director's edit, what follows a rename in Admin › Structure, and the withdrawal of a finding that was merged into another. YARS notes such a write in the database before the commit. A server stopped between the two leaves the note, and the next start makes the write. It does so only when the finding's file is the one the commit wrote; in any other case it changes nothing and logs one line. Each write made this way is in Admin › Activity as `system.repair`. A move of a finding to another engagement that was cut off is finished by the next start, or taken back when the finding had not reached the new engagement. A finished one is there as `system.repair` too. A merge that was cut off is finished when its text is in the target: the start withdraws the merged finding. Else nothing was changed, and you merge again. After that, the start writes the retest results that 1.0 kept in the database into the findings' files; each engagement it changed is in Admin › Activity as `system.results`. A result whose commit was made just before a stop is there as `system.repair` instead, with the finding.

The database write of a merge can also fail while the server runs, as on a full disk. The page shows the error, the text is in the target, and the merged finding is still in the report. No restart is needed: the next change of one of the two findings makes that write first, and so do the same merge pressed again and Archive. It adds the text no second time.

Admin › System › Restore writes the restored folder next to the data folder, so it needs `/srv` writable by `yars`. With `/srv` owned by root, restore from the shell instead (see the restore drill).

## Run as a service

`/etc/systemd/system/yars.service`:

```ini
[Unit]
Description=YARS
After=network.target

[Service]
User=yars
Group=yars
ExecStart=/usr/local/bin/yars serve --data /srv/yars --addr 127.0.0.1:8080 --https
Restart=on-failure
# keys for Confluence and Jira destinations, the mail password and the AI
# key, under the names the settings give (the mail password and the AI key
# under names that start with YARS_); owned by root, mode 0600
EnvironmentFile=-/etc/yars/env
# the service writes to its data folder and its home, nowhere else
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=/srv/yars /var/lib/yars
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
```

With `ProtectSystem=strict` the whole file system is read-only for the service, except the two `ReadWritePaths`. The home is there because pandoc, xelatex and scripts keep their caches in it. Admin › System › Restore writes next to the data folder, which this unit does not allow: restore from the shell (see the restore drill), or add the parent folder to `ReadWritePaths`. A script that writes elsewhere needs its folder added too.

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now yars
journalctl -u yars -f
```

`--https` says a proxy in front serves HTTPS, so cookies are `Secure` and responses carry HSTS. `yars serve` takes flags only: any other word, such as `true` after `--https`, stops the start with `is not a flag`. A stop (`systemctl stop`) gives requests in flight and running checks 30 seconds each to finish. A PDF being made is cancelled at once. Then the notification mails still to go get 10 seconds, those of the requests and checks that finished in the stop too.

## Docker

The `Dockerfile` builds an image with `yars`, git and nothing else. It runs as the account `yars` (uid and gid 10001), keeps the data folder in the volume `/data`, serves plain HTTP on port 8080 and checks `/healthz`. Build it in a clone of the release's tag:

```sh
docker build --build-arg VERSION=v1.3.0 -t yars:v1.3.0 .
docker volume create yars-data
docker run --rm -v yars-data:/data yars:v1.3.0 init /data
docker run -d --name yars --restart unless-stopped --stop-timeout 75 \
  -p 127.0.0.1:8080:8080 -v yars-data:/data yars:v1.3.0
docker logs yars
```

A new volume is empty: `yars init /data` makes the data folder once, before the first start, and chooses the workflow (`init --simple` for the simple one). The first start without an account logs a setup code; `docker logs yars` shows it. Or make the first admin from the shell:

```sh
echo 'change-me-now' | docker exec -i yars yars useradd --role director --admin alice
```

Every command works this way, without `--data`: the image sets `YARS_DATA=/data`. A backup goes to a folder outside the volume, given to uid 10001:

```sh
sudo install -d -o 10001 -g 10001 -m 0700 /backups
docker run --rm -v yars-data:/data -v /backups:/backups yars:v1.3.0 backup --out /backups/yars.zip
```

With [backup keys](#backup-keys) the volume needs room for the working copies of the backup. To have them elsewhere, mount another folder and name it with `--work`.

- **Stop.** Docker gives a container 10 seconds to stop. YARS takes up to 30 for requests, 30 for checks and 10 for mail: `--stop-timeout 75` (Compose: `stop_grace_period: 75s`).
- **A host folder** instead of a volume must belong to uid 10001 (`sudo install -d -o 10001 -g 10001 -m 0700 /srv/yars`). git refuses a repository owned by another account (`dubious ownership`).
- **HTTPS.** Put a proxy in front, start the server with `--https` behind it (`docker run … yars:v1.3.0 serve --data /data --addr :8080 --https`), and set `base_url` ([HTTPS](#https)). The health check probes `http://127.0.0.1:8080/healthz`: a server started with another `--addr` or with `--tls-cert` needs its own `--health-cmd`.
- **What the image lacks.** It has no pandoc and no xelatex, so the PDF and Word downloads are off and pandoc destinations fail; the ZIP and Data downloads and the Confluence HTML destination work. It has `sh` and no other interpreter for rule and exporter scripts. Add what you need in an image of your own that starts `FROM yars:v1.3.0`.
- **Updates.** The image takes the newest Go 1.27 and Alpine 3.24 of its build day: build it again for their fixes, stop and remove the container (`docker stop yars`, `docker rm yars`) and run it again with the same volume. The upgrade of the database happens at the start, as below ([Upgrade](#upgrade)).

## PDF and Word

What pandoc makes is made in the background: the PDF report and Word report buttons, Issue, a destination of type `pandoc`, and its Retry. An export over MCP is always made in the background, whatever makes it. The press answers at once. The Destination panel shows the report's state (`queued`, `running`, `ready` or `failed`) and asks the server for it every 2 seconds until it ends. Once it is `ready`, Download gives the file; `failed` shows why. The panel shows the newest report: one made before it has its Download in History.

| Limit | Value |
|---|---|
| One PDF | 10 minutes |
| A Word report, another format | 120 seconds |
| PDFs made at once | 2 · the other formats do not wait for them |
| Queued or being made | 1 per account, 8 on the server |
| The file waits | 10 minutes, for the account that pressed and its [MCP tokens](mcp.md#the-file-of-an-export) · over 256 MB per account the oldest go first |

A press past these limits is refused with words. When a report leaves the queue its findings are read again: one that is no longer complete or reported fails it. Your account is read again too: without the team or the account it fails, a send also without the role. A send uses its destination as it is then, and fails when that was deleted. The history row is written when the report is made. A Retry takes the failed findings when its report leaves the queue: if it is refused there or a stop cuts it off, the failed send keeps its Retry. The reports are kept in memory: a restart loses those queued, being made or waiting for their download.

The server checks each picture of a PDF or a Word report in its memory, one picture at a time. One of 64 megapixels takes about 256 MB, a 16-bit PNG twice that. A larger picture is left out as `[image removed: …]`.

The Word report looks like the PDF and has the same parts. Word counts the pages itself: its contents have links, and the page numbers come with **Update Table** (right-click the contents, or F9). Text is set in Arial.

The Confluence import ZIP and the other destinations are made in the request, up to 120 seconds. So are the Data downloads. That is on the website: over MCP they are jobs, and one send to a service runs at a time; a stop of the server ends it between two findings, and the findings left over have the error `not sent: the server stopped`. The finding being sent at the stop gets 30 seconds to finish. The Full export waits up to 120 seconds to start. Its build has no time limit, and the server answers nothing until it ends: a proxy in front needs a read timeout long enough for it ([HTTPS](#https)). `yars export` makes a PDF in the command, with the same 10 minutes.

## Confluence and Jira

YARS sends to a self-hosted Confluence or Jira (Data Center, Server) and to Atlassian's Cloud. The destination's address decides which: a host that ends in `.atlassian.net`, or `api.atlassian.com`, is Cloud.

| | Self-hosted | Cloud |
|---|---|---|
| `base_url` | the address people open, with its path if it has one: `https://wiki.firm.example/confluence` | `https://<site>.atlassian.net` |
| The server's key: an access token | the token in `token_env`; the variable in `user_env` not set | not taken |
| The server's key: a user name | name in `user_env`, password in `token_env` | the account's e-mail in `user_env`, its API token in `token_env` |
| A person's own key (Settings › Connections) | the token, or `user:password` | the API token, used with the e-mail of their YARS account, or `e-mail:token` |

- **Access tokens.** Confluence takes personal access tokens from 7.9 on, Jira from 8.14 on. Make one in the profile of the account that sends.
- **API tokens with scopes** work at Atlassian's gateway: set `base_url` to `https://api.atlassian.com/ex/confluence/<cloud id>` or `https://api.atlassian.com/ex/jira/<cloud id>`.
- **Certificate.** Only `https` addresses are taken; plain `http` goes to `localhost` alone, such as an SSH tunnel. The certificate must be one the YARS server trusts: add a firm's own authority to the system's certificates.

| The send fails with | Look at |
|---|---|
| `the key was sent as a personal access token` | the token, and the version of the service; for a password, the user name is missing |
| `the key was sent with a user name` | the name and the password; the access token of a self-hosted service goes without a name |
| `the service asks this account for a CAPTCHA` | sign in once as this account in the browser, then send again |
| `too many requests: wait 30 s` | nothing: wait that long, then Retry. The rest of the send is not sent: `not sent: the service asked for a pause` |
| `a web page, not the API's answer` | `base_url`, its path, and a sign-in page (SSO) in front of the service |
| `there is no space SEC that the account can see` | the space's key, and the account's permission to view it |
| `confluence upload of F-003-shot.png failed: HTTP 404` | the size limit of attachments: Confluence answers a larger one so |
| `redirect to <host> refused` | `base_url`: set it to the final address |

A destination sends its key and the findings to its own address only. A redirect to another host, another port or from `https` to `http` is refused. So is one on the same address that turns a write into a GET (status 301, 302 or 303), as the text would not arrive: `redirect to <host> refused: it turns the PUT into a GET`.

With the server's key of a Jira destination set, the server asks that Jira every 15 minutes for the status of the issues it made, also when nobody sends ([exporters.md](exporters.md#jira-status)). It asks only for issues that were sent.

A send of several findings reads each one when its turn comes. One that was reopened meanwhile is not sent, and none is once the engagement is archived or the sender may no longer send: the result says `not sent: …`. A finding whose text or files change while it is sent stays complete, with `not marked reported: the finding changed while it was sent`. The same holds for a file that marks its findings reported. Send it again to bring the new text there.

A finding sent to Jira again updates its issue. When Jira does not find that issue, YARS makes a new one, and the result says so: `PEN-7 was not found, a new issue was made`. Jira answers the same 404 for an issue that was deleted and for one that the key's account may not see. If the old issue is still there, there are two now: give the account the permission Browse projects, and close one of them.

When two people send the same finding at the same time, the second send waits for the first one's page or issue and updates it. When the first send has marked the finding reported by then and the destination takes only complete ones, the second one does not send it: `not sent: F-001 is reported; the destination takes complete`. It waits for that finding alone, not for the whole send of the other.

`yars export` holds to the same, but for the wait: it does not know of a send that runs on the server. It prints the address of each issue it made or updated and goes on after one that failed; it ends with exit code 1 then. `--mark --as <account>` marks what arrived: the account is a director or a lead of the engagement. Nothing of an archived engagement is sent or marked. A file can still be made of it.

In the server's data folder, each export of the command has a row in History on the Export page, by `cli`, with what became of each finding. The webhooks get its `export.sent`, and the change of status of a finding it marked: the running server sends them within seconds, a stopped one when it starts. A command that is refused before it exports, or a file that Ctrl-C cuts off, has no row. Retry on such a row sends as the website does: with each author's own key, and to Confluence one page for each finding.

### Confluence pages

A Confluence destination with a `base_url` publishes through Confluence's REST API. From the website each finding gets a page of its own. `yars export` does the same for a single finding; several go on one page, with the report sections and their pictures. A later send updates the same page.

The pictures become attachments of the page and show where they stand in the text. Each is named after its finding and file, for example `F-003-shot.png`, one of a report section `report~shot.png`. Of two pictures with one name the second gets a number, `F-003-shot-2.png`. A send uploads only the pictures that are new or changed: the attachment's comment holds the file's SHA-256.

A picture that is no longer in the page's text is deleted from the page once the new text is written. This covers a picture taken out of a finding, a finding renumbered, and a finding no longer on a `yars export` page. Confluence Cloud moves it to the space's trash. Attachments added in Confluence by hand stay.

The account behind the key needs permission, in the space, to view it, add pages, add attachments and delete attachments. Without adding, a send with pictures fails with `confluence upload of F-003-shot.png failed: HTTP 403 …`. An existing page then keeps its old text; a new one stays empty. Without deleting, a send that drops a picture fails with `confluence delete of F-003-shot.png failed: HTTP 403 …`. The page then has its new text, and the picture stays attached until it is deleted in Confluence.

The Confluence HTML download has no page to attach to: its pictures stay inside the file.

### Files

`yars export` writes a file destination's result to `--out`, or to the engagement's name in the current folder, readable by you alone (`0600`). It does not replace a file that is there: `--force` does. A device or a pipe (`--out /dev/stdout` into a pipe, `/dev/null`, a FIFO) is written into, with or without `--force`.

## HTTPS

Put a reverse proxy in front, or let YARS serve TLS itself.

**Caddy** (gets and renews the certificate):

```
yars.example.com {
	reverse_proxy 127.0.0.1:8080
}
```

**nginx:**

```nginx
server {
    listen 443 ssl;
    server_name yars.example.com;
    ssl_certificate     /etc/ssl/yars/fullchain.pem;
    ssl_certificate_key /etc/ssl/yars/privkey.pem;

    # YARS sets its own limits (a restore upload up to 16 GiB, an attachment
    # up to attachments.evidence_max_mb in config.yaml); bodies pass through
    # unbuffered so they reach it as sent
    client_max_body_size 0;
    proxy_request_buffering off;

    # Load more, Preview and Issue have an address that names each finding;
    # nginx answers 414 to one over 8 KB without this. Of several servers on
    # one port nginx can take the value of the default server: put it there too
    large_client_header_buffers 4 64k;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto $scheme;
        # the client's address, for the failed-login lines of the service log
        proxy_set_header X-Forwarded-For $remote_addr;
        # Run integrity (git fsck) and a Full export being built answer
        # nothing for a while
        proxy_read_timeout 1h;
    }
}
```

The proxy must keep the `Host` header: YARS refuses cross-origin form posts by it. YARS does not read `X-Forwarded-Proto`. The clone and MCP addresses on the pages come from `base_url` (below). Without `base_url` they use the request's `Host` header, with `https` only when the server runs with `--https` or a certificate; `yars serve` then logs at the start that `base_url` is not set. The live-update stream asks nginx not to buffer it (`X-Accel-Buffering: no`) and sends a ping every 25 seconds.

A clone or a pull whose client sends nothing for two minutes is cut. git then prints `RPC failed; HTTP 408`, and the log has one `warn` line.

Set the address people use in `.yars/config.yaml`, so links in mail and webhooks are whole and the pages show the right clone and MCP addresses:

```yaml
base_url: https://yars.example.com
```

Commit the change after you made it ([git.md](git.md#changing-a-file-on-the-server)): each start puts the data folder back to its last commit.

**Without a proxy:**

```sh
yars serve --data /srv/yars --addr :443 --tls-cert /etc/ssl/yars/fullchain.pem --tls-key /etc/ssl/yars/privkey.pem
```

Binding port 443 needs `AmbientCapabilities=CAP_NET_BIND_SERVICE` in the unit, and the `yars` account must be able to read the key. The certificate is read at the start: restart the service after renewing it. A certificate that does not load stops the start before anything changes.

## Roles on an engagement

An account has one role for everything: pentester, reviewer or director. On an engagement's team it can have a higher one, for that engagement only: **Settings › Team › Role** on the engagement. The simple workflow has no roles.

| Role | In that engagement |
|---|---|
| As account | The account's own role |
| Reviewer | Can be assigned as a reviewer, and does what a reviewer does |
| Lead | Has a director's rights: approve, reopen, edit complete findings, merge, purge, delete another account's chat message, issue and take back reports, export every finding, the settings, archive and reopen. Adds and removes members and makes them Reviewer |

- The higher of the two roles counts. A director stays one with Reviewer. The **Set state** menu of the findings list has the entries of both roles.
- Directors and admins give and take Lead. A lead cannot change or remove a lead, themselves included.
- **What needs a director's account:** a retest, deleting an engagement, brands, languages and destinations. A new engagement needs a director's or an admin's.
- **Moving a finding** touches two engagements: a lead moves it only when they lead both.
- A lead does not sign off or approve alone. An approval needs the sign-off of an assigned reviewer other than the approver, as with a director.
- The role holds on the website and over MCP. It gives a token no action the token does not have.
- A role that is taken away ends at once, also for a page that is open, a report that waits and a change that waits for another one to end. Sign-offs and assignments as a reviewer stay: take the reviewer off the finding too.
- Who is removed from the team and added again is there as account. A retest takes the team with its roles.
- The Inbox shows a lead what waits for approval in their engagements. Its bulk bar is for directors by account; a lead uses the one in the engagement's findings list.
- What a lead can approve or mark reported leaves the Inbox of the directors who do not lead there, and its number in the top bar. **Led by others** at the top of a director's Inbox shows it, with the same bulk bar; **Check stale** then takes the findings shown. A director may still do all they could before.
- A finding stays with the directors when no lead can take it: the lead's account is disabled, or the only sign-off is the lead's own. A director who is a reviewer of it has it under Awaiting my review until they sign off.

Admin › Activity has `eng.member.role` for each change, such as `bob: lead`.

## What admins see

**Admin › Users › Admins see every engagement** is On or Off. It is Off in a new data folder. A folder from before 1.1 has it On until an admin changes it. The simple workflow does not have it: everyone sees every engagement.

Off, an admin who is no director sees the engagements whose team they are on, as a pentester does: on the website, over git and over MCP. A director sees every engagement either way.

- The admin pages stay. The admin still creates an engagement, is on its team, and changes the team of the engagements they see.
- The Test bench runs on the engagements the admin sees. Structure and **Admin › System › Database and files** name the findings the admin sees and count the rest: `3 in other engagements`. When a check of **System** or a change in Structure stops at an engagement the admin does not see, the page says `another engagement` and not which.
- Webhooks, Tokens, Activity, a downloaded rule pack and, under System, Current state and Log still show the IDs of all engagements. Activity leaves out the reason of a dismissed check result and the name of a purged file where the admin does not see the engagement.
- **Engagements › Deleted** is for directors then.

It keeps client data off an admin's pages. It does not stop an admin who wants to read it ([known-limits.md](known-limits.md#install-and-operation)). An admin can also make themselves a director: every other director then gets the notice **New director**, and Admin › Activity has `user.role`. A change of the switch is there as `setting.admin_sight`.

## Sessions

A login ends when it is not used for the number of days set under Admin › System › Retention (Sessions): 14 by default, and 0 means 14 too. It ends 30 days after the login at the latest, however much it is used. The session cookie lives as long as its session.

## Two-factor login

Each account can turn it on: Settings › Two-factor login › Set up. Scan the QR code with an authenticator app, or type the key into it by hand (time-based, 6 digits, 30 seconds), then type the app's code and your password. Your other browsers are signed out. YARS shows ten recovery codes once: keep them apart from the phone. Each logs in once in place of a code. New codes replaces them all.

After that the login asks for the password, then for a code. A code works once. Five wrong passwords or codes in a row lock the name for 15 minutes; the right password does not clear the count, a good code does. Git cannot ask for a code: it needs a Git token as the password ([git.md](git.md)). Tokens are never asked for a code.

- **Lost phone.** Log in with a recovery code. Then turn two-factor login off and set it up again; each of the two asks for the password and a code. Where it is required it cannot be turned off: see A new phone below. Without recovery codes an admin presses Reset 2FA in Admin › Users.
- **The only admin lost the phone.** On the server: `sudo -u yars yars 2fa --data /srv/yars alice off`. In Docker: `docker exec yars yars 2fa alice off`. It works while the server runs. The password alone logs in again, and the account's sessions end.
- **Clock.** The codes need the server's time to be right to 30 seconds. The Set up page shows it. A server clock that ran ahead and was set back refuses the codes until it has caught up; recovery codes work.
- **Backup without `--key`.** After its restore the server cannot read the apps' keys, and Settings shows Unreadable. Log in with a recovery code, or turn it off with `yars 2fa`.
- **After any restore,** press New codes: recovery codes used since the backup are good again, and a two-factor login that was reset since is on again.
- **Going back to 1.0.** It has no two-factor login: passwords alone log in again.

**Require it.** Admin › Users › Require two-factor login: **Off**, **Admins, directors, leads** or **Everyone**. Leads are the accounts with the role Lead on any engagement, an archived one too ([above](#roles-on-an-engagement)). The simple workflow has Off, Admins and Everyone. It is Off after an upgrade. Set up your own first, or Save is refused.

- An account that has to have it and has none sees only the Set up page, from its next click on, also in a browser that is logged in already. A page with unsaved text stays open and says so. It saves nothing; the text is kept as a draft in the browser, and the editor offers Restore afterwards. The account goes on once the codes work.
- Git refuses its password until then: `set up two-factor login first (log in on the website)`. Its Git and MCP tokens go on working.
- It cannot turn two-factor login off, except where Settings shows Unreadable; it sets up a new one then.
- **A new phone:** an admin presses Reset 2FA and the account sets it up anew. The only admin sets the choice to Off, turns their own off and on again, and sets the choice back.
- **The only admin lost the phone and the recovery codes:** `yars 2fa <user> off` as above. The password logs in, and the Set up page follows.
- **`.yars/secret.key` is damaged:** the server does not start and names the file. Put it back from a backup made with `--key`. Without one, delete it: the next start makes a new key. The apps' keys are Unreadable then, as after a backup without `--key`, stored AI and personal keys must be entered again, and webhooks deleted and added again.

Admin › Activity has `setting.2fa` when an admin changes what is required, `user.2fa` when it is turned on, off or reset and when new codes are made, `login.recovery` with how many codes are left, and `login.code.fail` for a wrong code after the right password. Somebody has that password: change it when it was not you.

## Retention

Admin › System › Retention has four numbers of days. A prune runs at each start of the server and then every 24 hours, and deletes what is older.

| Setting | Deletes | 0 means |
|---|---|---|
| Audit log | audit entries and the list of AI calls | keep for good |
| Check runs | finished check runs, stored script and AI results, finished webhook deliveries, notifications | keep for good |
| Sessions | logins not used for that long | 14 days |
| Archived engagements | engagements archived for that long: 0, or 30 to 3650 days | keep for good (the default) |

**Save** stores all four numbers. When another admin saved other numbers since you opened the page, it says `The retention changed since you read it` and stores nothing. What you typed stays, and a second Save stores it.

The list of AI calls is kept for at least 30 days, also when Audit log is set to fewer: the AI spend limit counts them ([rules.md](rules.md)).

Some rows stay whatever their age: a finding's latest check run, a webhook's newest delivery and a delivery still waiting. A notification nobody read is kept for at least 90 days, also when Check runs is set to fewer. The database file does not shrink when rows are deleted: the space is used again.

**Archived engagements** deletes whole engagements for good, as **Delete** does: issued reports go too, Finals among them ([below](#deleting-an-engagement)). It cannot be undone on the server.

- **The date.** The bar of an archived engagement shows the day from which it is deleted. The next daily run after it does it. No mail or notice comes before. **Due in 7 days** on the panel counts the engagements whose day is at most a week away.
- **Seven days to think.** After the number was changed, nothing is deleted for 7 days, however old an engagement is. Saving the same number again does not start them anew. A restored backup has these 7 days too.
- **A snapshot has no such days.** With a data folder put back from a disk snapshot, or a backup unpacked by hand, the first start deletes at once what is due.
- **To keep one**, reopen it. When it is archived again, its days start anew. To stop it for all, save 0.
- **Who.** Each deletion is in Admin › Activity as `eng.delete` by `yars`, and in Engagements › Deleted.

## Deleting an engagement

Only an archived engagement can be deleted, and by hand only by a director, not by a lead of it (in the simple workflow, by every account): **Delete** beside Reopen on the engagement. The page shows what goes and asks for the engagement's ID. Engagements › Deleted lists the deleted ones for directors, and for admins who see every engagement ([above](#what-admins-see)). An admin can also set a number of days after which archived engagements are deleted ([Retention](#retention)). It cannot be undone on the server. A backup from before still holds the engagement, and a restore of it brings the engagement back.

| | |
|---|---|
| Goes | its repository with the whole history, its evidence in `.yars/evidence`, every issued report in `.yars/issued`, and its rows in the database: contacts, test accounts, workflow state, chat, checks, team, team board, export history, notifications and webhook deliveries |
| Stays | a record with the ID, the type, the dates, the number of findings, who deleted it and when; its lines in Admin › Activity; the list of its AI calls, which the spend limit counts; the brand it used |
| Out of reach | clones, backups, downloaded reports, sent mails, pages in Confluence and issues in Jira; drafts in people's browsers, for up to 14 days |

- **The ID is not used again.** A new engagement or retest with it is refused. The old commits of the main repository still name it.
- **Retests stay whole.** Each has its own copies of the findings and of the evidence.
- **Copies of an upgrade.** `yars.db.before-v<n>` in `.yars` still has the engagement's rows. Delete these files by hand when you no longer need them.
- **Stored script and AI results** can quote a finding, and name no engagement. They go after the days set for Check runs. With 0 they stay.
- **A stop in the middle** is no problem: the next start finishes the deletion, or takes it back when nothing was deleted yet. When a file cannot be removed, the daily run and each start try again ([Logs](#background-work)).
- **A folder put back by hand** as `engagements/<id>` under a deleted ID is never removed by a start. It reads as archived. To get an engagement back, restore a backup into another folder.

## Backup

A git clone holds the findings only; that of an archived engagement also has a copy of its workflow state, which YARS does not read ([git.md](git.md#layout)). Accounts, workflow state, reviewers, chat and check results are in the server's database, and evidence (PDF, pcap, ZIP, video and large text files) is in `.yars/evidence` ([git.md](git.md#evidence)). The files of issued reports (PDF or Word) are in `.yars/issued`, outside git too. So back up with `yars backup`. It works while the server runs.

```
# crontab of the yars account: every night at 02:30
30 2 * * * /usr/local/bin/yars backup --data /srv/yars --out /backups/yars-$(date +\%F).zip
# and at 03:30, delete the backups older than 30 days
30 3 * * * find /backups -name 'yars-*.zip*' -mtime +30 -delete
```

(cron needs the `%` escaped.) Add `--key` to include the key that decrypts the stored AI and personal keys, the webhook secrets and the keys of two-factor login; keep such a backup as safe as the server. Admin › System shows the last backup and can download one.

Each backup holds every evidence file. Most of them do not get smaller in a ZIP, so plan the backup disk for their full size times the number of backups you keep. A retest's evidence takes no room of its own on the server: it is the same file as the original's. A backup and a restored folder hold it again for each retest, so they can be larger than the data folder.

Each backup also holds the file of every issued report. `.yars/issued` grows with every issue.

The client's contacts of each engagement (names, email addresses, phone numbers) and its test accounts (account, role and where the password is kept, not the password) are in the database. So each backup has them, and so have the copies `yars.db.before-v<n>` that an upgrade makes. These copies are not encrypted, and a backup is only with [backup keys](#backup-keys).

**Admins see every engagement** (Admin › Users) is in the database. Look at it after a restore: a backup from before a change has the older value. When the database is lost, a new one has On.

`yars backup` checks the ZIP by unpacking it into a folder, and removes the folder after. Where that is depends on [backup keys](#backup-keys).

Without keys the folder is `yars-verify-*` beside `--out`. That disk needs free room for the ZIP and about the size of the data folder, with each retest's evidence counted again, while the command runs; `TMPDIR` needs none. On a full disk the command stops with `not enough free space in <folder>`. A killed run can leave a folder `yars-verify-*` or `yars-backup-*` there, and the file `<out>.part`: remove them. A run for the same `--out` stops while that file is there.

With keys the ZIP and everything of its check are in `.yars/work` in the data folder, and only the encrypted file is written to the disk of `--out`. The disk of the data folder, which is the live server's, then needs the room for the ZIP and about the size of the data folder while the command runs. No backup holds `.yars/work`. A killed run leaves a folder `yars-backup-*` there. The next `yars backup` removes it after 48 hours; until then you can remove it yourself when no backup runs. It also leaves the file `<out>.part`, and a run for the same `--out` stops until you remove that.

`--work <dir>` puts these folders into another one, with keys and without. The room for the check, and with keys for the ZIP, is then needed in that folder. It must be there already, outside the data folder, and writable by the account; with Docker, mount it too. On a full disk the message names both: `not enough free space in <folder> or <work folder>`. What a killed run leaves there stays: remove it. With `--work` in the folder of `--out` the backup disk holds clear text while the command runs, also when the backup is encrypted.

A download from Admin › System is built as a file first and sent after. The file is in `TMPDIR` (`/tmp` by default), readable by the service account alone, and removed when the download ends. That folder needs room for one whole backup, evidence included; with `PrivateTmp=yes` and a `/tmp` kept in memory, that room is memory. The browser shows nothing until the file is built. One download is built at a time. With backup keys it is encrypted as `yars backup` does it, and its name is `yars-backup-<date>.zip.age`. While the file is built, a copy of the database is in `TMPDIR` too, in clear text. A server killed during a download can leave two things there: a file `yars-backup-*.zip`, encrypted or not, and a folder `yars-backup-*` with the copy of the database in clear text, also with backup keys. Remove both.

A backup that a restore would refuse for the name of a file or folder in it is not made. `yars backup` and the Backup panel then say `not restorable` and the name, such as `engagements/acme/.git: holds no HEAD`. The contents of a download are not checked: `yars backup` unpacks and checks all of it.

The Full export of an engagement is built in `TMPDIR` too. It holds the engagement's repository and all its evidence, so the folder needs room for that ZIP as well. A file attached to several findings is in it once for each. The server keeps such a file once, so the ZIP can be larger than the engagement's evidence folder. Several can be there at once, each until its download ends. A server killed meanwhile leaves a file `yars-full-*.zip`: remove it.

A backup is of one moment. It records the commit each repository was at when the database was copied, and a restore resets each repository to that commit. A change that lands while the backup is taken is not in the restored folder. A report issued in that moment can be there without its record, and one removed then can be a record without its file: `yars check` names both. A finding that is moved to another engagement in that moment is in the backup once: the copy waits for the move. A backup fails when a Purge rewrites an engagement's history meanwhile, when an engagement is deleted, or when one finding after the other is moved; `yars backup` then takes it again, up to three times. When all three fail for one and the same other reason, the message names it and does not speak of the server: that is most likely a fault of the data folder, which another run does not mend. It also fails for a repository that needs the objects of another folder (`objects/info/alternates`, from `git clone --shared`). Run `git repack -a -d` in that repository, then remove the file.

A backup on the same disk is lost with the server. Copy the files to another machine as well, for example with `rsync` from there. A backup holds every finding, and with `--key` the stored keys: a copy that is not encrypted needs the same care as the server.

### Backup keys

With backup keys every backup is encrypted, that of `yars backup` and the download from Admin › System. The server has the public keys only: it can make an encrypted backup and cannot open it. Without keys a backup is a plain ZIP. Make the key on your own machine, not on the server:

```sh
yars keygen --out backup-key.txt > backup-key.pub
```

`backup-key.txt` holds the secret key: it opens the backups. `backup-key.pub` holds the public key: it only encrypts, and may be on the server. It is one line of about 2000 characters. The public key is in `backup-key.txt` too, after `# public key:`. Copy it from there if `backup-key.pub` is lost or empty: a second run of the command empties it, and leaves `backup-key.txt` as it is. A key file of `age-keygen -pq` works too.

Turn it on:

1. Paste the public key into a field of Admin › System › Backup encryption and press Save. The panel takes three keys, and each of them opens the backups made from then on.
2. Give the backups in the crontab the name `.zip.age`: `--out /backups/yars-$(date +\%F).zip.age`. The clean-up above finds them too. An encrypted backup under a name with `.zip` restores as well: YARS looks at the content and not at the name.
3. Run one backup by hand, copy it to the machine that has the secret key, and restore it there. `yars backup` prints `encrypted to 2 keys`. Rely on the nightly backup only after that.

```sh
yars restore --from yars-2026-11-11.zip.age --backup-key backup-key.txt --data yars-restored
```

Do not take the secret key to the server for this. The restore decrypts the backup into the new folder and removes that copy at the end, so the disk needs room for the plain ZIP and the restored data.

The Restore panel of Admin › System opens an encrypted backup too: choose the file with the secret key as **Backup key**. The key is read into memory and is written nowhere. It does pass through the server, and a proxy that buffers uploads can write it to its own disk (the nginx example [above](#https) does not buffer them). If you do not trust the server with the key, restore with `yars restore` on another machine.

A damaged file is refused, and nothing of it is unpacked. The message depends on the place of the damage:

| `yars restore` | Restore panel | Means |
|---|---|---|
| `the backup is cut short or changed` | the same | the file is damaged |
| `no key in <file> opens this backup, or its header is damaged` | `wrong key, or the backup is damaged` | another key is needed, or the start of the file is damaged |
| `zip: not a valid zip file` | `not a ZIP file` | the first line is damaged, or the file is no backup |

If you are sure of the key, try another copy of the backup before you take the key for lost.

**If a key is lost.** There is no passphrase and no way round a lost key. A backup opens only with one of the keys it was encrypted to. If all of them are lost, the backup is lost: nobody can open it, YARS and its makers included. If you put a passphrase on the key file yourself and lose it, that is the same loss. YARS does not ask for such a passphrase: take it off the file before the restore.

Keep two keys, with two people or in two places, never on the server. Keep an old key as long as a backup made with it.

**When the keys change:**

- Empty all the fields and save, and the next backup is plain. Admin › Activity has each change as `setting.backup_keys`, with the start and the end of each key.
- Changing the keys does not change backups made before. Who has an old key can open the old backups.
- When a person with a secret key leaves, save the panel without their key. YARS does not do it when the account is disabled or deleted.
- A secret key that was pasted into the panel is refused and not stored, but it was sent to the server: make a new one.
- A restore brings back the keys of that day: look at them after it. A backup made before the keys were saved brings back a server without them, and its next backup is plain.

`the backup keys do not read; save them again on Admin › System` means that the stored keys are damaged. No backup is made until they are saved again, and none is plain by mistake. A download then fails with an error page, and the log has the reason.

A plain backup, such as one made before you had a key, can be encrypted by hand with the [age](https://age-encryption.org) program (1.3 or later):

```sh
age -R backup-key.pub -o yars-2026-11-11.zip.age yars-2026-11-11.zip
```

A second `-R` with another public key lets either key open the file. Leave `-a` out: YARS does not read age's text form. The plain ZIP is still there afterwards: delete it once the encrypted one restores.

### Restore drill

Try a restore now and then, on the same server, without touching the live one:

```sh
sudo install -d -o yars -g yars -m 0700 /srv/yars-restored
sudo -u yars yars restore --from /backups/yars-2026-11-11.zip --data /srv/yars-restored
sudo -u yars yars serve --data /srv/yars-restored --addr 127.0.0.1:8081
```

An encrypted backup needs `--backup-key <file>`. Do its drill on the machine that has the secret key, not on the server ([Backup keys](#backup-keys)).

A restore always goes into a new (or empty) folder and checks it before it reports success. When it fails, the folder is as it was before. Of two restores into one folder at the same time the second fails, with `another restore writes into it` or `is not empty`, and leaves the first alone. A restore takes no git hook from the ZIP, and of each repository's git config only the basic settings; the server writes its own settings at the next start. It takes no link to objects outside the ZIP (`objects/info/alternates`) either: a repository that needs one is refused. A hook or git setting added by hand on the old server must be added again. A ZIP that spells `.git` another way, such as `.GIT` or `GIT~1`, is refused: macOS and Windows open those as `.git`.

`yars restore` prints `point in time: yes` when every repository is at the commit recorded with the database. A backup written by an earlier YARS records no commits: it restores as before and prints `point in time: no (the backup records no commits)`. Its files can then be newer than its database, and a finding changed in that moment reads as in verification. `no (not reset: acme)` names a repository that was left as the ZIP holds it. The Restore panel of Admin › System shows the same as **Point in time**. The commits made after the recorded one stay in the restored repository's git folder; YARS does not read them.

Nobody is signed in on a restored server: everyone logs in again. The Restore panel says how many accounts have [two-factor login](#two-factor-login). `yars restore` says it when the backup has no key: they need a recovery code then, or `yars 2fa --data <dir> <user> off`.

A restored server does not send the webhook deliveries that waited at the time of the backup: the restore gives them up, since the live server sends them. It prints `webhooks: 2 waiting deliveries given up`, and the Restore panel shows the number as **Deliveries given up**. After the loss of the live server, send the ones you need with **Redeliver** on Admin › Webhooks. The webhooks stay on. With a backup made with `--key`, what you change on the drill's server goes to the receivers.

When the retention deletes archived engagements, a restored folder waits 7 days with it. An engagement that was deleted since the backup is there again for that time ([Retention](#retention)). To keep it, reopen it or save 0.

The Restore panel of Admin › System restores an uploaded backup into a new folder beside the data folder, and shows the command that serves it. It has two fields: **Backup key**, for an encrypted backup only, and **Backup**. The disk needs room for the upload, for the plain ZIP of an encrypted backup and for the restored data. A server killed meanwhile can leave a file `.yars-restore-*.zip` or a half restored folder `<data folder>.restored-<date>` there, the folder in clear text: remove them. The database of a plain backup is copied to `TMPDIR` for a moment, which needs room for it. A server killed then leaves a folder `yars-restore-*` there, with that copy in clear text: remove it too. An encrypted backup puts nothing there. An upload has at most 16 GB. Restore a larger backup with `yars restore`.

Open the second server (an SSH tunnel to port 8081 will do) and compare Admin › System's counts of engagements and findings with the live server's. Then stop it and remove the folder (`sudo rm -r /srv/yars-restored`).

## Disk encryption

YARS encrypts the AI and personal keys, the webhook secrets and the keys of two-factor login it stores, and their key is in the same data folder. Findings, chat, evidence, issued reports and the rest of the database are clear text on the disk. Backups are clear text too, unless you set [backup keys](#backup-keys). Encrypt the disk.

| Cover | It holds |
|---|---|
| The data folder, `/srv/yars` | everything; with backup keys also the working copies of `yars backup`, in `.yars/work` |
| The folder it is in, `/srv` | what Admin › System › Restore uploads and restores |
| The backup folder, `/backups`, and each copy on another machine | without backup keys: the ZIPs, and the working copies of `yars backup` |
| The folder of `--work` | the working copies, when you use it |
| `TMPDIR` (`/tmp` by default) | downloads of backups and Full exports, the database of a backup being restored, reports being made |
| The account's home, `/var/lib/yars` | what pandoc, xelatex and scripts keep there |
| `/etc/yars/env` | the keys and the mail password you give the service |
| Swap | parts of the server's memory |

On Linux use LUKS, at a cloud provider the encrypted disk type, with Docker the disk that holds the volume.

Disk encryption protects a disk that is stolen or thrown away. It does not protect a running server: who gets into it reads everything.

## Upgrade

Read the upgrade notes of each release after yours in the [changelog](../CHANGELOG.md) first. From before 1.2 two things need work beforehand: everybody pushes what they have, since the server takes no push any more, and you go through Scans, since scan imports are deleted.

```sh
yars version                      # the running release and its schema
sudo systemctl stop yars
sudo -u yars yars backup --data /srv/yars --out /backups/yars-before-upgrade.zip --key
sudo cp /usr/local/bin/yars /usr/local/bin/yars.previous
sudo install -m 0755 yars /usr/local/bin/yars
yars version                      # the new release and its schema
sudo systemctl start yars
```

Make the backup with the old binary and the service stopped, as above: it is the way back. With `--key` it holds the stored keys too ([Backup](#backup)). Keep it until you are sure of the new release.

At the start the database is brought up to the new schema. A command of the new release does the same when no server runs, and stops while an older one does: run `yars backup` and the account commands with the server's own `yars` until the restart. When the schema changes, a copy is kept next to it first, `/srv/yars/.yars/yars.db.before-v<old schema>` (the two newest copies are kept). The first start of 1.1 makes one commit by `yars` for each result of an open retest; archived engagements are not changed. The other git repositories need nothing.

**Going back:** when the two `yars version` lines show the same schema, put `yars.previous` back as `/usr/local/bin/yars` and restart. When the schema changed:

1. Stop the service.
2. Copy `.yars/issued` to another place, when there is one.
3. Put `yars.previous` back as `/usr/local/bin/yars`.
4. Replace `.yars/yars.db` with `yars.db.before-v<old schema>`, and delete `.yars/yars.db-wal` and `.yars/yars.db-shm`.
5. Start the service.

Changes to the database made since the upgrade (chat, workflow state, accounts, the records of issued reports) are lost; findings in git are not. The files of the reports issued since then stay in `.yars/issued` without a record, and a later issue with the same version replaces the file: keep the copy of step 2. A newer database refuses to open with an older binary, so step 4 is needed.

**From 1.3 to 1.2**, tick **Page per finding** in every [brand](git.md#brands) before you stop the service. 1.2 does not read a brand where it is off: it makes no report with that brand, and the error names the file. The line `page_per_finding: false` can also be taken out [on the server](git.md#changing-a-file-on-the-server).

**From 1.1 to 1.0**, restore the backup made before the upgrade instead. With the old database alone, a complete finding of an open retest reads as in verification, since its file has changed. 1.0 must do the restore: a restore by 1.1, on the command line or in the Restore panel, migrates the database, and 1.0 does not open it then. `yars restore` of 1.1 says so with `schema v38, migrated to v55`.

1. Stop the service.
2. Put `yars.previous` back as `/usr/local/bin/yars`. `yars version` shows 1.0.
3. Move the data folder away: `sudo mv /srv/yars /srv/yars-1.1`.
4. Make an empty one: `sudo install -d -o yars -g yars -m 0700 /srv/yars`.
5. Restore: `sudo -u yars yars restore --from /backups/yars-before-upgrade.zip --data /srv/yars`.
6. Start the service.

Everything since that backup is lost, findings in git too. They are still in the folder of step 3. 1.0 does not know the [backup keys](#backup-keys) and writes plain backups. It does not open an encrypted one either: decrypt it before step 5, with `age -d -i backup-key.txt -o yars.zip yars.zip.age`.

## Health

Admin › System:

- **Health** lists, row by row, the rules, the destinations, pandoc and the PDF engine, the repositories the git server serves, the AI provider, the free disk space, the database, the repositories' objects, and the database held against the files.
- **Run integrity** runs the full checks: the database's `integrity_check`, `git fsck` on every repository, a test call to the AI provider, and a compare of the database with the finding files.
- **Database and files** is that compare's row. It counts the findings. It also counts two things that are no error: rows the database keeps for a finding that is no longer there (so its number is not used again), and approvals given for other text than the file has now (such a finding reads as in verification). It is an error when two folders of an engagement hold the same finding ID, and when a `finding.md` does not read. The detail names each as `<engagement>/<finding ID>`. Each start runs this compare once: until Run integrity, the row shows the start's result, and its detail begins with `start`. It then also counts the writes the start made after a stop, and as a warning the noted writes it could not make. An error in the row keeps both counts.
- **Server** shows the version, the uptime, the database size and the counts.
- **Operations** has the schema and the last index build. Its buttons sync the engagement pointers, rebuild the index and list what still needs `yars migrate`.
- **Current state** shows what the server does now: the checks running and queued, the fixes running, the webhook deliveries waiting, the mails waiting or being sent, the open event streams by account, and each repository lock that is held or waited for.
- **Log** shows the last 200 warnings and errors of the service log, newest first, and has the switch **Debug level for 15 minutes**.

The same state is on the command line (see [Logs](#logs)):

```sh
sudo -u yars yars status --data /srv/yars
```

### Check a data folder

```sh
sudo -u yars yars check --data /srv/yars
```

`yars check` checks a data folder without starting a server: git, `config.yaml` as a start reads it and the names in its `appendices`, what still needs `yars migrate`, the database (`integrity_check`, its schema against this `yars`, the workflow), the files of issued reports (missing, changed or without a record), every repository (`git fsck`), the rules, the destinations, the brands and their languages, and the engagements: that `engagement.yaml` reads, that the brand it names is there, that its overall risk is one of the severities and that its findings, their order, its targets and its test coverage read. It prints one line per problem, then `yars check: no problems` or `yars check: 2 problems`. A `note:` line is no problem, such as an older schema that the next start migrates, or the words that the language of a brand does not have.

| Exit | Means |
|---|---|
| `0` | no problem |
| `1` | a problem |
| `2` | a wrong command line, no data folder, or a data folder of another account |

It changes nothing and takes no lock, so it runs beside the server. Run it as the server's account. It opens the database read-only. While it reads, the server's write-ahead log (`yars.db-wal`) is not folded back past the check's start, so on a busy server that file grows until the check ends. When another process opens the database while it is read, a note says so: run the check again. `git fsck` reads every object, so a large data folder takes minutes. Before an upgrade, the new binary's `yars check` tells whether the start would refuse the data folder.

### Health probe

`GET /healthz` is for a load balancer, a container runtime or a monitor. It needs no login.

```sh
curl -i http://127.0.0.1:8080/healthz
```

| Answer | Means |
|---|---|
| `200` and `ok` | the server answers and its database reads |
| `503` and `unavailable` | the database gave an error, or no answer within 2 seconds |

The answer holds nothing else: no version, no counts, no reason. The reason is in the service log, as one `warn` line, `health check failed`, when the answer turns bad, and one line, `health check passes again`, when it is good again. A running check does not turn the answer bad. A probe answered `200` is a `debug` line in the log, so probes do not fill it.

## Logs

YARS writes its log to stderr. The journal of systemd keeps it. YARS writes no log file and rotates nothing.

```sh
journalctl -u yars -f                                  # follow the log
journalctl -u yars --since "1 hour ago"
journalctl -u yars | grep -E 'level=(WARN|ERROR)'      # warnings and errors
journalctl -u yars | grep req=4f2a9c1b                 # the lines of one request
```

### Format and levels

A line is `time=… level=… msg=… key=value …`. A value with a space is in quotes. With `log.format: json` a line is one JSON object ([config.md](config.md)).

`log.level` sets the lowest level written. The default is `info`.

| Level | For | Examples |
|---|---|---|
| `error` | a request or a job failed; someone should look | a commit failed, a template error, a check run crashed |
| `warn` | it went on, but not as it should | a failed login, a failed AI call, a webhook tried again, a slow request |
| `info` | one line for each thing that happened | a request, a check run, an export, start and stop |
| `debug` | detail for one problem | static files, health probes, the heartbeat of a live stream |

The same field has the same name on every line:

| Field | Holds |
|---|---|
| `req` | the request's ID, 8 characters |
| `user` | the account's username |
| `token` | the ID of the token used, never its value |
| `eng` | the engagement's ID |
| `finding` | the finding's ID, such as `F-002` |
| `route` | the route's pattern, never the address with its query |
| `status` | the HTTP status |
| `ms` | the time taken, in milliseconds |
| `err` | what failed |

A line never holds finding text, a title, chat, a reason, a file's name, a password, a token's value, a key, an AI prompt or answer, a request body or a query string. It holds IDs and usernames. An error's text is cleaned the same way. There is one exception: the setup code of a first start.

### One request, one line

```
time=2026-11-26T14:00:03.000Z level=INFO msg=request req=4f2a9c1b method=GET route="GET /e/{eng}/f/{fid}" status=200 ms=12 user=alice eng=acme finding=F-002
```

The website, the git endpoint and MCP each write this line. A request over 2 seconds is a `warn` line.

Every response carries the ID as the `X-Request-ID` header. An internal error shows it on the page and in the toast: `Request 4f2a9c1b`. The error's own line has the same `req`, so one `grep` finds both.

### Background work

Each job writes one line when it ends, with `ms` and its outcome.

| `msg` | When |
|---|---|
| `yars serving` | the start: version, schema, workflow, address, and whether AI, SMTP and pandoc are on |
| `start: uncommitted files were removed from an engagement's findings folder` | the start removed files a stop had left between their write and their commit: the engagement and a count (`warn`) |
| `start: waiting for a yars command that brings the database up to date` | a command has been migrating the database for 5 seconds (`warn`, always as text). The start goes on when that command ends: look for one that hangs or was suspended |
| `start: waiting for a git lock file that a stop left, up to 2 minutes` | a lock file of git is younger than 2 minutes: the engagement (none for the main repository) (`warn`, always as text) |
| `start: git lock files that a stop left were removed` | a stop left lock files of git: the engagement (none for the main repository) and a count (`warn`) |
| `start: git lock files are not removed` | the service account may not read a folder under `.git/refs` or not remove a lock file there, such as one of another account's mirror: the error (`warn`). The start goes on |
| `start: an engagement that a stop cut off while it was made is finished` | the engagement (`warn`). A new engagement has no team yet: a director adds it |
| `start: an engagement that a stop cut off while it was made is not whole and is not listed` | the engagement (`warn`): most often a retest that misses copies of its findings, also one that 1.0 left. Its ID stays taken: make it again under another ID. Its folder `engagements/<id>` keeps the copies, and `.yars/evidence/<id>` those of files kept outside git. Purge from history does not name it |
| `start: files of uploads that a stop cut off were removed` | the start removed temporary files from `.yars/evidence`: a count (`warn`) |
| `start: a database write that a stop cut off was made` | the start made a write that a stop had cut off after its commit: the engagement, the finding and the kind (`carry`: an approval follows a director's edit; `rename`: approval, sign-offs and threads follow a renamed text; `result`: approval and sign-offs follow a retest result written into the file; `merge`: a finding is withdrawn, as its text was merged into this one) (`warn`) |
| `start: a journal row matches nothing and is dropped; nothing was changed` | a noted write did not fit the finding's file any more; the finding is as it was, and may need its approval again (`warn`). After a merge that was cut off, the merged finding can still be in the report: look at both, and merge or withdraw it |
| `merge: the source is not withdrawn; the next change of one of the two does it, or the next start` | the text of a merge is in the target, but the database write after it failed: the engagement, the merged finding and the reason (`error`). An archive of the engagement makes the write too |
| `merge: the target was changed outside YARS after the commit; the source is not withdrawn` | such a write did not fit the target's file any more: the engagement and the merged finding, which is still in the report (`warn`). Look at both, and merge or withdraw it |
| `a save failed and what it wrote could not be taken back` | as on a full disk: the engagement and the finding, when it was one of theirs, and the reason (`error`). The page can show text that is in no commit ([known-limits.md](known-limits.md#install-and-operation)) |
| `start: a move that a stop cut off was finished` | a finding was on its way to another engagement: the engagement and the finding it had been, and what it is now (`to`, `to_finding`) (`warn`) |
| `start: a move that a stop cut off was taken back` | the finding had not reached the other engagement and is where it was: the same fields (`warn`). Move it again |
| `start: a move that a stop cut off is not settled` | git did not answer, or the finding is in neither engagement: the same fields and the reason (`error`). The old finding takes no change until it is settled, and each start tries again. When the reason is `the finding is in neither engagement`, bring its folder back with git in one of the two and restart |
| `start: a move that names no finding is dropped; nothing was changed` | a restored or edited database held a move whose names are none (`warn`) |
| `finding moved` | a director moved a finding to another engagement: both engagements, both finding IDs and the user |
| `move: a move is not finished` | the finding is in the new engagement, but the old engagement is not done with it: the same fields and the reason (`error`). It cannot be moved on until then. Press Move again, or restart. When the old folder is deleted already, the old address opens the Move page for a director |
| `move: whether the finding is in the new engagement is not known` | git failed at the commit there and did not answer after it: the engagement, the finding and the reason (`error`). The finding takes no change. Press Move again, or restart |
| `move: the row of a move that failed is not removed` | a move failed and nothing was moved, but the database still counts it as open: the engagement, the finding and the reason (`error`). Press Move again, or restart |
| `move: the evidence of a finding that did not move is not removed` | bytes that nobody points at may be left in the other engagement's folder in `.yars/evidence`. They could not be deleted, or an attachment could not be read: the engagement and the reason (`error`) |
| `move: the evidence of a moved finding is left in its old engagement` | the finding was moved, and a file of it is still in the old engagement's folder in `.yars/evidence`. It could not be deleted, or an attachment there could not be read and may be the same file: the engagement, the finding's number there and the reason (`error`). A purge of the file in the new engagement deletes it there too |
| `leads whose finding was deleted are leads again` | the start, or the reopening of an archived engagement, found leads whose finding was deleted [on the server](git.md#changing-a-file-on-the-server): the engagement and a count (`warn`). The leads take changes again |
| `the engagement is reopened, but the leads of its deleted findings are not given back` | the database or the findings folder did not read: the engagement and the reason (`error`). Those leads stay read-only; the next start tries again |
| `start: the leads of deleted findings are not given back` | the database or a findings folder did not read: the engagement and the reason (`error`). Those leads stay read-only; the next start tries again |
| `start: the database and the finding files disagree; see Admin, System, Health` | the start's compare found a finding ID in two folders or a `finding.md` that does not read: the counts (`warn`) |
| `retest results were written into the findings' files` | the start, or the reopening of an archived engagement, wrote the retest results that 1.0 kept in the database into the files: the engagement and a count |
| `a retest result is not written into the finding's file; it stays in the database` | the engagement, the finding and the reason (`error`). YARS shows the result all the same, and the next start tries again. When the reason is `front matter must be a block mapping`, write the front matter one key per line |
| `a stored retest result is none that YARS knows; it is left in the database` | the finding shows no result: the engagement and the finding (`warn`, at every start). Set a result on the finding's page |
| `the retest results of an engagement are not written into its files`, `start: the stored retest results are not written into the findings' files` | the engagement, or the list of them, could not be read: the reason (`error`). The next start tries again |
| `the engagement is reopened, but its retest results are not written into its files` | the engagement and the reason (`error`). It is open and shows its results; the next start tries again |
| `a change is not in the audit log` | a change, a login or a download went through, but Admin › Activity does not have it: the action, the user and the reason (`error`). A command prints it instead |
| `a failed login is not in the audit log` | the failed login has its own line, but Admin › Activity does not have it: the action and the reason (`error`) |
| `git: a login is not checked`, `mcp: a token is not looked up` | the database could not be read or written, so a request of git or of an MCP client got an internal error: the reason (`error`) |
| `an account is not read`, `the accounts are not read`, `a lockout is not read` | the database could not be read: the reason (`error`). A list of people is empty meanwhile |
| `the retest results written into the files are not in the audit log` | the results are in the files, but Admin › Activity does not have it: the engagement and the reason (`error`) |
| `git: the version does not read; the start goes on (YARS needs git 2.30 or later)` | `git version` printed no version YARS reads, so the start could not check it (`warn`) |
| `git: a request body stalled and was cut off` | a clone or a pull sent nothing for two minutes and got `408`: the engagement, the user and the bytes read (`warn`) |
| `start: what an earlier version set up for pushes is not removed` | a hook `pre-receive`, a git setting or a folder in `.yars/views` that YARS 1.1 made is still there: the reason (`warn`). Nothing uses it, and the next start tries again |
| `yars stopping`, `yars stopped` | the stop |
| `health check failed`, `health check passes again` | the answer of `/healthz` changed: to `503` (`warn`, with the reason in `err`), and back to `200` |
| `check run finished` | a check run ended: its state and the counts of errors and warnings |
| `check run crashed` | a check run failed inside the server (`error`) |
| `check run dropped` | a waiting check run was not run: the server stops (`interrupted`), the engagement was archived (`archived`), or the database did not say whether it is open (`failed`, with the reason in `err`, `error`) |
| `check: a part of a run is not recorded` | how far a check run is, or how one of its rules ended, could not be stored: the engagement, the run and the reason (`error`). Its results are kept |
| `check: the dismissals for a run's counts are not read` | the counts in the log and in the webhook event of a check run hold what was dismissed too: the engagement, the run and the reason (`error`) |
| `fix with AI finished` | a Fix with AI ended: how many were fixed |
| `ai call finished`, `ai call failed` | one call to the AI provider: the rule, the model, the tokens (`warn` when it failed) |
| `ai call failed; it is tried again` | the provider answered 429 or a 5xx status and the call is made again: the status, the host and the try's number (`warn`) |
| `checks: an AI rule could not run; the gate stayed open` | a Sign off, Approve or Complete went through although an AI rule of the finding could not run, with a provider set up: the engagement, the finding, who and the action (`warn`) |
| `ai: violations whose words are not in the text are dropped` | an AI rule's reply quoted words the checked text does not hold: the rule, the model and a count (`warn`) |
| `export finished` | a download or a send: the destination's ID and the counts (`warn` when a finding failed) |
| `export: the download ended part way` | a Full export was made and not sent whole: the client left, or took nothing for two minutes. The engagement and the user (`warn`) |
| `export: the order of the findings is not read` | an engagement's `report/order.yaml` does not parse, so its preview went by severity, and a download or a report to issue was refused: the engagement and the reason (`error`). Save or reset the order on the Report tab |
| `export: a report section is not read` | the file of a report section is there and cannot be read, so the preview lacks it, and a download or a report to issue was refused: the engagement and the reason (`error`) |
| `report: the targets are not read` · `export: the targets are not read` | an engagement's `report/scope.yaml` does not load, so its Report tab and its preview have no lists, and a download or a report to issue is refused: the engagement and the reason (`error`). [Correct the file on the server](git.md#changing-a-file-on-the-server) |
| `coverage: the file is not read` | an engagement's `report/coverage.yaml` does not load, so its Coverage tab shows no states and has no Edit: the engagement and the reason (`error`). [Correct the file on the server](git.md#changing-a-file-on-the-server) |
| `export: the coverage is not read` · `issue: the coverage is not read` | the test coverage of an engagement, or where one of its findings was merged into, cannot be read, so the preview lacks the chapter, and a download or a report to issue is refused: the engagement and the reason (`error`), for an issue also the version. When `report/coverage.yaml` does not load, [correct it on the server](git.md#changing-a-file-on-the-server) |
| `coverage: tests of another release of the WSTG are not shown` | an engagement's `report/coverage.yaml` has tests that the list in YARS does not have: the engagement and how many (`tests`). They stay in the file |
| `export: the testers are not read` | the database did not give an engagement's team or accounts, so the cover of its report names the authors: the engagement and the reason (`error`). No report is issued then |
| `export job ended` | a report made in the background: the destination's ID and `outcome`, one of `ready`, `failed`, `timeout` (pandoc took too long, or the engagement of a report to issue stayed busy), `refused` (a finding, the destination, the account or its token changed while it waited, or the report to issue did) or `stopped` (`warn` when it is not `ready`) |
| `export job crashed` | a report made in the background failed inside the server, with `stack`; the job's slot says `internal error` (`error`) |
| `an issued report is not the file that was issued` | the file in `.yars/issued` is missing or was changed, and its download was refused: the engagement and the version (`error`). Take the file from a backup |
| `webhook delivered` | a webhook delivery arrived |
| `webhook delivery failed; it is tried again` | a delivery failed and waits for its next try (`warn`) |
| `webhook delivery given up` | the last try failed (`warn`) |
| `webhook delivery dropped` | the webhook was turned off, or the engagement taken off its list, with this delivery waiting |
| `webhook switched off after failed deliveries` | five deliveries of a webhook in a row were given up and the server turned it off: the webhook's ID and the count (`warn`) |
| `notification email sent`, `notification email not sent` | one mail: the notice's engagement, finding and event, or `notices` for a mail that joins several; `err` is the SMTP code of a refusal, `TLS required`, `TLS`, `timeout` or `not delivered` (`warn`) |
| `notification email dropped` | the queue of mails was full: the account and the event (`warn`) |
| `notification email left out` | the account was disabled, deleted, without an address or off the engagement's team when the mail was to go, or the server could not read the accounts or the team then: the notice's engagement, finding and event, or `notices` for several |
| `notification emails dropped at the stop` | mails still waiting when the stop's 10 s were over, or made after them: the count (`warn`) |
| `smtp: mail goes to the relay on this machine without TLS (smtp.plain_local_relay)` | at the start, while the setting is on (`warn`) |
| `the engagement is reopened, but its workflow.yaml is not removed` | the commit that deletes the file failed: the engagement (`error`). It is open all the same, and the old file stays until the next Archive |
| `the engagement is archived, but its workflow.yaml is not committed` | the commit of an Archive failed, and the database could not take the archiving back: the engagement (`error`). Reopen it and archive it again |
| `the mark of a redaction that failed is not taken back` | the commit of a redaction failed, and the database could not take the note of it back: the engagement and the finding, `?` for a report picture (`error`). The file is as it was, but it is marked as one with an original in the history. Purge takes the mark, and changes nothing else |
| `engagement deleted` | an archived engagement was deleted for good: the engagement and who did it (`yars` for the retention) |
| `retention: an archived engagement is not deleted; the next daily run tries again` | an engagement whose archive days are over could not be deleted, for example since its `engagement.yaml` does not read: the engagement and the reason (`error`) |
| `retention: the archived engagements are not looked for` | the database could not be read: the reason (`error`) |
| `a deletion that a stop cut off is finished` | a start or the daily run removed what was left of a deleted engagement: the engagement (`warn`) |
| `a deletion that a stop cut off before it deleted anything is undone` | the engagement is there again, archived as before (`warn`). Delete it again if it should go |
| `the deletion of an engagement is not finished; the daily run and the next start try again` | a file could not be removed, or git could not make the commit: the engagement and the reason (`error`). When the reason is `engagements/<id> is there again; nothing of it is removed`, somebody put a folder there: look at it and move it away |
| `the deletions that a stop cut off are not looked for`, `late rows of deleted engagements are not removed` | the folder or the database could not be read or written: the reason (`error`). The daily run and the next start try again |
| `evidence purged` | a director's Purge from the server: the engagement, the finding and the file's size in bytes. One more line, without the size, for each other engagement where it deleted the file that a move left there |
| `evidence is not purged where the finding was before` | the file could not be deleted in an engagement the finding was moved from, or an attachment there could not be read and may be the same file: the engagement and the finding it is in now, and the reason (`error`), which names the finding with such an attachment. Nothing was deleted here: press Purge again |
| `backup downloaded` | a backup download from Admin › System; `encrypted` says whether it is encrypted |
| `backup: not made, a restore would refuse it` | a backup download from Admin › System was not made: a restore would refuse a name in it (`error`). The Backup panel shows the name ([Backup](#backup)) |
| `restore: an uploaded backup is restored into a new folder` | a restore upload on Admin › System, with the counts of engagements and findings |
| `restore: an uploaded backup is refused` | a restore upload was refused (`warn`) |
| `restore: an uploaded backup is not restored` | the server could not write or read its files, for example on a full disk: the user, the folder and the reason (`error`). The backup can be good: put the folder right and try again |
| `retention: the daily prune finished` | the daily prune, with what it deleted |
| `retention: the daily prune failed` | the database failed: what was deleted until then, and the reason (`error`). When something was, Admin › Activity has a row `retention.prune` that ends with `not finished`. The next daily run goes on |
| `tracker: the statuses were read` | the status of the sent Jira issues, every 15 minutes: how many were read, how many are new, and the time |
| `tracker: the server's key was refused` | Jira answered 401, or 403 with a web page or for the login: the destination and the code (`warn`). Look at the key in `token_env` |
| `tracker: a status was not read` | Jira did not answer, or not with a status: the destination, the code (0 without an HTTP error) and then the reason (`warn`). With 403 the key may not read at least one of the issues. With 429 YARS waits as long as Jira says |
| `tracker: the sent issues are not listed`, `tracker: a status is not stored`, `export: an issue's status is not stored`, `the finding's Jira issue is not read` | the database could not be read or written: the reason (`error`) |
| `token notices: the daily run finished` | the daily notices about tokens that expire soon |
| `log: the debug level is switched on`, `log: the debug level is switched off` | an admin moved the debug switch |
| `log: the debug level ended by itself` | the 15 minutes of debug are over |
| `lock: a long wait for a repository's lock` | a write waited over 5 seconds for another one (`warn`) |

A webhook delivery that got no HTTP answer has `status=0` and a fixed word in `err`: `timeout`, `DNS`, `connection refused`, `TLS`, `no answer`, `redirect refused`, `secret`, `address`, `removed`, `disabled`, `not listed` or `database`. The line never holds the webhook's address.

### Failed logins

One `warn` line for each failed login, on the website (a wrong password or a wrong code) and over git, and one when a name is locked out:

```
time=2026-11-26T14:00:03.000Z level=WARN msg="login failed" user=alice remote=127.0.0.1:53412 forwarded_for=203.0.113.9 req=7c1e0b3a
time=2026-11-26T14:00:03.000Z level=WARN msg="git login failed" user=alice remote=127.0.0.1:53418 forwarded_for=203.0.113.9 req=0d5f9a21
time=2026-11-26T14:00:03.000Z level=WARN msg="login locked" user=alice until=2026-11-26T14:15:00Z
```

A wrong password or code that somebody who is logged in types in Settings, or for the token of an MCP account, counts towards the lockout too. Its line has other words, and the filters below do not match it:

```
time=2026-11-26T14:00:03.000Z level=WARN msg="wrong password of a signed-in account" user=alice remote=127.0.0.1:53412 forwarded_for=203.0.113.9 req=7c1e0b3a
time=2026-11-26T14:00:03.000Z level=WARN msg="wrong code of a signed-in account" user=alice remote=127.0.0.1:53412 forwarded_for=203.0.113.9 req=0d5f9a21
```

Admin › Activity has those typed on the website, Settings included, as `login.fail` (a wrong password) and `login.code.fail` (a wrong code), and every lockout as `login.lockout`, with the time it ends. A failed login over git is in the log only. The name typed is the row's target, cut at 64 characters; the person is `(anonymous)`.

A login that the database cannot check, for example on a full disk, is no failed login: the answer is an internal error, and the log has the cause.

`remote` is the address that connected: behind a proxy, the proxy's. `forwarded_for` is the `X-Forwarded-For` header, written only when the server runs with `--https` or a certificate. A client can send that header too: trust it only when your proxy sets it, as the nginx example does. `user` is what was typed, cut at 64 characters; a name with a space or a quote is in quotes.

### fail2ban

An example filter. It needs `log.format: text`, the default. The name comes before the address and is the client's own text, so the pattern reads it as a whole, quoted or not.

`/etc/fail2ban/filter.d/yars.conf`:

```ini
[INCLUDES]
before = common.conf

[Definition]
_daemon = yars
failregex = ^%(__prefix_line)stime=\S+ level=WARN msg="(?:git )?login failed" user=(?:"(?:[^"\\]|\\.)*"|[^\s"=]+) remote=<HOST>:\d+(?: |$)
```

`/etc/fail2ban/jail.d/yars.conf`:

```ini
[yars]
enabled = true
backend = systemd
journalmatch = _SYSTEMD_UNIT=yars.service
ignoreip = 127.0.0.1/8 ::1
```

Behind a proxy `remote` is the proxy. Keep the proxy in `ignoreip`, and match `forwarded_for` instead. Do this only when the proxy sets the header itself, as the nginx example does: a proxy that adds to the client's header passes on what the client claimed.

```ini
failregex = ^%(__prefix_line)stime=\S+ level=WARN msg="(?:git )?login failed" user=(?:"(?:[^"\\]|\\.)*"|[^\s"=]+) remote=\S+ forwarded_for=<HOST>(?: |$)
```

Test a filter before you rely on it: `fail2ban-regex systemd-journal /etc/fail2ban/filter.d/yars.conf`.

### What the server does now

```sh
sudo -u yars yars status --data /srv/yars
```

It prints the version, the schema, the uptime, the log level, the checks running and queued, the webhook deliveries waiting, the mails waiting or being sent, the open event streams, the repository locks, and the last 200 warnings and errors. It asks the running server over a socket in the data folder (`.yars/status.sock`) that only the service account opens: run it as that account. It needs no password, and it answers when the database is locked. A server that is starting or stopping has no socket, and neither has one that could not open it, for example because the path of the data folder is longer than about 85 characters. `yars status` then says that a server runs without its status socket, and the log has the reason.

Admin › System shows the same in **Current state** and **Log**. The 200 lines are kept in memory: they are lost at a restart, and the journal has every line.

### Debug for 15 minutes

Admin › System › Log has the switch **Debug level for 15 minutes**. It sets the log to `debug` without a restart and shows when it ends. After 15 minutes the level is the one the server started with. Each change is in Admin › Activity as `system.debug`. It changes the level only: a `debug` line holds no more text than any other line.

## Uninstall

Take the data out first:

```sh
sudo -u yars yars backup --data /srv/yars --key --out /backups/yars-final.zip
sudo install -m 0600 /backups/yars-final.zip /root/yars-final.zip
```

The ZIP holds everything: the repositories, the database and, with `--key`, the key for the stored secrets. `yars restore` on any server brings it back. With [backup keys](#backup-keys) it is encrypted. Open the final backup with the key before you remove the server. For the findings alone, a clone is enough ([git.md](git.md)): each finding is a Markdown file.

The second line puts a copy in root's home, outside every folder removed below. Then remove YARS:

```sh
sudo systemctl disable --now yars
sudo rm -f /etc/systemd/system/yars.service /usr/local/bin/yars /usr/local/bin/yars.previous
sudo rm -r /srv/yars
sudo rm -rf /etc/yars
sudo crontab -r -u yars
sudo userdel --remove yars
```

`userdel --remove` deletes the account's home, `/var/lib/yars`, too. `crontab -r` reports an error when the account had no crontab; go on.

The backup folder goes last, once the final ZIP is on another machine and a restore from it worked there:

```sh
sudo rm -r /backups
```

Revoke the keys YARS used at Confluence, Jira, the mail server and the AI provider.
