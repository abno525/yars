# YARS in a container: the server with git, and nothing else. It has no
# pandoc and no LaTeX, so the PDF and Word downloads are off; docs/deploy.md
# says how an image of your own adds them.
#
#   docker build --build-arg VERSION=v1.0.0 -t yars:v1.0.0 .

FROM golang:1.27-alpine3.24 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
COPY docs ./docs
# the build context has no .git: the version is the one given here
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-X main.version=${VERSION}" -o /out/yars ./cmd/yars

FROM alpine:3.24
# git, and git-daemon for git http-backend (clones and pushes); the
# certificates Jira, Confluence, webhooks, mail and AI are checked with; tini
# to reap what rule scripts and git leave behind. The account has a fixed
# number, so a folder of the host can be given to it. Its data folder is
# made and given to it before it is a volume
RUN apk add --no-cache git git-daemon ca-certificates tini \
 && addgroup -S -g 10001 yars \
 && adduser -S -u 10001 -G yars -h /home/yars -s /sbin/nologin yars \
 && install -d -o yars -g yars -m 0700 /data
COPY --from=build /out/yars /usr/local/bin/yars
COPY LICENSE NOTICE /usr/share/doc/yars/
USER yars
ENV YARS_DATA=/data HOME=/home/yars
VOLUME /data
EXPOSE 8080
# /healthz needs no login. A server on another port or with --tls-cert needs
# a check of its own
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
  CMD wget -q -O /dev/null http://127.0.0.1:8080/healthz || exit 1
ENTRYPOINT ["/sbin/tini", "--", "yars"]
CMD ["serve", "--data", "/data", "--addr", ":8080"]
