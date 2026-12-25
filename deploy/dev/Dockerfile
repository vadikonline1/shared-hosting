# Local development / demo image: real OpenLiteSpeed + hpanel, same users
# and directory layout as install/install.sh. MariaDB runs in its own
# container (see compose.yml).
#
# BIN_STAGE=build    compile hpanel inside Docker (default)
# BIN_STAGE=prebuilt use bin/hpanel built on the host (go build -o bin/hpanel ./cmd/hpanel)
ARG BIN_STAGE=build
ARG OLS_IMAGE=litespeedtech/openlitespeed:latest

FROM golang:1.26 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -o /out/hpanel ./cmd/hpanel

FROM scratch AS prebuilt
COPY bin/hpanel /out/hpanel

FROM ${BIN_STAGE} AS bin

FROM ${OLS_IMAGE}
# Backup tools (restic, rclone for Google Drive), the MariaDB client for
# dumps, and the mail server (Exim + Dovecot), as install.sh installs them.
RUN (command -v restic >/dev/null && command -v dovecot >/dev/null && command -v nft >/dev/null && python3 -c 'import ensurepip' 2>/dev/null) || (apt-get update && \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends restic rclone mariadb-client acl nftables python3 python3-venv \
      exim4-daemon-heavy dovecot-imapd dovecot-pop3d dovecot-lmtpd && \
    rm -rf /var/lib/apt/lists/*)
COPY install/mail /opt/hpanel/install/mail
COPY --from=bin /out/hpanel /opt/hpanel/bin/hpanel
COPY deploy/dev/entrypoint.sh /usr/local/sbin/hpanel-dev-entrypoint
RUN chmod 0755 /opt/hpanel/bin/hpanel /usr/local/sbin/hpanel-dev-entrypoint
EXPOSE 80 443
ENTRYPOINT ["/usr/local/sbin/hpanel-dev-entrypoint"]
