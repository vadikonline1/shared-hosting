# Local development / demo image: real OpenLiteSpeed + hpanel, same users
# and directory layout as install/install.sh. MariaDB runs in its own
# container (see compose.yml).
#
# BIN_STAGE=build    compile hpanel inside Docker (default)
# BIN_STAGE=prebuilt use bin/hpanel built on the host (go build -o bin/hpanel ./cmd/hpanel)
ARG BIN_STAGE=build

FROM golang:1.26 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -o /out/hpanel ./cmd/hpanel

FROM scratch AS prebuilt
COPY bin/hpanel /out/hpanel

FROM ${BIN_STAGE} AS bin

FROM litespeedtech/openlitespeed:latest
COPY --from=bin /out/hpanel /opt/hpanel/bin/hpanel
COPY deploy/dev/entrypoint.sh /usr/local/sbin/hpanel-dev-entrypoint
RUN chmod 0755 /opt/hpanel/bin/hpanel /usr/local/sbin/hpanel-dev-entrypoint
EXPOSE 80 443
ENTRYPOINT ["/usr/local/sbin/hpanel-dev-entrypoint"]
