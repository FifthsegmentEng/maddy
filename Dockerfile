# zut.no overlay on foxcpp/maddy: upstream maddy + go-imap-sql at pinned commits,
# plus our per-user encryption overlay and exact-match patches (patch.go).
# To update upstream: bump MADDY_COMMIT (and GO_IMAP_SQL_COMMIT from maddy's go.mod)
# and rebuild — patch.go fails loudly if any hook moved.
ARG MADDY_COMMIT=010e6a368671ad14d671873c1d04d140cd2779ec
ARG GO_IMAP_SQL_COMMIT=5c81a59c54659238a92660563b9a5760f5bff221
ARG ADDITIONAL_BUILD_TAGS=""

FROM golang:1.26-alpine AS build-env
ARG MADDY_COMMIT
ARG GO_IMAP_SQL_COMMIT
ARG ADDITIONAL_BUILD_TAGS

RUN apk upgrade --no-cache --available && \
    apk add --no-cache build-base git

WORKDIR /src
RUN git init -q maddy && git -C maddy remote add origin https://github.com/foxcpp/maddy && \
    git -C maddy fetch -q --depth 1 origin "$MADDY_COMMIT" && git -C maddy checkout -q FETCH_HEAD
RUN git init -q go-imap-sql && git -C go-imap-sql remote add origin https://github.com/foxcpp/go-imap-sql && \
    git -C go-imap-sql fetch -q --depth 1 origin "$GO_IMAP_SQL_COMMIT" && git -C go-imap-sql checkout -q FETCH_HEAD

COPY patch.go /src/patch.go
COPY overlay/go-imap-sql/ /src/go-imap-sql/
COPY overlay/maddy/ /src/maddy/
RUN go run /src/patch.go

WORKDIR /src/maddy
RUN go mod edit -replace github.com/foxcpp/go-imap-sql=../go-imap-sql && \
    go mod download && \
    go test ./internal/zutcrypt
RUN mkdir -p /pkg/data && \
    cp maddy.conf.docker /pkg/data/maddy.conf && \
    ./build.sh --builddir /tmp --destdir /pkg/ --tags "docker ${ADDITIONAL_BUILD_TAGS}" build install

FROM alpine:3.21.2
LABEL org.opencontainers.image.source=https://github.com/FifthsegmentEng/maddy

RUN apk upgrade --no-cache --available && \
    apk --no-cache add ca-certificates bash
COPY --from=build-env /pkg/data/maddy.conf /data/maddy.conf
COPY --from=build-env /pkg/usr/local/bin/maddy /bin/

EXPOSE 25 143 993 587 465
VOLUME ["/data"]
ENTRYPOINT ["/bin/maddy", "-config", "/data/maddy.conf"]
CMD ["run"]
