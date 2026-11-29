# The relay: one static binary, no disk, no database.
FROM golang:1.27 AS build
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /asksecret-relay ./cmd/asksecret-relay

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /asksecret-relay /asksecret-relay
ENV PORT=8080 TRUST_PROXY=1
EXPOSE 8080
ENTRYPOINT ["/asksecret-relay"]
