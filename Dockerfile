FROM golang:1.26-alpine AS builder

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -o /out/vulntriage ./cmd/vulntriage \
 && CGO_ENABLED=0 GOOS=linux go build -o /out/migrate-sqlite-to-pg ./cmd/migrate-sqlite-to-pg

FROM gcr.io/distroless/static-debian12:nonroot

COPY --from=builder /out/vulntriage /usr/local/bin/vulntriage
COPY --from=builder /out/migrate-sqlite-to-pg /usr/local/bin/migrate-sqlite-to-pg

USER nonroot:nonroot
EXPOSE 8080

ENTRYPOINT ["/usr/local/bin/vulntriage"]
