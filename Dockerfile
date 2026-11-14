# Build stage
FROM golang:1.22-alpine AS builder

WORKDIR /app
COPY go.mod ./
COPY . .

RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags="-s -w" -o observability-auth-proxy main.go

# Production stage
FROM gcr.io/distroless/static-debian12:nonroot

WORKDIR /
COPY --from=builder /app/observability-auth-proxy /observability-auth-proxy

USER nonroot:nonroot
EXPOSE 8088

ENTRYPOINT ["/observability-auth-proxy"]
