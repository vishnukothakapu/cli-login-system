# ── Build stage 
FROM golang:alpine AS builder

# gcc + musl-dev are required for CGO (go-sqlite3 uses C under the hood)
RUN apk add --no-cache gcc musl-dev

WORKDIR /app

# Download dependencies first — cached unless go.mod/go.sum change
COPY go.mod go.sum ./
RUN go mod download

# Copy source and build a fully static binary
COPY . .
RUN CGO_ENABLED=1 GOOS=linux \
    go build -a \
    -ldflags '-extldflags "-static"' \
    -o cli-login-app \
    ./cmd/main.go

# ── Runtime stage
FROM alpine:3.19

WORKDIR /app

# Copy the compiled binary from the builder
COPY --from=builder /app/cli-login-app .

# Directory for the persistent SQLite database (mounted as a volume)
RUN mkdir -p /data
ENV DB_PATH=/data/cli_login.db

# Session timeout in minutes (override with -e SESSION_TIMEOUT_MINUTES=60)
ENV SESSION_TIMEOUT_MINUTES=30

ENTRYPOINT ["./cli-login-app"]
