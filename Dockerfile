FROM golang:alpine AS builder

# Install build dependencies (needed for sqlite3 cgo)
RUN apk add --no-cache gcc musl-dev

WORKDIR /app

# Download dependencies
COPY go.mod go.sum ./
RUN go mod download

# Copy source code
COPY . .

# Build the application with CGO enabled (required for sqlite3)
RUN CGO_ENABLED=1 GOOS=linux go build -a -ldflags '-extldflags "-static"' -o cli-login-app ./cmd/main.go

# Final stage
FROM alpine:latest

WORKDIR /app

# Copy the binary from the builder stage
COPY --from=builder /app/cli-login-app .

# Create directory for SQLite database
RUN mkdir -p /data
ENV DB_PATH=/data/cli_login.db

# Command to run the executable
ENTRYPOINT ["./cli-login-app"]
