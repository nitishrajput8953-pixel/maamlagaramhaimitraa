# ── Stage 1: build ────────────────────────────────────────────
# Go 1.24.1+ is required by github.com/bogdanfinn/fhttp.
# Using 1.24-alpine gives a reproducible, stable static build.
FROM golang:1.24-alpine AS builder

WORKDIR /app

# Cache dependencies first
COPY go.mod go.sum ./
RUN go mod download

# Copy source files
COPY *.go ./

# -trimpath     → reproducible binary, removes local path info
# -s -w         → strip debug symbols (saves ~30% binary size)
# CGO_ENABLED=0 → fully static binary, no glibc dependency
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
    go build -ldflags="-s -w" -trimpath -o checker .

# ── Stage 2: minimal runtime ───────────────────────────────────
FROM alpine:3.20

# ca-certificates → TLS roots needed for HTTPS requests
# tzdata          → time zone data (used by Go stdlib internally)
RUN apk add --no-cache ca-certificates tzdata

WORKDIR /app
COPY --from=builder /app/checker .
COPY sites.txt .

# ── Runtime environment ────────────────────────────────────────
# GOGC=400      → GC fires when heap grows 400%, reducing GC CPU under high I/O.
# GOMEMLIMIT    → Prevents OOM-kill (~85% of a 2 GiB container; override at runtime on larger VPS).
# LISTEN_ADDR   → Bind address read by main.go (defaults to 0.0.0.0:8081 if unset).
ENV PORT=8080 \
    HOST=0.0.0.0 \
    LISTEN_ADDR=0.0.0.0:8080 \
    GOGC=400 \
    GOMEMLIMIT=1700MiB

EXPOSE 8080

CMD ["./checker"]