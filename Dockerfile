# syntax=docker/dockerfile:1

# ── Stage 1: Build static WebUI bundle ──────────────────────────────────────
FROM node:22-alpine AS web-builder
WORKDIR /src
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY index.html tsconfig.json vite.config.ts ./
COPY public ./public
COPY shared ./shared
COPY src ./src
RUN npm run build

# ── Stage 2: Build static Go API binary ─────────────────────────────────────
FROM golang:1.26-alpine AS go-builder
WORKDIR /src/go
ARG VERSION=v0.3.0
ARG COMMIT=unknown
ARG BUILD_TIME=unknown
COPY go/go.mod go/go.sum ./
RUN go mod download
COPY go ./
RUN CGO_ENABLED=0 go build -trimpath \
    -ldflags "-s -w -X vantage/internal/version.Version=${VERSION} -X vantage/internal/version.Commit=${COMMIT} -X vantage/internal/version.BuildTime=${BUILD_TIME}" \
    -o /out/vantage-api ./cmd/vantage-api

# ── Stage 3: Minimal non-root runtime image ─────────────────────────────────
FROM alpine:3.21
LABEL org.opencontainers.image.licenses="LicenseRef-MITNC-1.1"
RUN apk add --no-cache ca-certificates tzdata iputils traceroute bind-tools wget \
 && addgroup -g 999 -S vantage \
 && adduser -u 999 -S -G vantage -h /data -s /sbin/nologin vantage \
 && mkdir -p /app/web /data /plugins \
 && chown -R vantage:vantage /data /plugins

WORKDIR /app
COPY --from=go-builder /out/vantage-api /app/vantage-api
COPY --from=web-builder /src/dist /app/web

ENV HOST=0.0.0.0 \
    PORT=8787 \
    DATA_DIR=/data \
    VANTAGE_WEB_DIR=/app/web \
    PLUGIN_DIR=/plugins \
    VANTAGE_DEPLOYMENT_MODE=docker \
    VANTAGE_GUARD_SOCKET=off \
    GOMEMLIMIT=64MiB \
    GOGC=50

USER vantage:vantage
EXPOSE 8787
VOLUME ["/data"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD wget -qO- "http://127.0.0.1:${PORT}/api/health" >/dev/null 2>&1 || exit 1

ENTRYPOINT ["/app/vantage-api"]
