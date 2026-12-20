# ---- build ----
# BUILDPLATFORM 由 buildx 注入（如 linux/amd64），让 builder 始终在原生架构运行；
# TARGETARCH 是目标架构（amd64 / arm64），Go 直接交叉编译，无需 QEMU 模拟 builder。
# 普通 docker/podman build 未注入这些变量时，下面的默认值保证单架构构建仍可用。
ARG BUILDPLATFORM=linux/amd64
FROM --platform=$BUILDPLATFORM golang:1.26-alpine AS builder
ARG TARGETARCH=amd64
WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download
COPY . .

# 纯静态二进制：modernc.org/sqlite 不依赖 cgo，镜像保持 Alpine 兼容
RUN CGO_ENABLED=0 GOOS=linux GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags="-s -w" -o /out/trojan-admin ./cmd/trojan-admin

# ---- runtime：继承上游镜像，只新增管理二进制 ----
FROM p4gefau1t/trojan-go:latest

COPY --from=builder /out/trojan-admin /usr/local/bin/trojan-admin

ENV TROJAN_GO_BIN=/usr/local/bin/trojan-go \
    TROJAN_GO_CONFIG=/etc/trojan-go/config.json \
    TROJAN_ADMIN_LISTEN=127.0.0.1:10001 \
    TROJAN_ADMIN_DB=/data/trojan-admin.db

VOLUME ["/data"]
EXPOSE 10001

HEALTHCHECK --interval=30s --timeout=3s --start-period=15s --retries=3 \
  CMD wget -qO- http://127.0.0.1:10001/healthz >/dev/null 2>&1 || exit 1

ENTRYPOINT ["/usr/local/bin/trojan-admin"]
