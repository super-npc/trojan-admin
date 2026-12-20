# trojan-admin

Go 实现的 trojan-go 用户管理后台（echo v4 + gRPC + SQLite + 单文件页面）。

## 功能

- 通过 trojan-go 官方 gRPC API 增删改查用户、限速/IP 限制、流量清零
- SQLite 持久化用户台账与累计流量；trojan-go 重启后自动对账，用户不丢
- 单文件管理页 `/ui/`：查看用户/流量、新增、编辑、禁用、删除、重置流量、轮换密码、客户端配置、手动对账
- 作为 PID 1 守护 trojan-go 子进程，信号转发 + 退避重启

## 本地开发（dev）

### 最快预览（无需 trojan-go）

```bash
cd /Users/npc/git/_my_projects/trojan-admin
./dev.sh start        # 自动编译、生成 Token、启动 mock gRPC + 管理后台
./dev.sh seed         # 可选：创建两个示例用户（幂等）
./dev.sh status       # 查看进程/端口状态
./dev.sh stop         # 停止全部
```

- 管理页：`http://127.0.0.1:10011/ui/`，Token 在 `.dev/token`（`start` 时会打印）。打开页面会**自动弹出登录框**，粘贴该 Token 登录；右上角「退出」清除 Token 并重新弹窗；Token 只存 sessionStorage，关标签页即失效。
- 端口刻意与生产默认 10001 错开（本机常被 Docker/OrbStack 占用）；可用 `TROJAN_ADMIN_DEV_LISTEN` / `TROJAN_ADMIN_DEV_MOCK` 覆盖。
- `dev.sh` 跑的是 `preview` 子命令：**不拉起 trojan-go 子进程**，连内存态 mock gRPC；mock 每 3 秒模拟流量增长，便于观察 meter 累计效果。
- 运行产物在 `.dev/`（已 gitignore），含 Token 与 SQLite，不会入库。
- 其他子命令：`./dev.sh restart`、`./dev.sh logs [mock|admin]`。

### 手动开发（连真实 trojan-go）

```bash
cd /Users/npc/git/_my_projects/trojan-admin

# 1. 准备 Token 与主密钥（主密钥可选，不配则不存明文）
openssl rand -hex 32 > /tmp/trojan.token
openssl rand -hex 32 > /tmp/trojan.key
chmod 600 /tmp/trojan.token /tmp/trojan.key

# 2. 启动（需要本机已有 trojan-go 且 api 监听 127.0.0.1:10000）
export TROJAN_ADMIN_TOKEN_FILE=/tmp/trojan.token
export TROJAN_ADMIN_MASTER_KEY_FILE=/tmp/trojan.key
export TROJAN_ADMIN_DB=/tmp/trojan-admin.db
export TROJAN_GO_BIN=/usr/local/bin/trojan-go
export TROJAN_GO_CONFIG=/etc/trojan-go/config.json
go run ./cmd/trojan-admin serve

# 3. 浏览器打开
open http://127.0.0.1:10001/ui/
```

> dev 也可以用 `TROJAN_ADMIN_TOKEN=<hex>` 直接注入，但**生产禁止**：进程列表/环境变量可能泄露。

## 构建流水线（CI/CD）

`.github/workflows/deploy-golang.yml` 负责构建并推送镜像到 DockerHub（参考 `bronya-cloud/.github/workflows/deploy-golang.yml`）。

- **触发**：push（`**/*.go`、`**/*.html`（admin.html 经 go:embed 编进二进制，必须触发）、`go.mod`、`go.sum`、`Dockerfile`、workflow 自身变动）、`workflow_dispatch` 手动触发，或 `repository_dispatch`（`deploy` / `deploy-golang` / `deploy-trojan-admin`）。
- **门禁**：`gofmt -l` → `go vet ./...` → `go test ./... -count=1`，任一失败不推镜像。
- **产物**：`docker.io/supernpc/trojan-go-admin:latest` + `docker.io/supernpc/trojan-go-admin:sha-<commit>`（后者用于回滚）。
- **平台**：`linux/amd64` + `linux/arm64` 双架构。上游 `p4gefau1t/trojan-go:latest` 自带 arm64 层；Dockerfile 的 builder 用 `--platform=$BUILDPLATFORM` + `GOARCH=${TARGETARCH}` 在原生 amd64 上交叉编译，不需要 QEMU 模拟 builder（workflow 里的 setup-qemu 仅兜底）。
- `--provenance=false --sbom=false` 保证 `:latest` 是干净的双架构 index；推送后校验 manifest 同时含 amd64/arm64，再 `docker pull` 自检入口。
- **所需 secrets**（repo 或 org 级）：`DOCKERHUB_USERNAME`、`DOCKERHUB_TOKEN`、`GIT_TOKEN`；日志上报另需 `OPENOBSERVE_ENDPOINT`、`OPENOBSERVE_USERNAME`、`OPENOBSERVE_KEY`（未配置时上报 job 会失败，但不影响镜像构建）。

## 生产部署（prod）

```bash
# 1. 拉取 CI 镜像（默认镜像名已写在 03-trojan.sh 中；本地构建见下方备选）
podman pull docker.io/supernpc/trojan-go-admin:latest

# 2. 在 config 目录生成凭证
sudo bash /Users/npc/git/npc_docker/start-up/shell/03-trojan.sh  # 脚本会自动生成 admin.token

# 3. 切流并重启（如需回滚，把镜像 tag 换成对应的 sha-<commit>）
sudo bash /Users/npc/git/npc_docker/start-up/shell/start-all.sh

# 4. 验证
podman exec trojan /usr/local/bin/trojan-admin healthz
```

本地构建镜像时跳过第 1 步，并在第 3 步显式覆盖：

```bash
podman build -t trojan-go-admin:latest .
TROJAN_ADMIN_IMAGE=trojan-go-admin:latest sudo bash /Users/npc/git/npc_docker/start-up/shell/start-all.sh
```

生产必须项：

1. `api.api_addr` 必须是 `127.0.0.1`（历史默认 `0.0.0.0` 属于高危暴露，当前配置已收敛）
2. Token 用文件挂载，权限 0600；不要写进镜像或 compose 文件
3. 管理页默认只听 `127.0.0.1:10001`（安全）；若按当前部署改为 `0.0.0.0:10001` 以远程直连，**必须在防火墙/安全组只放行你的 IP**，否则 Bearer Token 接口对公网裸奔；更稳妥的做法是保持 loopback + SSH 隧道/nginx 8443 + TLS
4. 上游镜像 `p4gefau1t/trojan-go:latest` 上线前改 digest 固定，避免 API 行为漂移

## 环境变量

| 变量 | 默认 | 说明 |
|---|---|---|
| `TROJAN_ADMIN_LISTEN` | `127.0.0.1:10001` | 管理 API/页面监听地址；当前部署脚本/compose 显式设为 `0.0.0.0:10001` 以支持远程直连 |
| `TROJAN_ADMIN_TOKEN_FILE` | 空 | Token 文件，必填（或用 `TROJAN_ADMIN_TOKEN`） |
| `TROJAN_ADMIN_MASTER_KEY_FILE` | 空 | 32 字节 hex 主密钥；不配则不存明文、禁用客户端配置导出 |
| `TROJAN_ADMIN_DB` | `/data/trojan-admin.db` | SQLite 路径 |
| `TROJAN_GO_BIN` | `/usr/local/bin/trojan-go` | trojan-go 二进制 |
| `TROJAN_GO_CONFIG` | `/etc/trojan-go/config.json` | trojan-go 配置 |
| `TROJAN_GO_API_ADDR` | `127.0.0.1:10000` | trojan-go gRPC 地址 |
| `TROJAN_ADMIN_SERVER_ADDR` | 空 | 客户端配置里的 `host:port`，如 `hkevoxt.example:443` |
| `TROJAN_ADMIN_API_TLS_CERT` | 空 | 可选：连接 trojan-go API 的 CA 证书 |
| `TROJAN_ADMIN_POLL_INTERVAL` | `60s` | 流量轮询间隔 |
| `TROJAN_ADMIN_RECONCILE_INTERVAL` | `5m` | 定时对账间隔 |
| `TROJAN_ADMIN_ORPHAN_ALLOWLIST` | 空 | 逗号分隔的 hash，切流期允许保留的幽灵账号 |

## API 速查

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/ui/` | 单文件管理页 |
| GET | `/healthz` | 健康检查 |
| GET | `/api/v1/users` | 用户列表（含实时状态） |
| POST | `/api/v1/users` | 新增（响应一次性返回明文密码） |
| PATCH | `/api/v1/users/{id}` | 编辑/禁用/启用 |
| DELETE | `/api/v1/users/{id}` | 删除 |
| POST | `/api/v1/users/{id}/reset-traffic` | 重置本周期流量 |
| POST | `/api/v1/users/{id}/rotate-password` | 轮换密码 |
| GET | `/api/v1/users/{id}/client-config` | 导出客户端配置 |
| POST | `/api/v1/reconcile` | 手动对账 |
| GET | `/api/v1/stats` | 汇总 |

## 迁移 Java 数据

```bash
trojan-admin migrate --from mysql \
  --dsn 'user:pass@tcp(host:3306)/melody?charset=utf8mb4' \
  --table trojan_user --db /data/trojan-admin.db --dry-run

trojan-admin migrate --from csv --file users.csv --db /data/trojan-admin.db
```

CSV 表头需包含：`userName,password,passwordSha224,enable,ipLimit,uploadLimit,downloadLimit`。
迁移会重新计算 `sha224(password)` 并与原值比对，不一致的行跳过。

## 测试

```bash
go test ./...
```

## 常见坑

- **加密方式**：必须用标准 SHA-224 小写 hex，与 Java BouncyCastle / trojan-go 完全一致；不要换成 SHA-256。
- **限速单位**：API 用字节/秒，`5mb` 要转成 `5242880`；`0` 表示不限。
- **gRPC 的 TrafficTotal**：只有重置流量时传非 nil，否则 `Modify` 会把用户计数清零。
- **SpeedLimit 必须非 nil**：trojan-go 的 Add 分支只有在此字段非 nil 时才应用 IP 限制。
- **内存态用户**：trojan-go 重启后 API 增加的用户会消失，靠本程序启动时/重启后对账恢复。
- **SQLite 驱动**：必须用 `modernc.org/sqlite`，换回 `mattn/go-sqlite3` 会破坏 `CGO_ENABLED=0` 静态编译。
