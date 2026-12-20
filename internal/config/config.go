// Package config 负责从环境变量读取并校验运行配置。
// 原则：缺 Token 直接拒绝启动；所有路径/地址都给可落地默认值，便于 dev 环境直接跑。
package config

import (
	"encoding/hex"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// Config 是全局运行配置。
type Config struct {
	Listen       string // 管理 API 监听地址，默认 127.0.0.1:10001
	Token        string // 管理 Token，必填（文件或环境变量）
	MasterKey    []byte // AES-GCM 主密钥，32 字节；为空则不存明文密码
	DBPath       string // SQLite 文件
	TrojanGoBin  string // trojan-go 二进制路径
	TrojanGoCfg  string // trojan-go 配置路径
	TrojanAPI    string // trojan-go gRPC 地址，默认 127.0.0.1:10000
	ServerAddr   string // 客户端配置里的服务器地址，如 hkevoxt.example:443
	APITLSCert   string // 可选：连接 trojan-go API 的 TLS 根证书
	APITLSName   string // 可选：TLS ServerName 覆盖
	PollInterval time.Duration
	ReconcileInt time.Duration
	OrphanAllow  map[string]bool // 对账时允许保留的幽灵 hash
}

// Load 读取环境变量并校验必填项。
func Load() (*Config, error) {
	c := &Config{
		Listen:       env("TROJAN_ADMIN_LISTEN", "127.0.0.1:10001"),
		DBPath:       env("TROJAN_ADMIN_DB", "/data/trojan-admin.db"),
		TrojanGoBin:  env("TROJAN_GO_BIN", "/usr/local/bin/trojan-go"),
		TrojanGoCfg:  env("TROJAN_GO_CONFIG", "/etc/trojan-go/config.json"),
		TrojanAPI:    env("TROJAN_GO_API_ADDR", "127.0.0.1:10000"),
		ServerAddr:   os.Getenv("TROJAN_ADMIN_SERVER_ADDR"),
		APITLSCert:   os.Getenv("TROJAN_ADMIN_API_TLS_CERT"),
		APITLSName:   os.Getenv("TROJAN_ADMIN_API_TLS_NAME"),
		OrphanAllow:  map[string]bool{},
	}

	var err error
	if c.Token, err = loadToken(); err != nil {
		return nil, err
	}
	if c.MasterKey, err = loadMasterKey(); err != nil {
		return nil, err
	}
	if c.PollInterval, err = duration("TROJAN_ADMIN_POLL_INTERVAL", 60*time.Second); err != nil {
		return nil, err
	}
	if c.ReconcileInt, err = duration("TROJAN_ADMIN_RECONCILE_INTERVAL", 5*time.Minute); err != nil {
		return nil, err
	}
	for _, h := range strings.Split(os.Getenv("TROJAN_ADMIN_ORPHAN_ALLOWLIST"), ",") {
		if h = strings.TrimSpace(h); h != "" {
			c.OrphanAllow[strings.ToLower(h)] = true
		}
	}
	return c, nil
}

func loadToken() (string, error) {
	if path := os.Getenv("TROJAN_ADMIN_TOKEN_FILE"); path != "" {
		b, err := os.ReadFile(path)
		if err != nil {
			return "", fmt.Errorf("读取 TROJAN_ADMIN_TOKEN_FILE 失败: %w", err)
		}
		t := strings.TrimSpace(string(b))
		if t == "" {
			return "", fmt.Errorf("TROJAN_ADMIN_TOKEN_FILE 为空，拒绝启动")
		}
		return t, nil
	}
	// dev 便利：允许环境变量注入，但生产请用文件挂载（见 README）。
	if t := strings.TrimSpace(os.Getenv("TROJAN_ADMIN_TOKEN")); t != "" {
		return t, nil
	}
	return "", fmt.Errorf("未配置管理 Token（TROJAN_ADMIN_TOKEN_FILE 或 TROJAN_ADMIN_TOKEN），拒绝启动")
}

func loadMasterKey() ([]byte, error) {
	path := os.Getenv("TROJAN_ADMIN_MASTER_KEY_FILE")
	if path == "" {
		return nil, nil // 降级：只存 hash，不存明文
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("读取 TROJAN_ADMIN_MASTER_KEY_FILE 失败: %w", err)
	}
	s := strings.TrimSpace(string(b))
	key, err := hex.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("主密钥必须是 64 位十六进制字符串: %w", err)
	}
	if len(key) != 32 {
		return nil, fmt.Errorf("主密钥必须是 32 字节（64 位十六进制），当前 %d 字节", len(key))
	}
	return key, nil
}

func env(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

func duration(key string, def time.Duration) (time.Duration, error) {
	v := os.Getenv(key)
	if v == "" {
		return def, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return 0, fmt.Errorf("%s 格式错误: %w", key, err)
	}
	if d <= 0 {
		return 0, fmt.Errorf("%s 必须大于 0", key)
	}
	return d, nil
}

// ParseLimit 把页面的 "5mb" / "512kb" 转成字节；0 表示不限。
func ParseLimit(s string) (int64, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" || s == "0" {
		return 0, nil
	}
	mul := int64(1)
	switch {
	case strings.HasSuffix(s, "mb"):
		mul, s = 1024*1024, strings.TrimSuffix(s, "mb")
	case strings.HasSuffix(s, "kb"):
		mul, s = 1024, strings.TrimSuffix(s, "kb")
	case strings.HasSuffix(s, "b"):
		s = strings.TrimSuffix(s, "b")
	}
	n, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("非法限速值 %q", s)
	}
	return n * mul, nil
}
