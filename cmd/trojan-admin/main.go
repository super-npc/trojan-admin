// Command trojan-admin 是 trojan-go 的用户管理后台：HTTP API + 单文件页面 + 进程守护。
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/npc/trojan-admin/internal/api"
	"github.com/npc/trojan-admin/internal/config"
	"github.com/npc/trojan-admin/internal/meter"
	"github.com/npc/trojan-admin/internal/mock"
	"github.com/npc/trojan-admin/internal/reconcile"
	"github.com/npc/trojan-admin/internal/store"
	"github.com/npc/trojan-admin/internal/supervisor"
	"github.com/npc/trojan-admin/internal/trojan"
	"github.com/npc/trojan-admin/migrate"
)

func main() {
	log.SetFlags(log.LstdFlags | log.Lmicroseconds)
	sub := "serve"
	if len(os.Args) > 1 {
		sub = os.Args[1]
	}
	var err error
	switch sub {
	case "serve":
		err = serveWith(true)
	case "preview":
		// 本地预览：不拉起 trojan-go 子进程，连 mock/已有 gRPC 服务即可。
		err = serveWith(false)
	case "mock":
		err = mock.Run(os.Args[2:])
	case "healthz":
		err = healthzCmd()
	case "reconcile-once":
		err = reconcileOnce()
	case "migrate":
		err = migrate.Run(os.Args[2:])
	default:
		fmt.Fprintln(os.Stderr, "用法: trojan-admin [serve|preview|mock [-addr addr]|healthz|reconcile-once|migrate ...]")
		os.Exit(2)
	}
	if err != nil {
		log.Fatalf("[fatal] %v", err)
	}
}

func serveWith(withSupervisor bool) error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	st, err := store.Open(cfg.DBPath)
	if err != nil {
		return err
	}
	defer st.Close()

	client, err := trojan.New(cfg.TrojanAPI, apiTLSConfig(cfg))
	if err != nil {
		return err
	}
	defer client.Close()

	var sup *supervisor.Supervisor
	if withSupervisor {
		sup = supervisor.New(cfg.TrojanGoBin, cfg.TrojanGoCfg)
		if err = sup.Start(); err != nil {
			return err
		}
		defer sup.Stop()
	} else {
		log.Printf("[preview] 跳过 trojan-go 子进程托管，使用已有 gRPC 服务: %s", cfg.TrojanAPI)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	rec := reconcile.New(st, client, cfg.OrphanAllow)
	m := meter.New(st, client, cfg.PollInterval)
	go m.Run(ctx)
	go func() {
		t := time.NewTicker(cfg.ReconcileInt)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if _, err := rec.Run(ctx); err != nil {
					log.Printf("[reconcile] 定时对账失败: %v", err)
				}
			}
		}
	}()
	// trojan-go 每次重启后立刻对账（preview 模式没有子进程，不需要）
	if sup != nil {
		go func() {
			for {
				select {
				case <-ctx.Done():
					return
				case <-sup.Restarts():
					// 等 gRPC 端口重新可用
					if waitAPI(ctx, client) == nil {
						if _, err := rec.Run(ctx); err != nil {
							log.Printf("[reconcile] 重启后对账失败: %v", err)
						}
					}
				}
			}
		}()
	}

	if err = waitAPI(ctx, client); err != nil {
		return err
	}
	if _, err = rec.Run(ctx); err != nil {
		return fmt.Errorf("启动对账失败: %w", err)
	}

	srv, err := api.New(cfg, st, client, rec, m)
	if err != nil {
		return err
	}
	httpErr := make(chan error, 1)
	go func() { httpErr <- srv.Start(cfg.Listen) }()
	log.Printf("[serve] 管理 API 已启动: http://%s/ui/", cfg.Listen)

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	select {
	case sig := <-sigCh:
		log.Printf("[serve] 收到 %s，开始优雅关闭", sig)
	case err = <-httpErr:
		log.Printf("[serve] HTTP 服务退出: %v", err)
	}

	cancel()
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer shutdownCancel()
	if e := srv.Shutdown(shutdownCtx); e != nil {
		log.Printf("[serve] HTTP 关闭异常: %v", e)
	}
	if sup != nil {
		if e := sup.Stop(); e != nil {
			log.Printf("[serve] trojan-go 关闭异常: %v", e)
		}
	}
	return err
}

// waitAPI 等待 trojan-go gRPC 就绪（容器刚启动时会有短暂窗口）。
func waitAPI(ctx context.Context, c *trojan.Client) error {
	deadline := time.Now().Add(30 * time.Second)
	for {
		checkCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		_, err := c.List(checkCtx)
		cancel()
		if err == nil {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("等待 trojan-go API 超时: %w", err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
}

func apiTLSConfig(cfg *config.Config) *tls.Config {
	if cfg.APITLSCert == "" {
		return nil // plaintext，要求 api_addr 只绑 loopback
	}
	return &tls.Config{
		RootCAs:    loadCA(cfg.APITLSCert),
		ServerName: cfg.APITLSName,
		MinVersion: tls.VersionTLS12,
	}
}

func loadCA(path string) *x509.CertPool {
	pool := x509.NewCertPool()
	b, err := os.ReadFile(path)
	if err != nil {
		log.Printf("[tls] 读取 API 证书失败，改用系统根证书: %v", err)
		return pool
	}
	if !pool.AppendCertsFromPEM(b) {
		log.Printf("[tls] 证书不是合法 PEM，改用系统根证书")
	}
	return pool
}

// healthzCmd 直接请求本地 HTTP 健康检查，便于 Dockerfile HEALTHCHECK 之外的手工排查。
func healthzCmd() error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	addr := cfg.Listen
	if strings.HasPrefix(addr, ":") {
		addr = "127.0.0.1" + addr
	}
	addr = strings.Replace(addr, "0.0.0.0", "127.0.0.1", 1)
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get("http://" + addr + "/healthz")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	fmt.Print(string(b))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("healthz 返回 %d", resp.StatusCode)
	}
	return nil
}

func reconcileOnce() error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	st, err := store.Open(cfg.DBPath)
	if err != nil {
		return err
	}
	defer st.Close()
	client, err := trojan.New(cfg.TrojanAPI, apiTLSConfig(cfg))
	if err != nil {
		return err
	}
	defer client.Close()
	r, err := reconcile.New(st, client, cfg.OrphanAllow).Run(context.Background())
	if err != nil {
		return err
	}
	b, _ := json.Marshal(r)
	fmt.Println(string(b))
	return nil
}
