// Package api 用 echo v4 提供管理 HTTP API 与单文件管理页。
// 页面与 API 同源（127.0.0.1:10001），页面只透传 Token，所有鉴权由服务端完成。
package api

import (
	"context"
	"embed"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/labstack/echo/v4"
	"github.com/labstack/echo/v4/middleware"
	"github.com/npc/trojan-admin/internal/config"
	"github.com/npc/trojan-admin/internal/meter"
	"github.com/npc/trojan-admin/internal/reconcile"
	"github.com/npc/trojan-admin/internal/secure"
	"github.com/npc/trojan-admin/internal/store"
	"github.com/npc/trojan-admin/internal/trojan"
	"github.com/npc/trojan-admin/internal/trojan/pb"
)

//go:embed web/admin.html
var webFS embed.FS

// Server 管理 API 服务器。
type Server struct {
	e      *echo.Echo
	cfg    *config.Config
	store  *store.Store
	client *trojan.Client
	rec    *reconcile.Service
	meter  *meter.Meter
	html   []byte
}

// New 构建 echo 服务器并注册路由。
func New(cfg *config.Config, s *store.Store, c *trojan.Client, rec *reconcile.Service, m *meter.Meter) (*Server, error) {
	b, err := webFS.ReadFile("web/admin.html")
	if err != nil {
		return nil, err
	}
	srv := &Server{cfg: cfg, store: s, client: c, rec: rec, meter: m, html: b}
	e := echo.New()
	e.HideBanner = true
	e.HidePort = true
	e.Use(middleware.Recover())
	e.Use(middleware.RequestID())
	e.Use(middleware.LoggerWithConfig(middleware.LoggerConfig{
		Skipper: func(c echo.Context) bool {
			return c.Path() == "/ui/" || c.Path() == "/healthz"
		},
		Format: "${time_rfc3339} ${method} ${uri} ${status} ${latency_human}\n",
	}))

	e.GET("/healthz", srv.healthz)
	e.GET("/ui/", srv.ui)
	e.GET("/ui/admin.html", srv.ui)

	g := e.Group("/api/v1", srv.bearer())
	g.GET("/users", srv.listUsers)
	g.POST("/users", srv.createUser)
	g.GET("/users/:id", srv.getUser)
	g.PATCH("/users/:id", srv.updateUser)
	g.DELETE("/users/:id", srv.deleteUser)
	g.POST("/users/:id/reset-traffic", srv.resetTraffic)
	g.POST("/users/:id/rotate-password", srv.rotatePassword)
	g.GET("/users/:id/client-config", srv.clientConfig)
	g.POST("/reconcile", srv.doReconcile)
	g.GET("/stats", srv.stats)

	srv.e = e
	return srv, nil
}

// Start 阻塞监听。
func (s *Server) Start(addr string) error { return s.e.Start(addr) }

// Shutdown 优雅关闭。
func (s *Server) Shutdown(ctx context.Context) error { return s.e.Shutdown(ctx) }

// ---------- 中间件 ----------

func (s *Server) bearer() echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			h := c.Request().Header.Get(echo.HeaderAuthorization)
			if !strings.HasPrefix(h, "Bearer ") || !secure.Equal(strings.TrimPrefix(h, "Bearer "), s.cfg.Token) {
				return fail(c, http.StatusUnauthorized, "UNAUTHORIZED", "invalid or missing token")
			}
			return next(c)
		}
	}
}

// ---------- 视图 ----------

type StatusView struct {
	Synced        bool   `json:"synced"`
	SyncState     string `json:"syncState"`
	Online        bool   `json:"online"`
	IPCurrent     int32  `json:"ipCurrent"`
	UploadSpeed   uint64 `json:"uploadSpeed"`
	DownloadSpeed uint64 `json:"downloadSpeed"`
}

// isOnline 判断用户当前是否在线。
// trojan-go 的 IpCurrent 仅在 ip_limit>0 时才计数（见 statistic/memory.AddIP），
// ip_limit=0 恒为 0，不能作为唯一依据。speed 由 trojan-go 每秒更新，
// 有实时流量即视为在线；两者取或，兼容"不限连接数但有流量"的用户。
func isOnline(st *pb.UserStatus) bool {
	if st == nil {
		return false
	}
	if st.IpCurrent > 0 {
		return true
	}
	if st.SpeedCurrent != nil &&
		(st.SpeedCurrent.UploadSpeed > 0 || st.SpeedCurrent.DownloadSpeed > 0) {
		return true
	}
	return false
}

type TrafficView struct {
	TotalUpload   int64 `json:"totalUpload"`
	TotalDownload int64 `json:"totalDownload"`
	CycleUpload   int64 `json:"cycleUpload"`
	CycleDownload int64 `json:"cycleDownload"`
}

type UserView struct {
	ID                 int64       `json:"id"`
	UserName           string      `json:"userName"`
	Enable             bool        `json:"enable"`
	PasswordSHA224     string      `json:"passwordSha224"`
	IPLimit            int         `json:"ipLimit"`
	UploadSpeedLimit   int64       `json:"uploadSpeedLimit"`
	DownloadSpeedLimit int64       `json:"downloadSpeedLimit"`
	Status             StatusView  `json:"status"`
	Traffic            TrafficView `json:"traffic"`
}

func toView(u *store.User, st *pb.UserStatus) UserView {
	v := UserView{
		ID:                 u.ID,
		UserName:           u.UserName,
		Enable:             u.Enabled,
		PasswordSHA224:     u.PasswordSHA224,
		IPLimit:            u.IPLimit,
		UploadSpeedLimit:   u.UploadSpeedLimit,
		DownloadSpeedLimit: u.DownloadSpeedLimit,
		Status: StatusView{
			Synced:    st != nil,
			SyncState: u.SyncState,
		},
		Traffic: TrafficView{
			TotalUpload: u.TotalUpload, TotalDownload: u.TotalDownload,
			CycleUpload: u.CycleUpload, CycleDownload: u.CycleDownload,
		},
	}
	if st != nil {
		v.Status.Online = isOnline(st)
		v.Status.IPCurrent = st.IpCurrent
		if st.SpeedCurrent != nil {
			v.Status.UploadSpeed = st.SpeedCurrent.UploadSpeed
			v.Status.DownloadSpeed = st.SpeedCurrent.DownloadSpeed
		}
	}
	return v
}

func fail(c echo.Context, status int, code, msg string) error {
	return c.JSON(status, map[string]string{"code": code, "message": msg})
}

// LimitValue 同时接受数字（字节）与 "5mb"/"512kb" 字符串。
type LimitValue int64

func (l *LimitValue) UnmarshalJSON(b []byte) error {
	if string(b) == "null" {
		*l = 0
		return nil
	}
	if len(b) > 0 && b[0] == '"' {
		var s string
		if err := json.Unmarshal(b, &s); err != nil {
			return err
		}
		v, err := config.ParseLimit(s)
		if err != nil {
			return err
		}
		*l = LimitValue(v)
		return nil
	}
	var n int64
	if err := json.Unmarshal(b, &n); err != nil {
		return err
	}
	if n < 0 {
		n = 0
	}
	*l = LimitValue(n)
	return nil
}

// ---------- 处理器 ----------

func (s *Server) ui(c echo.Context) error {
	h := c.Response().Header()
	h.Set(echo.HeaderContentType, "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Content-Security-Policy", "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'")
	return c.Blob(http.StatusOK, "text/html; charset=utf-8", s.html)
}

func (s *Server) healthz(c echo.Context) error {
	ctx, cancel := context.WithTimeout(c.Request().Context(), 2*time.Second)
	defer cancel()
	if _, err := s.client.List(ctx); err != nil {
		return c.JSON(http.StatusServiceUnavailable, map[string]string{"status": "error", "api": err.Error()})
	}
	return c.JSON(http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) liveMap(c echo.Context) map[string]*pb.UserStatus {
	statuses, err := s.client.List(c.Request().Context())
	if err != nil {
		log.Printf("[api] 获取实时状态失败: %v", err)
		return nil
	}
	m := make(map[string]*pb.UserStatus, len(statuses))
	for _, st := range statuses {
		if st.User != nil {
			m[st.User.Hash] = st
		}
	}
	return m
}

func (s *Server) listUsers(c echo.Context) error {
	users, err := s.store.All()
	if err != nil {
		return fail(c, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
	}
	live := s.liveMap(c)
	out := make([]UserView, 0, len(users))
	for _, u := range users {
		out = append(out, toView(u, live[u.PasswordSHA224]))
	}
	return c.JSON(http.StatusOK, map[string]any{"users": out, "total": len(out)})
}

func (s *Server) getUser(c echo.Context) error {
	id, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil {
		return fail(c, http.StatusBadRequest, "BAD_REQUEST", "invalid id")
	}
	u, err := s.store.GetByID(id)
	if err != nil {
		return fail(c, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
	}
	if u == nil {
		return fail(c, http.StatusNotFound, "USER_NOT_FOUND", "user not found")
	}
	st, _, _ := s.client.Get(c.Request().Context(), u.PasswordSHA224)
	return c.JSON(http.StatusOK, toView(u, st))
}

type createReq struct {
	UserName           string     `json:"userName"`
	Enable             *bool      `json:"enable"`
	IPLimit            LimitValue `json:"ipLimit"`
	UploadSpeedLimit   LimitValue `json:"uploadSpeedLimit"`
	DownloadSpeedLimit LimitValue `json:"downloadSpeedLimit"`
}

func (s *Server) createUser(c echo.Context) error {
	key := c.Request().Header.Get("Idempotency-Key")
	if key != "" {
		if cached, ok, err := s.store.GetIdempotent(key); err == nil && ok {
			return c.Blob(http.StatusOK, echo.MIMEApplicationJSONCharsetUTF8, cached)
		}
	}
	var req createReq
	if err := c.Bind(&req); err != nil {
		return fail(c, http.StatusBadRequest, "BAD_REQUEST", err.Error())
	}
	if strings.TrimSpace(req.UserName) == "" {
		return fail(c, http.StatusBadRequest, "BAD_REQUEST", "userName is required")
	}
	enable := true
	if req.Enable != nil {
		enable = *req.Enable
	}
	password := secure.RandomPassword()
	hash := secure.SHA224(password)
	var enc []byte
	if len(s.cfg.MasterKey) > 0 {
		var err error
		if enc, err = secure.Encrypt(password, s.cfg.MasterKey); err != nil {
			return fail(c, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		}
	}
	u := &store.User{
		UserName: req.UserName, PasswordSHA224: hash, PasswordEnc: enc, Enabled: enable,
		IPLimit: int(req.IPLimit), UploadSpeedLimit: int64(req.UploadSpeedLimit),
		DownloadSpeedLimit: int64(req.DownloadSpeedLimit),
	}
	if err := s.store.Insert(u); err != nil {
		return fail(c, http.StatusConflict, "USER_EXISTS", err.Error())
	}
	if enable {
		if err := s.client.Set(c.Request().Context(), hash, pb.SetUsersRequest_Add,
			int32(u.IPLimit), uint64(u.UploadSpeedLimit), uint64(u.DownloadSpeedLimit)); err != nil {
			_ = s.store.SoftDelete(u.ID)
			_ = s.store.UpdateSyncState(u.ID, "ERROR", err.Error())
			return fail(c, http.StatusInternalServerError, "TROJAN_API_ERROR", err.Error())
		}
	}
	view := toView(u, nil)
	resp := map[string]any{"id": view.ID, "userName": view.UserName, "enable": view.Enable,
		"password": password, "passwordSha224": view.PasswordSHA224,
		"ipLimit": view.IPLimit, "uploadSpeedLimit": view.UploadSpeedLimit,
		"downloadSpeedLimit": view.DownloadSpeedLimit, "status": view.Status, "traffic": view.Traffic}
	if key != "" {
		_ = s.store.SaveIdempotent(key, resp)
	}
	return c.JSON(http.StatusCreated, resp)
}

type updateReq struct {
	UserName           *string     `json:"userName"`
	Enable             *bool       `json:"enable"`
	IPLimit            *LimitValue `json:"ipLimit"`
	UploadSpeedLimit   *LimitValue `json:"uploadSpeedLimit"`
	DownloadSpeedLimit *LimitValue `json:"downloadSpeedLimit"`
}

func (s *Server) updateUser(c echo.Context) error {
	id, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil {
		return fail(c, http.StatusBadRequest, "BAD_REQUEST", "invalid id")
	}
	u, err := s.store.GetByID(id)
	if err != nil {
		return fail(c, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
	}
	if u == nil {
		return fail(c, http.StatusNotFound, "USER_NOT_FOUND", "user not found")
	}
	var req updateReq
	if err = c.Bind(&req); err != nil {
		return fail(c, http.StatusBadRequest, "BAD_REQUEST", err.Error())
	}
	if req.UserName != nil && strings.TrimSpace(*req.UserName) != "" {
		u.UserName = strings.TrimSpace(*req.UserName)
	}
	if req.Enable != nil {
		u.Enabled = *req.Enable
	}
	if req.IPLimit != nil {
		u.IPLimit = int(*req.IPLimit)
	}
	if req.UploadSpeedLimit != nil {
		u.UploadSpeedLimit = int64(*req.UploadSpeedLimit)
	}
	if req.DownloadSpeedLimit != nil {
		u.DownloadSpeedLimit = int64(*req.DownloadSpeedLimit)
	}
	// 先落库再调 gRPC：失败时 reconcile 兜底
	if err = s.store.Update(u); err != nil {
		return fail(c, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
	}
	ctx := c.Request().Context()
	if !u.Enabled {
		if err = s.client.Set(ctx, u.PasswordSHA224, pb.SetUsersRequest_Delete, 0, 0, 0); err != nil {
			_ = s.store.UpdateSyncState(u.ID, "ERROR", err.Error())
			return fail(c, http.StatusInternalServerError, "TROJAN_API_ERROR", err.Error())
		}
	} else {
		_, found, getErr := s.client.Get(ctx, u.PasswordSHA224)
		if getErr != nil {
			_ = s.store.UpdateSyncState(u.ID, "ERROR", getErr.Error())
			return fail(c, http.StatusInternalServerError, "TROJAN_API_ERROR", getErr.Error())
		}
		op := pb.SetUsersRequest_Modify
		if !found {
			op = pb.SetUsersRequest_Add
		}
		if err = s.client.Set(ctx, u.PasswordSHA224, op, int32(u.IPLimit),
			uint64(u.UploadSpeedLimit), uint64(u.DownloadSpeedLimit)); err != nil {
			_ = s.store.UpdateSyncState(u.ID, "ERROR", err.Error())
			return fail(c, http.StatusInternalServerError, "TROJAN_API_ERROR", err.Error())
		}
	}
	st, _, _ := s.client.Get(ctx, u.PasswordSHA224)
	return c.JSON(http.StatusOK, toView(u, st))
}

func (s *Server) deleteUser(c echo.Context) error {
	id, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil {
		return fail(c, http.StatusBadRequest, "BAD_REQUEST", "invalid id")
	}
	u, err := s.store.GetByID(id)
	if err != nil || u == nil {
		return fail(c, http.StatusNotFound, "USER_NOT_FOUND", "user not found")
	}
	if err = s.store.SoftDelete(id); err != nil {
		return fail(c, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
	}
	if err = s.client.Set(c.Request().Context(), u.PasswordSHA224, pb.SetUsersRequest_Delete, 0, 0, 0); err != nil {
		log.Printf("[api] 删除 trojan 用户失败（对账会清理）: %v", err)
	}
	return c.JSON(http.StatusOK, map[string]any{"deleted": id})
}

func (s *Server) resetTraffic(c echo.Context) error {
	u, err := s.userByParam(c)
	if err != nil {
		return err
	}
	if err = s.client.ResetTraffic(c.Request().Context(), u.PasswordSHA224); err != nil {
		return fail(c, http.StatusInternalServerError, "TROJAN_API_ERROR", err.Error())
	}
	if err = s.store.ResetCounters(u.ID); err != nil {
		return fail(c, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
	}
	return c.JSON(http.StatusOK, map[string]any{"reset": u.ID})
}

func (s *Server) rotatePassword(c echo.Context) error {
	u, err := s.userByParam(c)
	if err != nil {
		return err
	}
	oldHash := u.PasswordSHA224
	password := secure.RandomPassword()
	newHash := secure.SHA224(password)
	var enc []byte
	if len(s.cfg.MasterKey) > 0 {
		if enc, err = secure.Encrypt(password, s.cfg.MasterKey); err != nil {
			return fail(c, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		}
	}
	// DB 先行：任何一步失败，reconcile 都会把状态收敛到新 hash
	if err = s.store.RotatePassword(u.ID, newHash, enc); err != nil {
		return fail(c, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
	}
	ctx := c.Request().Context()
	if err = s.client.Set(ctx, newHash, pb.SetUsersRequest_Add, int32(u.IPLimit),
		uint64(u.UploadSpeedLimit), uint64(u.DownloadSpeedLimit)); err != nil {
		return fail(c, http.StatusInternalServerError, "TROJAN_API_ERROR", err.Error())
	}
	warning := ""
	if err = s.client.Set(ctx, oldHash, pb.SetUsersRequest_Delete, 0, 0, 0); err != nil {
		warning = "旧密码清理失败，对账会自动处理: " + err.Error()
		log.Printf("[api] %s", warning)
	}
	return c.JSON(http.StatusOK, map[string]any{
		"password": password, "passwordSha224": newHash, "warning": warning,
	})
}

func (s *Server) clientConfig(c echo.Context) error {
	u, err := s.userByParam(c)
	if err != nil {
		return err
	}
	if len(u.PasswordEnc) == 0 {
		return fail(c, http.StatusConflict, "PASSWORD_UNAVAILABLE", "未配置主密钥，无法导出；请使用轮换密码获取新密码")
	}
	password, err := secure.Decrypt(u.PasswordEnc, s.cfg.MasterKey)
	if err != nil {
		return fail(c, http.StatusInternalServerError, "DECRYPT_ERROR", err.Error())
	}
	resp := map[string]any{"password": password, "userName": u.UserName}
	if s.cfg.ServerAddr != "" {
		link := "trojan://" + url.QueryEscape(password) + "@" + s.cfg.ServerAddr + "#" + url.QueryEscape(u.UserName)
		resp["url"] = link
	} else {
		resp["note"] = "未配置 TROJAN_ADMIN_SERVER_ADDR，仅返回密码"
	}
	return c.JSON(http.StatusOK, resp)
}

func (s *Server) doReconcile(c echo.Context) error {
	r, err := s.rec.Run(c.Request().Context())
	if err != nil {
		return fail(c, http.StatusInternalServerError, "RECONCILE_ERROR", err.Error())
	}
	return c.JSON(http.StatusOK, r)
}

func (s *Server) stats(c echo.Context) error {
	users, err := s.store.All()
	if err != nil {
		return fail(c, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
	}
	live := s.liveMap(c)
	var online int
	var cycle int64
	for _, u := range users {
		cycle += u.CycleUpload + u.CycleDownload
		if isOnline(live[u.PasswordSHA224]) {
			online++
		}
	}
	return c.JSON(http.StatusOK, map[string]any{
		"users": len(users), "online": online, "cycleTraffic": cycle,
	})
}

func (s *Server) userByParam(c echo.Context) (*store.User, error) {
	id, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil {
		return nil, fail(c, http.StatusBadRequest, "BAD_REQUEST", "invalid id")
	}
	u, err := s.store.GetByID(id)
	if err != nil {
		return nil, fail(c, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
	}
	if u == nil {
		return nil, fail(c, http.StatusNotFound, "USER_NOT_FOUND", "user not found")
	}
	return u, nil
}

// HealthCheck 供 cmd 的 healthz 子命令复用。
func (s *Server) HealthCheck(ctx context.Context) error {
	if _, err := s.client.List(ctx); err != nil {
		return fmt.Errorf("trojan api: %w", err)
	}
	return nil
}
