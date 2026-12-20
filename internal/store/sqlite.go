// Package store 负责 SQLite 用户台账、累计流量与幂等键的持久化。
// 使用 modernc.org/sqlite（纯 Go），保证 CGO_ENABLED=0 静态编译可用。
package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	_ "modernc.org/sqlite"
)

// User 对应 trojan_user 表的一行。所有流量/限速字段单位均为字节、字节每秒。
type User struct {
	ID                 int64
	UserName           string
	PasswordSHA224     string
	PasswordEnc        []byte
	Enabled            bool
	IPLimit            int
	UploadSpeedLimit   int64
	DownloadSpeedLimit int64
	TotalUpload        int64
	TotalDownload      int64
	CycleUpload        int64
	CycleDownload      int64
	LastUpload         int64
	LastDownload       int64
	SyncState          string
	SyncError          string
	CreatedAt          int64
	UpdatedAt          int64
	DeletedAt          sql.NullInt64
}

// Store 包装数据库连接。单节点场景用 MaxOpenConns(1) 规避写锁竞争。
type Store struct {
	db *sql.DB
}

// Open 打开（必要时创建）数据库并建表。
func Open(path string) (*Store, error) {
	if d := filepath.Dir(path); d != "." && d != "/" {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return nil, fmt.Errorf("创建数据目录失败: %w", err)
		}
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	if _, err = db.Exec(`PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000; PRAGMA foreign_keys=ON;`); err != nil {
		db.Close()
		return nil, err
	}
	s := &Store{db: db}
	if err = s.migrate(); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) migrate() error {
	const schema = `
CREATE TABLE IF NOT EXISTS trojan_user (
  id                   INTEGER PRIMARY KEY AUTOINCREMENT,
  username             TEXT    NOT NULL UNIQUE,
  password_sha224      TEXT    NOT NULL UNIQUE,
  password_enc         BLOB,
  enabled              INTEGER NOT NULL DEFAULT 1,
  ip_limit             INTEGER NOT NULL DEFAULT 0,
  upload_speed_limit   INTEGER NOT NULL DEFAULT 0,
  download_speed_limit INTEGER NOT NULL DEFAULT 0,
  total_upload         INTEGER NOT NULL DEFAULT 0,
  total_download       INTEGER NOT NULL DEFAULT 0,
  cycle_upload         INTEGER NOT NULL DEFAULT 0,
  cycle_download       INTEGER NOT NULL DEFAULT 0,
  last_upload          INTEGER NOT NULL DEFAULT 0,
  last_download        INTEGER NOT NULL DEFAULT 0,
  sync_state           TEXT    NOT NULL DEFAULT 'OK',
  sync_error           TEXT    NOT NULL DEFAULT '',
  created_at           INTEGER NOT NULL,
  updated_at           INTEGER NOT NULL,
  deleted_at           INTEGER
);
CREATE INDEX IF NOT EXISTS idx_trojan_user_hash ON trojan_user(password_sha224);
CREATE INDEX IF NOT EXISTS idx_trojan_user_enabled ON trojan_user(enabled, deleted_at);
CREATE TABLE IF NOT EXISTS idempotency (
  key        TEXT PRIMARY KEY,
  response   TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
`
	_, err := s.db.Exec(schema)
	return err
}

// Close 关闭数据库。
func (s *Store) Close() error { return s.db.Close() }

// DB 暴露底层连接，供 migrate 子命令做批量事务。
func (s *Store) DB() *sql.DB { return s.db }

func scanUser(sc interface{ Scan(...any) error }) (*User, error) {
	u := &User{}
	err := sc.Scan(
		&u.ID, &u.UserName, &u.PasswordSHA224, &u.PasswordEnc, &u.Enabled,
		&u.IPLimit, &u.UploadSpeedLimit, &u.DownloadSpeedLimit,
		&u.TotalUpload, &u.TotalDownload, &u.CycleUpload, &u.CycleDownload,
		&u.LastUpload, &u.LastDownload, &u.SyncState, &u.SyncError,
		&u.CreatedAt, &u.UpdatedAt, &u.DeletedAt,
	)
	if err != nil {
		return nil, err
	}
	return u, nil
}

const userCols = `id, username, password_sha224, password_enc, enabled, ip_limit,
 upload_speed_limit, download_speed_limit, total_upload, total_download,
 cycle_upload, cycle_download, last_upload, last_download, sync_state, sync_error,
 created_at, updated_at, deleted_at`

// All 返回所有未软删除用户。
func (s *Store) All() ([]*User, error) {
	rows, err := s.db.Query(`SELECT ` + userCols + ` FROM trojan_user WHERE deleted_at IS NULL ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// GetByID 按主键查询（不含软删除）。
func (s *Store) GetByID(id int64) (*User, error) {
	u, err := scanUser(s.db.QueryRow(`SELECT `+userCols+` FROM trojan_user WHERE id=? AND deleted_at IS NULL`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return u, err
}

// GetByHash 按 SHA-224 查询（不含软删除）。
func (s *Store) GetByHash(hash string) (*User, error) {
	u, err := scanUser(s.db.QueryRow(`SELECT `+userCols+` FROM trojan_user WHERE password_sha224=? AND deleted_at IS NULL`, hash))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return u, err
}

// Insert 插入新用户。
func (s *Store) Insert(u *User) error {
	now := time.Now().Unix()
	_, err := s.db.Exec(`INSERT INTO trojan_user
 (username, password_sha224, password_enc, enabled, ip_limit, upload_speed_limit,
  download_speed_limit, sync_state, sync_error, created_at, updated_at)
 VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
		u.UserName, u.PasswordSHA224, u.PasswordEnc, u.Enabled, u.IPLimit,
		u.UploadSpeedLimit, u.DownloadSpeedLimit, "OK", "", now, now)
	return err
}

// Update 更新可编辑字段，不碰密码与计数。
func (s *Store) Update(u *User) error {
	_, err := s.db.Exec(`UPDATE trojan_user SET username=?, enabled=?, ip_limit=?,
	 upload_speed_limit=?, download_speed_limit=?, sync_state=?, sync_error=?, updated_at=?
	 WHERE id=? AND deleted_at IS NULL`,
		u.UserName, u.Enabled, u.IPLimit, u.UploadSpeedLimit, u.DownloadSpeedLimit,
		u.SyncState, u.SyncError, time.Now().Unix(), u.ID)
	return err
}

// SoftDelete 软删除用户。
func (s *Store) SoftDelete(id int64) error {
	_, err := s.db.Exec(`UPDATE trojan_user SET deleted_at=?, updated_at=?, enabled=0 WHERE id=?`,
		time.Now().Unix(), time.Now().Unix(), id)
	return err
}

// UpdateSyncState 仅更新同步状态（gRPC 失败时标记）。
func (s *Store) UpdateSyncState(id int64, state, errMsg string) error {
	_, err := s.db.Exec(`UPDATE trojan_user SET sync_state=?, sync_error=?, updated_at=? WHERE id=?`,
		state, errMsg, time.Now().Unix(), id)
	return err
}

// RotatePassword 更新 hash 与加密密码。先落库再调 gRPC，便于对账兜底。
func (s *Store) RotatePassword(id int64, newHash string, newEnc []byte) error {
	_, err := s.db.Exec(`UPDATE trojan_user SET password_sha224=?, password_enc=?, updated_at=? WHERE id=?`,
		newHash, newEnc, time.Now().Unix(), id)
	return err
}

// UpdateCounters 用本轮轮询结果更新累计/周期/上次计数。
func (s *Store) UpdateCounters(hash string, totalU, totalD, cycleU, cycleD, lastU, lastD int64) error {
	_, err := s.db.Exec(`UPDATE trojan_user SET total_upload=?, total_download=?,
	 cycle_upload=?, cycle_download=?, last_upload=?, last_download=?, updated_at=?
	 WHERE password_sha224=? AND deleted_at IS NULL`,
		totalU, totalD, cycleU, cycleD, lastU, lastD, time.Now().Unix(), hash)
	return err
}

// ResetCounters 清零周期与上次计数，保留生命周期累计。
func (s *Store) ResetCounters(id int64) error {
	_, err := s.db.Exec(`UPDATE trojan_user SET cycle_upload=0, cycle_download=0,
	 last_upload=0, last_download=0, updated_at=? WHERE id=?`, time.Now().Unix(), id)
	return err
}

// GetIdempotent 读取幂等键对应的缓存响应（24h 内有效）。
func (s *Store) GetIdempotent(key string) (json.RawMessage, bool, error) {
	var raw string
	var created int64
	err := s.db.QueryRow(`SELECT response, created_at FROM idempotency WHERE key=?`, key).Scan(&raw, &created)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if time.Now().Unix()-created > 24*3600 {
		return nil, false, nil
	}
	return json.RawMessage(raw), true, nil
}

// SaveIdempotent 保存幂等响应。
func (s *Store) SaveIdempotent(key string, resp any) error {
	b, err := json.Marshal(resp)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`INSERT OR REPLACE INTO idempotency(key,response,created_at) VALUES(?,?,?)`,
		key, string(b), time.Now().Unix())
	return err
}
