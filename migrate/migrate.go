// Package migrate 把 Java 版 trojan_user 表（MySQL 或 CSV）一次性导入 SQLite。
// 核心校验：重新计算 sha224(password) 与原 passwordSha224 必须一致，否则跳过该行。
package migrate

import (
	"database/sql"
	"encoding/csv"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	_ "github.com/go-sql-driver/mysql"
	"github.com/npc/trojan-admin/internal/config"
	"github.com/npc/trojan-admin/internal/secure"
	"github.com/npc/trojan-admin/internal/store"
)

type row struct {
	UserName, Password, Hash string
	Enable                   bool
	IPLimit                  int
	UpLimit, DownLimit       int64
}

// Run 实现 trojan-admin migrate 子命令。
func Run(args []string) error {
	fs := flag.NewFlagSet("migrate", flag.ContinueOnError)
	from := fs.String("from", "csv", "csv 或 mysql")
	file := fs.String("file", "", "CSV 文件路径（--from csv）")
	dsn := fs.String("dsn", "", "MySQL DSN（--from mysql）")
	table := fs.String("table", "trojan_user", "MySQL 表名")
	dbPath := fs.String("db", "/data/trojan-admin.db", "目标 SQLite 路径")
	dryRun := fs.Bool("dry-run", false, "只报告，不写入")
	if err := fs.Parse(args); err != nil {
		return err
	}

	var rows []row
	var err error
	switch *from {
	case "csv":
		if *file == "" {
			return errors.New("--from csv 需要 --file")
		}
		rows, err = readCSV(*file)
	case "mysql":
		if *dsn == "" {
			return errors.New("--from mysql 需要 --dsn")
		}
		rows, err = readMySQL(*dsn, *table)
	default:
		return fmt.Errorf("未知 --from=%q（只支持 csv/mysql）", *from)
	}
	if err != nil {
		return err
	}

	st, err := store.Open(*dbPath)
	if err != nil {
		return err
	}
	defer st.Close()

	var ok, skipped, duplicate int
	for _, r := range rows {
		if got := secure.SHA224(r.Password); got != strings.ToLower(r.Hash) {
			fmt.Printf("[skip] %s: sha224 不匹配（库=%s 计算=%s）\n", r.UserName, r.Hash, got)
			skipped++
			continue
		}
		exists, err := st.GetByHash(r.Hash)
		if err != nil {
			return err
		}
		if exists != nil {
			duplicate++
			continue
		}
		if *dryRun {
			ok++
			continue
		}
		u := &store.User{
			UserName: r.UserName, PasswordSHA224: r.Hash,
			Enabled: r.Enable, IPLimit: r.IPLimit,
			UploadSpeedLimit: r.UpLimit, DownloadSpeedLimit: r.DownLimit,
		}
		if err = st.Insert(u); err != nil {
			fmt.Printf("[skip] %s: 写入失败 %v\n", r.UserName, err)
			skipped++
			continue
		}
		ok++
	}
	fmt.Printf("迁移完成: 导入/可导入=%d 跳过=%d 已存在=%d dry-run=%v\n", ok, skipped, duplicate, *dryRun)
	return nil
}

func readCSV(path string) ([]row, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	r := csv.NewReader(f)
	r.FieldsPerRecord = -1
	header, err := r.Read()
	if err != nil {
		return nil, err
	}
	idx := map[string]int{}
	for i, h := range header {
		idx[strings.TrimSpace(strings.TrimPrefix(h, "\ufeff"))] = i
	}
	get := func(rec []string, key string) string {
		if i, ok := idx[key]; ok && i < len(rec) {
			return strings.TrimSpace(rec[i])
		}
		return ""
	}
	var out []row
	for {
		rec, err := r.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		up, _ := config.ParseLimit(get(rec, "uploadLimit"))
		down, _ := config.ParseLimit(get(rec, "downloadLimit"))
		ip, _ := strconv.Atoi(get(rec, "ipLimit"))
		out = append(out, row{
			UserName: get(rec, "userName"), Password: get(rec, "password"),
			Hash: get(rec, "passwordSha224"), Enable: parseBool(get(rec, "enable")),
			IPLimit: ip, UpLimit: up, DownLimit: down,
		})
	}
	return out, nil
}

func readMySQL(dsn, table string) ([]row, error) {
	db, err := sql.Open("mysql", dsn)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	// 表名来自命令行，只允许简单标识符，避免注入
	if !isIdentifier(table) {
		return nil, fmt.Errorf("非法表名 %q", table)
	}
	q := fmt.Sprintf("SELECT userName,password,passwordSha224,enable,ipLimit,uploadLimit,downloadLimit FROM %s", table)
	rows, err := db.Query(q)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []row
	for rows.Next() {
		var r row
		var enable int
		var up, down sql.NullString
		var ip sql.NullInt64
		if err = rows.Scan(&r.UserName, &r.Password, &r.Hash, &enable, &ip, &up, &down); err != nil {
			return nil, err
		}
		r.Enable = enable != 0
		r.IPLimit = int(ip.Int64)
		r.UpLimit, _ = config.ParseLimit(up.String)
		r.DownLimit, _ = config.ParseLimit(down.String)
		out = append(out, r)
	}
	return out, rows.Err()
}

func parseBool(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "1", "true", "yes", "y":
		return true
	default:
		return false
	}
}

func isIdentifier(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_') {
			return false
		}
	}
	return true
}
