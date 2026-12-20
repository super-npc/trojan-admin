// Package reconcile 负责把 SQLite 的期望状态（desired）与 trojan-go 内存态（remote）对齐。
// 触发时机：启动后、trojan-go 每次重启后、定时兜底、管理页手动点击。
package reconcile

import (
	"context"
	"log"

	"github.com/npc/trojan-admin/internal/store"
	"github.com/npc/trojan-admin/internal/trojan"
	"github.com/npc/trojan-admin/internal/trojan/pb"
)

// Result 汇总一次对账结果。
type Result struct {
	Added    int `json:"added"`
	Deleted  int `json:"deleted"`
	Modified int `json:"modified"`
	Skipped  int `json:"skipped"`
}

// Service 对账服务。
type Service struct {
	store     *store.Store
	client    *trojan.Client
	allowlist map[string]bool
}

// New 创建对账服务。
func New(s *store.Store, c *trojan.Client, allowlist map[string]bool) *Service {
	return &Service{store: s, client: c, allowlist: allowlist}
}

// Run 执行一次全量对账。
func (r *Service) Run(ctx context.Context) (Result, error) {
	var result Result

	users, err := r.store.All()
	if err != nil {
		return result, err
	}
	remote, err := r.client.List(ctx)
	if err != nil {
		return result, err
	}

	remoteByHash := make(map[string]*pb.UserStatus, len(remote))
	for _, st := range remote {
		if st.User != nil {
			remoteByHash[st.User.Hash] = st
		}
	}

	desired := make(map[string]*store.User, len(users))
	for _, u := range users {
		if u.Enabled {
			desired[u.PasswordSHA224] = u
		}
	}

	// desired - remote：补建（重启后内存态丢失的用户）
	for hash, u := range desired {
		if _, ok := remoteByHash[hash]; ok {
			continue
		}
		err = r.client.Set(ctx, hash, pb.SetUsersRequest_Add,
			int32(u.IPLimit), uint64(u.UploadSpeedLimit), uint64(u.DownloadSpeedLimit))
		if err != nil {
			return result, err
		}
		_ = r.store.UpdateSyncState(u.ID, "OK", "")
		result.Added++
	}

	// remote - desired：清理幽灵账号（切流期的静态密码可用 allowlist 过渡）
	for hash := range remoteByHash {
		if _, ok := desired[hash]; ok {
			continue
		}
		if r.allowlist[hash] {
			result.Skipped++
			log.Printf("[reconcile] 跳过 allowlist 中的幽灵用户 %s", hash[:minLen(hash, 12)])
			continue
		}
		if err = r.client.Set(ctx, hash, pb.SetUsersRequest_Delete, 0, 0, 0); err != nil {
			return result, err
		}
		result.Deleted++
	}

	// 交集：校准限速/IP，TrafficTotal 传 nil，不会动累计流量
	for hash, u := range desired {
		if _, ok := remoteByHash[hash]; !ok {
			continue
		}
		if err = r.client.Set(ctx, hash, pb.SetUsersRequest_Modify,
			int32(u.IPLimit), uint64(u.UploadSpeedLimit), uint64(u.DownloadSpeedLimit)); err != nil {
			return result, err
		}
		result.Modified++
	}

	log.Printf("[reconcile] 完成: added=%d deleted=%d modified=%d skipped=%d",
		result.Added, result.Deleted, result.Modified, result.Skipped)
	return result, nil
}

func minLen(s string, n int) int {
	if len(s) < n {
		return len(s)
	}
	return n
}
