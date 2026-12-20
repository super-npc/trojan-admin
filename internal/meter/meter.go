// Package meter 定时拉取 trojan-go 流量计数，按「当前值 - 上次值」做增量累计。
// trojan-go 内存计数重启/重置会归零，这里识别新纪元，避免累计流量倒退。
package meter

import (
	"context"
	"log"
	"time"

	"github.com/npc/trojan-admin/internal/store"
	"github.com/npc/trojan-admin/internal/trojan"
	"github.com/npc/trojan-admin/internal/trojan/pb"
)

// Meter 流量累计器。
type Meter struct {
	store    *store.Store
	client   *trojan.Client
	interval time.Duration
}

// New 创建累计器。
func New(s *store.Store, c *trojan.Client, interval time.Duration) *Meter {
	return &Meter{store: s, client: c, interval: interval}
}

// Run 阻塞运行，直到 ctx 取消。
func (m *Meter) Run(ctx context.Context) {
	ticker := time.NewTicker(m.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := m.PollOnce(ctx); err != nil {
				log.Printf("[meter] 轮询失败: %v", err)
			}
		}
	}
}

// PollOnce 拉取并更新一次计数。
func (m *Meter) PollOnce(ctx context.Context) error {
	statuses, err := m.client.List(ctx)
	if err != nil {
		return err
	}
	users, err := m.store.All()
	if err != nil {
		return err
	}
	byHash := make(map[string]*pb.UserStatus, len(statuses))
	for _, st := range statuses {
		if st.User != nil && st.TrafficTotal != nil {
			byHash[st.User.Hash] = st
		}
	}

	for _, u := range users {
		st, ok := byHash[u.PasswordSHA224]
		if !ok {
			continue // 用户不在 trojan-go 内存态，交给 reconcile 处理
		}
		curU := toInt64(st.TrafficTotal.UploadTraffic)
		curD := toInt64(st.TrafficTotal.DownloadTraffic)

		deltaU, deltaD := curU, curD
		if curU >= u.LastUpload {
			deltaU = curU - u.LastUpload
		}
		if curD >= u.LastDownload {
			deltaD = curD - u.LastDownload
		}
		// 新周期可能从 0 开始，cycle 只累加非负增量
		if deltaU < 0 {
			deltaU = 0
		}
		if deltaD < 0 {
			deltaD = 0
		}

		if curU == u.LastUpload && curD == u.LastDownload {
			continue // 无变化，少写一次库
		}
		err = m.store.UpdateCounters(u.PasswordSHA224,
			u.TotalUpload+deltaU, u.TotalDownload+deltaD,
			u.CycleUpload+deltaU, u.CycleDownload+deltaD,
			curU, curD)
		if err != nil {
			return err
		}
	}
	return nil
}

func toInt64(v uint64) int64 {
	// 实际流量不会超过 int64；防御性截断，避免溢出成负数
	const max = uint64(^uint64(0) >> 1)
	if v > max {
		return int64(max)
	}
	return int64(v)
}
