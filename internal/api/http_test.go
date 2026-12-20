package api

import (
	"testing"

	"github.com/npc/trojan-admin/internal/trojan/pb"
)

func TestIsOnline(t *testing.T) {
	cases := []struct {
		name string
		st   *pb.UserStatus
		want bool
	}{
		{"nil status", nil, false},
		{"empty status", &pb.UserStatus{}, false},
		{"ip counted", &pb.UserStatus{IpCurrent: 1}, true},
		{"upload speed only", &pb.UserStatus{SpeedCurrent: &pb.Speed{UploadSpeed: 100}}, true},
		{"download speed only", &pb.UserStatus{SpeedCurrent: &pb.Speed{DownloadSpeed: 100}}, true},
		{"zero speed", &pb.UserStatus{SpeedCurrent: &pb.Speed{}}, false},
		{"ip_limit=0 but has traffic", &pb.UserStatus{
			IpCurrent:    0, // ip_limit=0 时 trojan-go 恒返回 0
			SpeedCurrent: &pb.Speed{DownloadSpeed: 154000},
		}, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := isOnline(c.st); got != c.want {
				t.Errorf("isOnline() = %v, want %v", got, c.want)
			}
		})
	}
}
