package store

import (
	"path/filepath"
	"testing"
)

func TestUserCRUDAndCounters(t *testing.T) {
	path := filepath.Join(t.TempDir(), "test.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	u := &User{UserName: "alice", PasswordSHA224: "hash1", Enabled: true, IPLimit: 3,
		UploadSpeedLimit: 5242880, DownloadSpeedLimit: 1048576}
	if err = s.Insert(u); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetByHash("hash1")
	if err != nil || got == nil || got.UserName != "alice" {
		t.Fatalf("GetByHash = %+v, err=%v", got, err)
	}
	if err = s.UpdateCounters("hash1", 100, 200, 30, 40, 100, 200); err != nil {
		t.Fatal(err)
	}
	got, _ = s.GetByID(got.ID)
	if got.TotalUpload != 100 || got.CycleDownload != 40 {
		t.Fatalf("计数更新错误: %+v", got)
	}
	if err = s.ResetCounters(got.ID); err != nil {
		t.Fatal(err)
	}
	got, _ = s.GetByID(got.ID)
	if got.CycleUpload != 0 || got.TotalUpload != 100 {
		t.Fatalf("重置后计数错误: %+v", got)
	}
	if err = s.SoftDelete(got.ID); err != nil {
		t.Fatal(err)
	}
	got, _ = s.GetByID(got.ID)
	if got != nil {
		t.Fatal("软删除后仍查到用户")
	}
}
