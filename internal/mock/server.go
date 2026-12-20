// Package mock 提供本地预览用的内存态 trojan-go gRPC 服务。
// 它实现与上游 api.proto 完全一致的 TrojanServerService，仅用于开发预览，
// 不参与生产构建的运行路径（生产仍由 supervisor 拉起真正的 trojan-go）。
package mock

import (
	"flag"
	"fmt"
	"io"
	"log"
	"math/rand"
	"net"
	"sync"
	"time"

	"github.com/npc/trojan-admin/internal/trojan/pb"
	"google.golang.org/grpc"
)

type user struct {
	hash        string
	ipLimit     int32
	ipCurrent   int32
	upBps       uint64
	downBps     uint64
	upTraffic   uint64
	downTraffic uint64
}

func (u *user) status() *pb.UserStatus {
	return &pb.UserStatus{
		User:         &pb.User{Hash: u.hash},
		TrafficTotal: &pb.Traffic{UploadTraffic: u.upTraffic, DownloadTraffic: u.downTraffic},
		SpeedCurrent: &pb.Speed{UploadSpeed: u.upBps, DownloadSpeed: u.downBps},
		SpeedLimit:   &pb.Speed{UploadSpeed: u.upBps, DownloadSpeed: u.downBps},
		IpCurrent:    u.ipCurrent,
		IpLimit:      u.ipLimit,
	}
}

// Server 是内存态的 TrojanServerServiceServer。
type Server struct {
	pb.UnimplementedTrojanServerServiceServer

	mu    sync.Mutex
	users map[string]*user
	stop  chan struct{}
}

// New 创建空的服务。
func New() *Server {
	return &Server{users: make(map[string]*user), stop: make(chan struct{})}
}

// ListUsers 返回全部用户（服务端流）。
func (s *Server) ListUsers(_ *pb.ListUsersRequest, stream pb.TrojanServerService_ListUsersServer) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, u := range s.users {
		if err := stream.Send(&pb.ListUsersResponse{Status: u.status()}); err != nil {
			return err
		}
	}
	return nil
}

// GetUsers 查询单个用户（双向流）。
func (s *Server) GetUsers(stream pb.TrojanServerService_GetUsersServer) error {
	for {
		req, err := stream.Recv()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		hash := ""
		if req.User != nil {
			hash = req.User.Hash
		}
		s.mu.Lock()
		u := s.users[hash]
		s.mu.Unlock()
		if u == nil {
			if err := stream.Send(&pb.GetUsersResponse{Success: false, Info: "user not found"}); err != nil {
				return err
			}
			continue
		}
		if err := stream.Send(&pb.GetUsersResponse{Success: true, Status: u.status()}); err != nil {
			return err
		}
	}
}

// SetUsers 增删改用户（双向流）。语义对齐上游：
//   - Add 需要 hash；
//   - Modify 传非空 TrafficTotal 时清零计数（ResetTraffic 依赖此行为）；
//   - Delete 删除用户。
func (s *Server) SetUsers(stream pb.TrojanServerService_SetUsersServer) error {
	for {
		req, err := stream.Recv()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		st := req.Status
		if st == nil || st.User == nil || st.User.Hash == "" {
			if err := stream.Send(&pb.SetUsersResponse{Success: false, Info: "missing hash"}); err != nil {
				return err
			}
			continue
		}
		hash := st.User.Hash
		s.mu.Lock()
		var reply pb.SetUsersResponse
		switch req.Operation {
		case pb.SetUsersRequest_Add:
			if _, exists := s.users[hash]; exists {
				reply = pb.SetUsersResponse{Success: false, Info: "user already exists"}
			} else {
				s.users[hash] = &user{hash: hash, ipLimit: st.IpLimit}
				reply.Success = true
			}
		case pb.SetUsersRequest_Delete:
			if _, exists := s.users[hash]; !exists {
				reply = pb.SetUsersResponse{Success: false, Info: "user not found"}
			} else {
				delete(s.users, hash)
				reply.Success = true
			}
		case pb.SetUsersRequest_Modify:
			u := s.users[hash]
			if u == nil {
				reply = pb.SetUsersResponse{Success: false, Info: "user not found"}
			} else {
				u.ipLimit = st.IpLimit
				if st.SpeedLimit != nil {
					u.upBps, u.downBps = st.SpeedLimit.UploadSpeed, st.SpeedLimit.DownloadSpeed
				}
				if st.TrafficTotal != nil {
					u.upTraffic, u.downTraffic = 0, 0
				}
				reply.Success = true
			}
		default:
			reply = pb.SetUsersResponse{Success: false, Info: "unknown operation"}
		}
		s.mu.Unlock()
		if err := stream.Send(&reply); err != nil {
			return err
		}
	}
}

// simulateTraffic 让预览页面的流量/速度有变化，便于观察 meter 累计效果。
func (s *Server) simulateTraffic() {
	ticker := time.NewTicker(3 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-s.stop:
			return
		case <-ticker.C:
			s.mu.Lock()
			for _, u := range s.users {
				up := uint64(rand.Intn(64*1024) + 1024)
				down := uint64(rand.Intn(256*1024) + 1024)
				u.upTraffic += up
				u.downTraffic += down
				u.upBps, u.downBps = up/3, down/3
				if u.ipLimit > 0 && u.ipCurrent < u.ipLimit {
					u.ipCurrent++
				}
			}
			s.mu.Unlock()
		}
	}
}

// Run 启动 mock gRPC 服务（阻塞）。
func Run(args []string) error {
	fs := flag.NewFlagSet("mock", flag.ContinueOnError)
	addr := fs.String("addr", "127.0.0.1:10000", "mock gRPC 监听地址")
	if err := fs.Parse(args); err != nil {
		return err
	}
	lis, err := net.Listen("tcp", *addr)
	if err != nil {
		return fmt.Errorf("mock 监听 %s 失败: %w", *addr, err)
	}
	srv := grpc.NewServer()
	m := New()
	pb.RegisterTrojanServerServiceServer(srv, m)
	go m.simulateTraffic()
	log.Printf("[mock] trojan-go gRPC 模拟服务已启动: %s（仅本地预览用）", *addr)
	return srv.Serve(lis)
}
