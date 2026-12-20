// Package trojan 封装 trojan-go 的 gRPC 控制 API（ListUsers / GetUsers / SetUsers）。
// 关键语义：只传 hash 即可完成增删改；SpeedLimit 必须非 nil（否则 Add 分支不会应用 IP 限制）；
// TrafficTotal 只在「重置流量」时传非 nil，否则 Modify 会把计数清零。
package trojan

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"time"

	"github.com/npc/trojan-admin/internal/trojan/pb"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
)

// Client 是 trojan-go 控制面客户端。
type Client struct {
	conn *grpc.ClientConn
	stub pb.TrojanServerServiceClient
}

// New 建立连接。tlsCfg 为 nil 时使用 plaintext（要求服务端只绑 loopback）。
func New(addr string, tlsCfg *tls.Config) (*Client, error) {
	var cred credentials.TransportCredentials
	if tlsCfg == nil {
		cred = insecure.NewCredentials()
	} else {
		cred = credentials.NewTLS(tlsCfg)
	}
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(cred))
	if err != nil {
		return nil, fmt.Errorf("连接 trojan-go API 失败: %w", err)
	}
	return &Client{conn: conn, stub: pb.NewTrojanServerServiceClient(conn)}, nil
}

// Close 关闭连接。
func (c *Client) Close() error { return c.conn.Close() }

func withTimeout(parent context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(parent, 3*time.Second)
}

// List 返回所有用户状态（trojan-go 内存态）。
func (c *Client) List(ctx context.Context) ([]*pb.UserStatus, error) {
	ctx, cancel := withTimeout(ctx)
	defer cancel()
	stream, err := c.stub.ListUsers(ctx, &pb.ListUsersRequest{})
	if err != nil {
		return nil, err
	}
	defer stream.CloseSend()
	var out []*pb.UserStatus
	for {
		resp, err := stream.Recv()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		if resp.Status != nil {
			out = append(out, resp.Status)
		}
	}
	return out, nil
}

// Get 查询单个用户；found=false 表示 trojan-go 中不存在该 hash。
func (c *Client) Get(ctx context.Context, hash string) (*pb.UserStatus, bool, error) {
	ctx, cancel := withTimeout(ctx)
	defer cancel()
	stream, err := c.stub.GetUsers(ctx)
	if err != nil {
		return nil, false, err
	}
	defer stream.CloseSend()
	if err = stream.Send(&pb.GetUsersRequest{User: &pb.User{Hash: hash}}); err != nil {
		return nil, false, err
	}
	resp, err := stream.Recv()
	if err != nil {
		return nil, false, err
	}
	if !resp.Success {
		return nil, false, nil
	}
	return resp.Status, true, nil
}

// Set 添加/删除/修改用户。TrafficTotal 传 nil，避免误清零计数。
func (c *Client) Set(ctx context.Context, hash string, op pb.SetUsersRequest_Operation,
	ipLimit int32, uploadBps, downloadBps uint64) error {
	return c.set(ctx, hash, op, ipLimit, uploadBps, downloadBps, nil)
}

// ResetTraffic 通过 Modify + TrafficTotal 把 trojan-go 内存计数清零。
func (c *Client) ResetTraffic(ctx context.Context, hash string) error {
	return c.set(ctx, hash, pb.SetUsersRequest_Modify, 0, 0, 0, &pb.Traffic{})
}

func (c *Client) set(ctx context.Context, hash string, op pb.SetUsersRequest_Operation,
	ipLimit int32, uploadBps, downloadBps uint64, traffic *pb.Traffic) error {
	ctx, cancel := withTimeout(ctx)
	defer cancel()
	stream, err := c.stub.SetUsers(ctx)
	if err != nil {
		return err
	}
	defer stream.CloseSend()
	status := &pb.UserStatus{
		User:       &pb.User{Hash: hash},
		IpLimit:    ipLimit,
		SpeedLimit: &pb.Speed{UploadSpeed: uploadBps, DownloadSpeed: downloadBps},
	}
	if traffic != nil {
		status.TrafficTotal = traffic
	}
	if err = stream.Send(&pb.SetUsersRequest{Operation: op, Status: status}); err != nil {
		return err
	}
	resp, err := stream.Recv()
	if err != nil {
		return err
	}
	if !resp.Success {
		return fmt.Errorf("trojan api: %s", resp.Info)
	}
	return nil
}
