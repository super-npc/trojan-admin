// Package supervisor 负责拉起 trojan-go 子进程、转发信号、退避重启，并在每次重启后通知对账。
package supervisor

import (
	"errors"
	"fmt"
	"log"
	"os/exec"
	"sync"
	"syscall"
	"time"
)

// Supervisor 管理单个 trojan-go 子进程。
type Supervisor struct {
	bin    string
	config string

	mu       sync.Mutex
	cmd      *exec.Cmd
	stopping bool
	stopCh   chan struct{}
	doneCh   chan error
	restart  chan struct{}
}

// New 创建 supervisor。
func New(bin, config string) *Supervisor {
	return &Supervisor{
		bin:     bin,
		config:  config,
		stopCh:  make(chan struct{}),
		doneCh:  make(chan error, 1),
		restart: make(chan struct{}, 1),
	}
}

// Start 启动后台监控循环。
func (s *Supervisor) Start() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cmd != nil {
		return errors.New("supervisor 已启动")
	}
	go s.loop()
	return nil
}

// Restarts 返回重启事件通道（每次 trojan-go 重启后收到一次信号）。
func (s *Supervisor) Restarts() <-chan struct{} { return s.restart }

// Alive 报告子进程是否仍在运行。
func (s *Supervisor) Alive() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cmd != nil && s.cmd.Process != nil && !s.stopping
}

// Stop 停止子进程并等待监控循环退出。
func (s *Supervisor) Stop() error {
	s.mu.Lock()
	if s.stopping {
		s.mu.Unlock()
		return nil
	}
	s.stopping = true
	close(s.stopCh)
	cmd := s.cmd
	s.mu.Unlock()

	if cmd != nil && cmd.Process != nil {
		// 去掉 -pid，向整个进程组发信号，避免 trojan-go 内部 goroutine 残留
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
	}
	select {
	case <-s.doneCh:
		return nil
	case <-time.After(5 * time.Second):
		if cmd != nil && cmd.Process != nil {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		return errors.New("停止 trojan-go 超时，已强制 kill")
	}
}

func (s *Supervisor) loop() {
	backoff := time.Second
	defer close(s.doneCh)
	for {
		cmd := exec.Command(s.bin, "-config", s.config)
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		cmd.Stdout = log.Writer()
		cmd.Stderr = log.Writer()

		s.mu.Lock()
		if s.stopping {
			s.mu.Unlock()
			return
		}
		s.cmd = cmd
		s.mu.Unlock()

		log.Printf("[supervisor] 启动 trojan-go: %s -config %s", s.bin, s.config)
		if err := cmd.Start(); err != nil {
			log.Printf("[supervisor] trojan-go 启动失败: %v", err)
			if !s.waitBackoff(backoff) {
				return
			}
			backoff = min(backoff*2, 30*time.Second)
			continue
		}

		err := cmd.Wait()
		s.mu.Lock()
		s.cmd = nil
		stopping := s.stopping
		s.mu.Unlock()

		if stopping {
			log.Printf("[supervisor] trojan-go 已退出（正常停止）")
			return
		}
		log.Printf("[supervisor] trojan-go 意外退出: %v；%s 后重启", err, backoff)
		if !s.waitBackoff(backoff) {
			return
		}
		backoff = min(backoff*2, 30*time.Second)

		select {
		case s.restart <- struct{}{}:
		default: // 对账忙时丢弃重复事件，定时对账会兜底
		}
	}
}

// waitBackoff 期间也响应停止信号。
func (s *Supervisor) waitBackoff(d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-s.stopCh:
		return false
	case <-t.C:
		return true
	}
}

func min(a, b time.Duration) time.Duration {
	if a < b {
		return a
	}
	return b
}

// ErrNotRunning 便于上层区分状态。
var ErrNotRunning = fmt.Errorf("trojan-go 未运行")
