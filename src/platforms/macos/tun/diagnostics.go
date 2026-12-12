package tun

import (
	"strings"
	"sync"
	"time"
)

// Xray may include credentials, endpoints and traffic destinations in both
// output streams. Only fixed, allowlisted categories may cross into the GUI.
type coreDiagnostics struct {
	report   func(string, string)
	mu       sync.Mutex
	previous string
	last     time.Time
}

func (d *coreDiagnostics) Write(data []byte) (int, error) {
	if d.report == nil {
		return len(data), nil
	}
	message := strings.ToLower(string(data))
	var text string
	switch {
	case strings.Contains(message, "network is unreachable"), strings.Contains(message, "no route to host"):
		text = "Xray 出口网络不可达"
	case strings.Contains(message, "connection refused"):
		text = "Xray 连接被拒绝"
	case strings.Contains(message, "permission denied"), strings.Contains(message, "operation not permitted"):
		text = "Xray 网络操作被系统拒绝"
	case strings.Contains(message, "certificate"):
		text = "Xray 证书校验异常"
	case strings.Contains(message, "timeout"), strings.Contains(message, "deadline exceeded"):
		text = "Xray 请求超时"
	case strings.Contains(message, "failed to bind"):
		text = "Xray 无法绑定出口接口"
	case strings.Contains(message, "failed to dial"):
		text = "Xray 无法建立出站连接"
	case strings.Contains(message, "[error]"):
		text = "Xray 报告运行错误"
	default:
		return len(data), nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.previous != text || time.Since(d.last) >= 5*time.Second {
		d.previous, d.last = text, time.Now()
		d.report("warning", text)
	}
	return len(data), nil
}
