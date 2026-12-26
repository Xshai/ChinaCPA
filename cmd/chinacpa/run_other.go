//go:build !windows

package main

import (
	"log"
	"net/http"

	"chinacpa/internal/scheduler"
)

func runWindows(srv *http.Server, sched *scheduler.Scheduler, dataDir, panelURL string, accountCount int) {
	log.Printf("ChinaCPA 启动: 面板 %s 接口 %sv1 账号 %d 个", panelURL, panelURL, accountCount)
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("HTTP 服务退出: %v", err)
	}
}
