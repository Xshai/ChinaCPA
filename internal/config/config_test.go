package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadDoubaoAgentContext(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	raw := `{
		"doubao": {
			"agent_context": {
				"enabled": true,
				"project_id": "38437908928784130",
				"project_name": "MCP开发",
				"workspace": "D:\\AI\\CocosPlugs\\NewProject",
				"folders": [{"folder_name": "NewProject", "path": "D:\\AI\\CocosPlugs\\NewProject", "is_primary": true}]
			}
		}
	}`
	if err := os.WriteFile(path, []byte(raw), 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	ac := cfg.Doubao.AgentContext
	if !ac.Enabled || ac.ProjectID != "38437908928784130" || ac.ProjectName != "MCP开发" {
		t.Fatalf("agent_context 解析错误: %+v", ac)
	}
	if len(ac.Folders) != 1 || !ac.Folders[0].IsPrimary || ac.Folders[0].Path != `D:\AI\CocosPlugs\NewProject` {
		t.Fatalf("agent_context.folders 解析错误: %+v", ac.Folders)
	}

	cfg.APIKey = "sk-changed"
	if err := cfg.Save(); err != nil {
		t.Fatalf("Save: %v", err)
	}
	reloaded, err := Load(path)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if reloaded.Doubao.AgentContext.ProjectID != ac.ProjectID || len(reloaded.Doubao.AgentContext.Folders) != 1 {
		t.Fatalf("Save 后 agent_context 丢失: %+v", reloaded.Doubao.AgentContext)
	}
}
