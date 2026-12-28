// task_channel.go 实现 Trae CN 的第二上游通道：加密 Agent Task 协议。
//
// 与主通道 llm_utils_chat（明文 JSON + SOLO SSE，指纹 Trae/3.4.28）不同，该通道
// POST https://api5-normal.mchost.guru/api/agent/v3/create_agent_task：
//   - 请求体是把整段多轮对话压扁成单条 agent query（+ SYSTEM_INSTRUCTIONS.md
//     规则 + mcp_tool_list 客户端工具）后的 IDE Agent 大 JSON；
//   - 整体用 AES-256-GCM 密封：硬编码 key 与随机 8 字节 pin 逐字节异或，
//     AAD 为 X-Requested-At 秒级时间戳；线上传输为 base64(nonce12)||base64(ciphertext)；
//   - 指纹切换为 TraeClient/TTNet + 3.4.38/20261124 及一组专用伪装头。
//
// 协议口径移植自 work2api/internal/trae（Adapted from magpie-community/plugins, MIT）。
package trae

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"chinacpa/internal/model"
	"chinacpa/internal/provider"

	"github.com/google/uuid"
)

const (
	// taskURL 加密 Agent Task 端点（与主通道不同主机）。
	taskURL = "https://api5-normal.mchost.guru/api/agent/v3/create_agent_task"
	// taskVersion / taskVersionCode 该通道抓包对应的 IDE 版本指纹（随通道切换）。
	taskVersion     = "3.4.38"
	taskVersionCode = "20261124"
	// taskDeviceBrand 该通道抓包指纹里的设备品牌（URL 编码原文，保持抓包形态）。
	taskDeviceBrand = "ASUS%20TUF%20Gaming%20A15%20FA507RM_FA507RM"
	// taskMemoryTTL task 通道在某账号成功后被优先选择的记忆时长（对齐 work2api 1h）。
	taskMemoryTTL = time.Hour
)

// 通道编排模式（config trae.task_channel）。
const (
	channelAuto = "auto" // solo 优先；软风控/失败时同账号回退 task；task 成功后记忆优先
	channelSolo = "solo" // 仅主通道（旧行为）
	channelTask = "task" // task 通道优先，失败回退 solo
)

// taskPref 记录某账号 task 通道的优先记忆到期时间（进程内，不落盘）。
type taskPref struct {
	mu    sync.Mutex
	until map[string]time.Time
}

func (p *Provider) setChannelMode(mode string) {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case channelSolo, channelTask, channelAuto:
		p.channelMode = strings.ToLower(strings.TrimSpace(mode))
	default:
		p.channelMode = channelAuto
	}
}

// SetChannelMode 由 main 注入 config trae.task_channel（solo/auto/task）。
func (p *Provider) SetChannelMode(mode string) { p.setChannelMode(mode) }

func (p *Provider) taskRemembered(uid string) bool {
	if uid == "" {
		return false
	}
	p.taskPref.mu.Lock()
	defer p.taskPref.mu.Unlock()
	until, ok := p.taskPref.until[uid]
	return ok && time.Now().Before(until)
}

func (p *Provider) rememberTask(uid string) {
	if uid == "" {
		return
	}
	p.taskPref.mu.Lock()
	defer p.taskPref.mu.Unlock()
	if p.taskPref.until == nil {
		p.taskPref.until = map[string]time.Time{}
	}
	p.taskPref.until[uid] = time.Now().Add(taskMemoryTTL)
}

func (p *Provider) forgetTask(uid string) {
	if uid == "" {
		return
	}
	p.taskPref.mu.Lock()
	defer p.taskPref.mu.Unlock()
	delete(p.taskPref.until, uid)
}

// ── 设备号整形（task 通道要求 15 位数字 device、64hex machine） ──

// taskDevice 归一化 task 协议要求的 device/machine：
//   - device：账号若已持有字节设备中心注册的纯数字 did（15~19 位，OAuth 还可能
//     绑定了设备私钥），必须原样使用以保持设备一致性；仅对随机 hex / aha- 伪号
//     做确定性 hash，映射成 15 位数字；
//   - machine：非 64hex 时按 UID 派生为 64hex。
func taskDevice(a *model.Account) (device, machine string) {
	device, machine = a.DeviceID, a.MachineID
	if !(isAllDigits(device) && len(device) >= 15 && len(device) <= 19) {
		digest := sha256.Sum256([]byte("trae-cn-device\x00" + device + "\x00" + a.UID))
		n := new(big.Int).SetBytes(digest[:15])
		device = fmt.Sprint(n.Mod(n, big.NewInt(900000000000000)).Int64() + 100000000000000)
	}
	if len(machine) != 64 || strings.Trim(machine, "0123456789abcdefABCDEF") != "" {
		digest := sha256.Sum256([]byte("trae-cn-machine\x00" + machine + "\x00" + a.UID))
		machine = hex.EncodeToString(digest[:])
	}
	return device, machine
}

// isAllDigits 判断 s 是否为非空纯十进制数字串。
func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// taskConversationID 优先用网关注入的会话键派生稳定 UUID，否则随机 UUID。
func taskConversationID(ctx context.Context) string {
	if key := provider.SessionKeyFromContext(ctx); key != "" {
		sum := sha256.Sum256([]byte("trae-task-conversation\x00" + key))
		sum[6] = (sum[6] & 0x0f) | 0x40
		sum[8] = (sum[8] & 0x3f) | 0x80
		h := hex.EncodeToString(sum[:16])
		return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
	}
	return uuid.NewString()
}

// ── 对话扁平化（OpenAI messages → 单条 agent prompt + system + MCP 工具） ──

type taskTools []map[string]any

func taskAsList(v any) []any { x, _ := v.([]any); return x }

func taskText(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func taskMap(v any) map[string]any { m, _ := v.(map[string]any); return m }

func taskJSON(v any) string {
	if v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	b, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	return string(b)
}

func taskObject(v any) map[string]any {
	if s, ok := v.(string); ok {
		var m map[string]any
		if json.Unmarshal([]byte(s), &m) == nil {
			return m
		}
	}
	return taskMap(v)
}

// taskContent 提取一条消息的纯文本；current 表示是否为最后一轮 user（图片无法
// 压扁进 agent query，当前轮含图片时返回 ok=false 以放弃 task 通道）。
func taskContent(content any, current bool) (string, bool) {
	if s, ok := content.(string); ok {
		return strings.TrimSpace(s), true
	}
	parts := taskAsList(content)
	if parts == nil && content != nil {
		parts = []any{content}
	}
	var lines []string
	for _, p := range parts {
		m := taskMap(p)
		t := taskText(p)
		switch taskText(m["type"]) {
		case "image", "image_url", "input_image":
			if current {
				return "", false
			}
			t = "[历史图片（早前轮次已发过，本轮未重新附上）]"
		case "", "text", "input_text", "output_text":
			if m["image_url"] != nil {
				if current {
					return "", false
				}
				t = "[历史图片（早前轮次已发过，本轮未重新附上）]"
			} else if m != nil {
				t = taskText(m["text"])
				if t == "" {
					t = taskText(m["content"])
				}
			}
		default:
			return "", false
		}
		if t != "" {
			lines = append(lines, t)
		}
	}
	return strings.TrimSpace(strings.Join(lines, "\n")), true
}

// taskPrompt 把 OpenAI 请求体压扁为 (prompt, system, 客户端工具)。
// 无法无损扁平化（如当前轮含图片）时 prompt 返回空，调用方应放弃 task 通道。
func taskPrompt(body map[string]any) (prompt, system string, tools taskTools) {
	messages := taskAsList(body["messages"])
	turn := len(messages)
	for turn > 0 && taskMap(messages[turn-1])["role"] == "user" {
		turn--
	}
	var blocks, sysParts []string
	names := map[string]string{}
	for i, item := range messages {
		m := taskMap(item)
		t, ok := taskContent(m["content"], i >= turn)
		if !ok {
			return "", "", nil
		}
		switch role := taskText(m["role"]); role {
		case "system", "developer":
			if t != "" {
				sysParts = append(sysParts, t)
			}
		case "user", "":
			blocks = append(blocks, "User: "+t)
		case "assistant":
			var b strings.Builder
			b.WriteString("Assistant:")
			if t != "" {
				b.WriteString(" " + t)
			}
			for _, v := range taskAsList(m["tool_calls"]) {
				c := taskMap(v)
				fn := taskMap(c["function"])
				id, name := taskText(c["id"]), taskText(fn["name"])
				names[id] = name
				fmt.Fprintf(&b, "\n[Assistant called tool %s (call_id=%s) with arguments: %s]", name, id, taskJSON(fn["arguments"]))
			}
			blocks = append(blocks, b.String())
		case "tool", "function":
			id := taskText(m["tool_call_id"])
			name := taskText(m["name"])
			if name == "" {
				name = names[id]
			}
			if name != "" {
				name = ", name=" + name
			}
			blocks = append(blocks, "Tool result (call_id="+id+name+"):\n"+t)
		default:
			blocks = append(blocks, role+": "+t)
		}
	}
	if len(blocks) == 0 {
		return "", "", nil
	}
	var offered []string
	only := taskText(taskMap(taskMap(body["tool_choice"])["function"])["name"])
	if body["tool_choice"] != "none" {
		seen := map[string]bool{}
		for _, item := range taskAsList(body["tools"]) {
			fn := taskMap(taskMap(item)["function"])
			name := taskText(fn["name"])
			if name == "" || seen[name] || (only != "" && name != only) {
				continue
			}
			seen[name] = true
			tools = append(tools, fn)
			offered = append(offered, name)
		}
	}
	if len(offered) > 0 {
		blocks = append(blocks, "Available tools: "+strings.Join(offered, ", ")+".\nOnly these can be run in this conversation. Call one through run_mcp, with server_name \"client\" and tool_name exactly as written here. A call to any other name fails, even if an earlier turn made one.")
	}
	return strings.Join(blocks, "\n\n"), strings.Join(sysParts, "\n\n"), tools
}

// wire 把客户端 function 工具包装成 task 协议的 mcp_tool_list/mcp_tool_name。
func (tools taskTools) wire() (list []any, names map[string][]string) {
	names = map[string][]string{}
	if len(tools) == 0 {
		return []any{}, names
	}
	var entries []any
	for _, fn := range tools {
		name := taskText(fn["name"])
		schema := taskJSON(fn["parameters"])
		if schema == "" {
			schema = `{"type":"object","properties":{}}`
		}
		entries = append(entries, map[string]string{
			"name": name, "full_label": "client_" + name,
			"description": taskText(fn["description"]), "input_schema": schema,
		})
		names["client"] = append(names["client"], name)
	}
	list = append(list, map[string]any{
		"server_name": "client", "defer_loading_server_name": "client", "tools": entries,
	})
	return list, names
}

// ── 工具名/参数还原（run_mcp 解包与模糊匹配） ──

var (
	taskSeparators = regexp.MustCompile(`[\s_.-]+`)
	taskAgentName  = regexp.MustCompile(`(?i)^(task|((spawn|run|start|launch)[_-]?)?(sub[_-]?)?agent)$`)
	taskInherits   = regexp.MustCompile(`(?i)\b(fork|inherit|already sees)`)
)

func plainTaskName(s string) string {
	return taskSeparators.ReplaceAllString(strings.ToLower(s), "")
}

func taskTakes(prop map[string]any, v any) bool {
	types := taskAsList(prop["type"])
	if t := taskText(prop["type"]); t != "" {
		types = []any{t}
	}
	ok := len(types) == 0
	for _, typ := range types {
		switch n := v.(type) {
		case string:
			ok = typ == "string"
		case float64:
			ok = typ == "number" || typ == "integer" && n == float64(int64(n))
		case bool:
			ok = typ == "boolean"
		case nil:
			ok = typ == "null"
		case []any:
			ok = typ == "array"
		case map[string]any:
			ok = typ == "object"
		}
		if ok {
			break
		}
	}
	if enum := taskAsList(prop["enum"]); enum != nil {
		return ok && slices.ContainsFunc(enum, func(e any) bool { return fmt.Sprint(e) == fmt.Sprint(v) })
	}
	return ok
}

func taskFits(args, schema map[string]any) bool {
	props := taskMap(schema["properties"])
	for _, k := range taskAsList(schema["required"]) {
		if _, ok := args[taskText(k)]; !ok {
			return false
		}
	}
	for k, v := range args {
		p, ok := props[k]
		if !ok || !taskTakes(taskMap(p), v) {
			return false
		}
	}
	return true
}

// resolve 把上游返回的工具调用（可能是 run_mcp 包裹或 task 子代理别名）还原为
// 客户端声明的真实工具名与参数。
func (tools taskTools) resolve(name string, args map[string]any) (string, map[string]any) {
	declared := func(s string) bool {
		return slices.ContainsFunc(tools, func(fn map[string]any) bool { return fn["name"] == s })
	}
	if name == "run_mcp" {
		inner := taskText(args["tool_name"])
		if inner == "" {
			inner = taskText(args["name"])
		}
		if inner != "" {
			name = inner
			if !declared(name) && declared(strings.TrimPrefix(name, "client_")) {
				name = strings.TrimPrefix(name, "client_")
			}
			raw := args["args"]
			if raw == nil {
				raw = args["arguments"]
			}
			args = taskObject(raw)
			if args == nil {
				args = map[string]any{}
				if s, ok := raw.(string); ok && !json.Valid([]byte(s)) {
					args["arguments"] = s
				}
			}
		}
	}
	if declared(name) {
		return name, args
	}
	plain := plainTaskName(name)
	var same, agents taskTools
	for _, fn := range tools {
		n := taskText(fn["name"])
		if plainTaskName(n) == plain {
			same = append(same, fn)
		}
		if plain != "task" || !taskAgentName.MatchString(n) {
			continue
		}
		props := taskMap(taskObject(fn["parameters"])["properties"])
		prompt := taskMap(props["prompt"])
		if prompt == nil || !taskTakes(prompt, "") ||
			taskInherits.MatchString(taskText(fn["description"])) ||
			taskInherits.MatchString(taskText(prompt["description"])) {
			continue
		}
		fork := false
		for k := range props {
			if strings.Contains(strings.ToLower(k), "fork") {
				fork = true
			}
		}
		if !fork {
			agents = append(agents, fn)
		}
	}
	if len(same) == 1 && taskFits(args, taskObject(same[0]["parameters"])) {
		return taskText(same[0]["name"]), args
	}
	if len(agents) != 1 {
		return name, args
	}
	schema := taskObject(agents[0]["parameters"])
	props := taskMap(schema["properties"])
	prompt := taskText(args["prompt"])
	if q := taskText(args["query"]); q != "" {
		if prompt != "" && prompt != q {
			return name, args
		}
		prompt = q
	}
	if strings.TrimSpace(prompt) == "" {
		return name, args
	}
	out := map[string]any{"prompt": prompt}
	for k, v := range args {
		if v != nil && v != "" && k != "query" && k != "subagent_type" &&
			(k != "response_language" || props[k] != nil) {
			out[k] = v
		}
	}
	if kind := taskText(args["subagent_type"]); kind != "" {
		for _, k := range []string{"subagent_type", "agent_type", "agent_preset", "agent"} {
			if props[k] == nil {
				continue
			}
			allowed := taskAsList(taskMap(props[k])["enum"])
			if out[k] == nil && (slices.ContainsFunc(allowed, func(e any) bool { return taskText(e) == kind }) ||
				(allowed == nil && k == "subagent_type" &&
					!slices.Contains([]string{"search", "generalpurposetask", "linuxoperationexpert"}, plainTaskName(kind)))) {
				out[k] = kind
			}
			break
		}
	}
	if taskFits(out, schema) {
		return taskText(agents[0]["name"]), out
	}
	return name, args
}

// ── 请求体与密封 ──

// taskVariables 构造 render_context.variables（约 60 个 IDE Agent 环境字段），
// 以 JSON 字符串形式放进请求体。
func taskVariables(device, model, prompt, system string, now time.Time) (string, error) {
	var instruction any
	if system != "" {
		instruction = system
	}
	now = now.In(time.FixedZone("Asia/Shanghai", 8*3600))
	raw, err := json.Marshal(map[string]any{
		"agent_name": "Agent", "agent_type": "solo_agent", "is_solo_mode": true, "is_in_chat_mode": false, "is_in_plan_v2": true,
		"finish_tool_name": "finish", "response_can_be_text": true, "native_function_call": true, "is_auto_mode": false,
		"powered_by": model, "date": now.Format("2006-01-02"),
		"current_time": now.Format("20060102 00:00:00, Monday"), "user_timezone": "Asia/Shanghai",
		"workspace_folder": "", "workspace_folders": "", "workspace_rule": "", "global_rule": "", "left_turns": nil,
		"enable_multi_agent_reader": false, "sub_agents": nil, "parent_agent_instruction": nil, "user_auto_run_prompt": nil,
		"custom_agent_prompt": instruction, "system_type": "Windows", "locale": "zh-cn", "language_settings": "zh-cn",
		"environment_context": "", "os_version": osVersion, "available_commands": nil, "actived_environments": "",
		"supported_environments": "", "init_env_enabled": "true", "has_terminal_info": true, "max_terminals_count": 5,
		"available_terminals_count": 0,
		"available_terminals":       "<available_terminal>\nNo available terminals. Running command will automatically create a new terminal.\n</available_terminal>",
		"terminal_shell_type":       "powershell7+", "memory_info": nil, "project_chat_memory_folder": "", "chat_memory_folder": "",
		"project_id_for_chat_memory": "", "enable_chat_memory_with_history": false, "enable_todo_list": true, "empty_todo_list": true,
		"current_filename": "", "brand": "Trae", "hash_workspace": false, "hash_code": 0, "hash_file": 0, "hash_folder": 0,
		"is_command": false, "identifier": "", "is_inline_chat": false, "badge_clickable": true, "workspace_path": "", "file_path": nil,
		"is_workspace_folder_changed": false, "is_worktree": false, "home_dir": "", "unique_user_id": device,
		"workspace_id": "", "user_data_dir": "", "skills_dir": nil, "vm_session_base_dir": nil, "work_dir": nil, "upload_dir": nil,
		"design_libraries_dir": nil, "enable_terminal_tool": nil, "enable_plan_mode": nil, "language": "", "raw_input": prompt,
		"input": prompt, "doc_type": "", "sandbox_mode_enabled": "true", "sandbox_filesystem_config": "", "sandbox_network_config": nil,
		"ralph_loop_context": nil, "is_scheduled_task": nil,
	})
	return string(raw), err
}

// buildTaskRequest 构造发往 create_agent_task 的加密 HTTP 请求（含专用指纹头）。
func buildTaskRequest(ctx context.Context, a *model.Account, model, conv, effort, prompt, system string, tools taskTools) (*http.Request, error) {
	device, machine := taskDevice(a)
	now := time.Now()
	token := a.AccessToken
	variables, err := taskVariables(device, model, prompt, system, now)
	if err != nil {
		return nil, err
	}
	queryBytes, err := json.Marshal([]any{map[string]any{"type": "text", "data": map[string]string{"content": prompt}}})
	if err != nil {
		return nil, err
	}
	query := string(queryBytes)
	rules := []any{}
	if system != "" {
		rules = append(rules, map[string]string{
			"file_path": "SYSTEM_INSTRUCTIONS.md", "content": system, "rule_type": "always_apply",
		})
	}
	list, names := tools.wire()
	body := map[string]any{
		"agent_id": nil, "tunnel_id": nil, "is_custom_model": false, "provider": "",
		"conversation_id": conv, "session_id": hex32()[:24], "user_id": a.UID, "device_id": device,
		"ide_version": taskVersion, "plugin_channel": "stable_cn", "agent_type": "solo_agent", "function": "solo_agent",
		"config_name": model, "model_name": model, "config_source": 1, "agent_version": "v3", "mode_type": 2, "is_solo_mode": true,
		"session_type": "side_chat", "permission_profile_id": "auto_approval",
		"extra": map[string]string{"auth_token": token, "user_scope": "marscode"},
		"query": query,
		"user_input": map[string]any{
			"id":       hex32()[:24],
			"messages": []any{map[string]string{"type": "text", "text_content": prompt}},
			"query":    query,
		},
		"history_id_list":      []any{},
		"missing_history":      nil,
		"available_tool_list":  []any{},
		"mcp_tool_list":        list,
		"mcp_tool_name":        names,
		"render_context":       map[string]any{"variables": variables, "references": map[string]any{}},
		"request_seq":          1,
		"queue_id":             nil,
		"custom_agent_list":    []any{},
		"custom_subagent_info": map[string]any{},
		"extra_config": map[string]any{
			"disable_parallel_agent": true, "enable_todo_list": true, "enable_core_memory": false,
			"enable_ask_user_question_tool_user_config": true, "enable_init_command_user_config": false,
			"enable_chat_memory_user_config": false, "enable_cloud_memory_client_config": false,
			"disable_exit_plan_mode_tool": true, "visible_session_ids": nil, "hooks_configured": false,
		},
		"skill_list": []any{}, "skill_list_changed": false, "access_type": 0, "is_remote_req": false,
		"mcp_folder_base_path": "", "enable_decouple_model_extra_config": true, "history_message_limit": 600,
		"raw_rules": rules,
	}
	if effort != "" {
		body["reasoning_effort_level"] = effort
	}
	plain, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	pin := make([]byte, 8)
	if _, err := rand.Read(pin); err != nil {
		return nil, err
	}
	at := fmt.Sprint(now.Unix())
	sealed, err := sealTask(plain, pin, at)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, taskURL, bytes.NewReader(sealed))
	if err != nil {
		return nil, err
	}
	trace, span := hex32(), hex16()
	reqID := "req_" + hex32()
	for k, v := range map[string]string{
		"Content-Type": "application/json", "Accept": "text/event-stream", "User-Agent": "TraeClient/TTNet",
		"Authorization": "Cloud-IDE-JWT " + token, "X-Cloudide-Token": token, "X-Ide-Token": token,
		"X-Uid": a.UID, "X-App-Id": appID,
		"App-Version": taskVersion, "X-App-Version": taskVersion, "X-Ide-Version": taskVersion,
		"X-Ide-Version-Code": taskVersionCode, "X-App-Version-Code": taskVersionCode,
		"X-Ide-Version-Type": "stable", "X-Plugin-Channel": "stable_cn", "Package-Type": "stable_cn",
		"X-Device-Id": device, "X-Machine-Id": machine,
		"X-Device-Type": "windows", "X-Device-Cpu": "Intel", "X-OS-Version": osVersion, "X-Device-Brand": taskDeviceBrand,
		"Request-Traffic-Type": "prod", "X-User-Region": "CN",
		"X-Harness": "1", "X-Bridge-Transport": "aha", "X-Agent-Host-Type": "0", "X-Lgw-Req-Sdk-Type": "3",
		"X-Custom-Trace-Id": trace, "Traceparent": "00-" + trace + "-" + span + "-01",
		"X-Flow-Traceparent": "04-" + trace + "-" + span + "-01",
		"X-Request-Id":       reqID, "X-Trae-Request-Id": reqID,
		"X-Request-Pin":     hex.EncodeToString(pin),
		"X-Requested-At":    at,
		"X-Requested-At-Ms": fmt.Sprint(now.UnixMilli()),
	} {
		req.Header.Set(k, v)
	}
	return req, nil
}

// sealTask 用 AES-256-GCM 密封请求体：key = 硬编码 key 前 8 字节与随机 pin 异或；
// nonce 随机 12 字节；AAD = 秒级时间戳。输出 base64(nonce) || base64(ciphertext)。
func sealTask(plain, pin []byte, at string) ([]byte, error) {
	key, err := hex.DecodeString("6195f24ca4d430f8a4833de7db8dac37d148a084e7464a351ffa68585c16b955")
	if err != nil {
		return nil, err
	}
	for i, v := range pin {
		key[i] ^= v
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	ciphertext := gcm.Seal(nil, nonce, plain, []byte(at))
	// 协议的 12 字节 nonce 恰好落在 base64 块边界：两段分别编码后直接拼接。
	offset := base64.StdEncoding.EncodedLen(len(nonce))
	encoded := make([]byte, offset+base64.StdEncoding.EncodedLen(len(ciphertext)))
	base64.StdEncoding.Encode(encoded[:offset], nonce)
	base64.StdEncoding.Encode(encoded[offset:], ciphertext)
	return encoded, nil
}
