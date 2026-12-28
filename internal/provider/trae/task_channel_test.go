package trae

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"chinacpa/internal/model"
)

// TestBuildTaskRequestSealAndHeaders 验证：URL/专用指纹头、pin 长度，以及
// sealTask 的密文可用「硬编码 key 前 8 字节 XOR pin + AAD=时间戳」正确解密，
// 解密后的请求体符合 task 协议关键结构。
func TestBuildTaskRequestSealAndHeaders(t *testing.T) {
	a := &model.Account{UID: "u1", AccessToken: "tok", DeviceID: "old-device", MachineID: "short-machine"}
	tools := taskTools{{
		"name":        "get_weather",
		"description": "query weather",
		"parameters":  map[string]any{"type": "object", "properties": map[string]any{"city": map[string]any{"type": "string"}}},
	}}
	req, err := buildTaskRequest(context.Background(), a, "m1", "conv-1", "high", "你好", "系统提示", tools)
	if err != nil {
		t.Fatalf("buildTaskRequest: %v", err)
	}
	if req.URL.String() != taskURL {
		t.Fatalf("URL = %q, want %q", req.URL.String(), taskURL)
	}
	if got := req.Header.Get("User-Agent"); got != "TraeClient/TTNet" {
		t.Errorf("UA = %q", got)
	}
	if got := req.Header.Get("X-Ide-Version"); got != "3.4.38" {
		t.Errorf("X-Ide-Version = %q, want 3.4.38", got)
	}
	if got := req.Header.Get("X-Ide-Version-Code"); got != "20261124" {
		t.Errorf("X-Ide-Version-Code = %q, want 20261124", got)
	}
	if got := req.Header.Get("Authorization"); got != "Cloud-IDE-JWT tok" {
		t.Errorf("Authorization = %q", got)
	}
	pinHex := req.Header.Get("X-Request-Pin")
	if len(pinHex) != 16 {
		t.Fatalf("X-Request-Pin = %q, want 16 hex chars", pinHex)
	}
	if req.Header.Get("X-Requested-At") == "" {
		t.Fatal("缺少 X-Requested-At")
	}

	sealed, err := io.ReadAll(req.Body)
	if err != nil {
		t.Fatal(err)
	}
	s := string(sealed)
	nonceLen := base64.StdEncoding.EncodedLen(12)
	if len(s) <= nonceLen {
		t.Fatalf("密封体过短: %d", len(s))
	}
	nonce, err := base64.StdEncoding.DecodeString(s[:nonceLen])
	if err != nil {
		t.Fatalf("decode nonce: %v", err)
	}
	ct, err := base64.StdEncoding.DecodeString(s[nonceLen:])
	if err != nil {
		t.Fatalf("decode ciphertext: %v", err)
	}
	pin, _ := hex.DecodeString(pinHex)
	key, _ := hex.DecodeString("6195f24ca4d430f8a4833de7db8dac37d148a084e7464a351ffa68585c16b955")
	for i, v := range pin {
		key[i] ^= v
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := gcm.Open(nil, nonce, ct, []byte(req.Header.Get("X-Requested-At")))
	if err != nil {
		t.Fatalf("解密失败（密封协议不一致）: %v", err)
	}
	var body map[string]any
	if err := json.Unmarshal(plain, &body); err != nil {
		t.Fatalf("解密体不是 JSON: %v", err)
	}
	if body["function"] != "solo_agent" || body["agent_type"] != "solo_agent" {
		t.Errorf("agent 字段错误: function=%v agent_type=%v", body["function"], body["agent_type"])
	}
	if body["conversation_id"] != "conv-1" || body["config_name"] != "m1" {
		t.Errorf("会话/模型字段错误: %v %v", body["conversation_id"], body["config_name"])
	}
	if body["reasoning_effort_level"] != "high" {
		t.Errorf("effort = %v", body["reasoning_effort_level"])
	}
	if !strings.Contains(taskText(body["query"]), "你好") {
		t.Errorf("query 未包含 prompt: %v", body["query"])
	}
	extra := taskMap(body["extra"])
	if extra["auth_token"] != "tok" || extra["user_scope"] != "marscode" {
		t.Errorf("extra 错误: %v", extra)
	}
	dev := taskText(body["device_id"])
	if len(dev) != 15 || strings.Trim(dev, "0123456789") != "" {
		t.Errorf("device_id 未整形成 15 位数字: %q", dev)
	}
	if _, ok := body["mcp_tool_list"].([]any); !ok {
		t.Errorf("mcp_tool_list 应为数组: %T", body["mcp_tool_list"])
	}
	rules, _ := body["raw_rules"].([]any)
	if len(rules) != 1 {
		t.Errorf("raw_rules 应含 1 条 SYSTEM_INSTRUCTIONS，实际 %d", len(rules))
	}
}

func TestTaskDeviceShape(t *testing.T) {
	d, m := taskDevice(&model.Account{UID: "u", DeviceID: "x", MachineID: "y"})
	if len(d) != 15 || strings.Trim(d, "0123456789") != "" {
		t.Errorf("device = %q", d)
	}
	if len(m) != 64 || strings.Trim(m, "0123456789abcdef") != "" {
		t.Errorf("machine = %q", m)
	}
	// 已合规的标识应原样保留。
	d2, m2 := taskDevice(&model.Account{UID: "u", DeviceID: "123456789012345", MachineID: strings.Repeat("a", 64)})
	if d2 != "123456789012345" || m2 != strings.Repeat("a", 64) {
		t.Errorf("合规标识被改写: %q %q", d2, m2)
	}
}

func TestTaskPromptFlatten(t *testing.T) {
	body := map[string]any{
		"messages": []any{
			map[string]any{"role": "system", "content": "sys-rule"},
			map[string]any{"role": "user", "content": "hi"},
			map[string]any{"role": "assistant", "content": "hello", "tool_calls": []any{
				map[string]any{"id": "c1", "function": map[string]any{"name": "f", "arguments": `{"a":1}`}},
			}},
			map[string]any{"role": "tool", "tool_call_id": "c1", "name": "f", "content": "42"},
		},
		"tools": []any{
			map[string]any{"type": "function", "function": map[string]any{"name": "f", "parameters": map[string]any{"type": "object"}}},
		},
	}
	prompt, sys, tools := taskPrompt(body)
	if sys != "sys-rule" {
		t.Errorf("system = %q", sys)
	}
	for _, want := range []string{"User: hi", "Assistant: hello", "Assistant called tool f", "Tool result (call_id=c1, name=f)", "Available tools: f"} {
		if !strings.Contains(prompt, want) {
			t.Errorf("扁平化 prompt 缺少 %q:\n%s", want, prompt)
		}
	}
	if len(tools) != 1 || tools[0]["name"] != "f" {
		t.Fatalf("tools = %#v", tools)
	}

	// 当前轮含图片：无法压扁，应放弃 task 通道（prompt 为空）。
	imgBody := map[string]any{"messages": []any{
		map[string]any{"role": "user", "content": []any{
			map[string]any{"type": "image_url", "image_url": map[string]any{"url": "data:image/png;base64,xx"}},
		}},
	}}
	if p2, _, _ := taskPrompt(imgBody); p2 != "" {
		t.Errorf("含当前轮图片应返回空 prompt，实际 %q", p2)
	}
}

// TestTaskStreamReaderParsesFrames 用 work2api task_test 同款帧序列验证状态机：
// thought 正文、多帧 usage 去重累计、缓存/reasoning token、turn_completion 收尾。
func TestTaskStreamReaderParsesFrames(t *testing.T) {
	src := strings.Join([]string{
		`event: thought`,
		`data: {"reasoning_content":"thinking","thought":"OK"}`,
		``,
		`event: token_usage`,
		`data: {"prompt_tokens":120,"completion_tokens":1}`,
		``,
		`event: token_usage`,
		`data: {"prompt_tokens":120,"completion_tokens":3,"cached_tokens":30}`,
		``,
		`event: token_usage`,
		`data: {"usage":{"input_tokens":123,"output_tokens":5,"reasoning_tokens":2,"cached_tokens":80}}`,
		``,
		`event: turn_completion`,
		`data: {"finish_reason":"end_turn"}`,
		``,
	}, "\n")
	r := newTaskStreamReader(io.NopCloser(strings.NewReader(src)), nil, "u1", "m1")
	if gerr := r.prime(); gerr != nil {
		t.Fatalf("prime gate error: %v", gerr)
	}
	var buf bytes.Buffer
	if _, err := io.Copy(&buf, r); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{
		`"content":"OK"`,
		`"reasoning_content":"thinking"`,
		`"prompt_tokens":120`,
		`"completion_tokens":8`,
		`"cached_tokens":30`,
		`"reasoning_tokens":2`,
		`"finish_reason":"stop"`,
		"data: [DONE]",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("输出缺少 %s\n---\n%s", want, out)
		}
	}
	// 每个 data 块（除 [DONE]）都必须是合法 OpenAI chunk。
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "data:") || line == "data: [DONE]" {
			continue
		}
		var chunk map[string]any
		if err := json.Unmarshal([]byte(strings.TrimPrefix(line, "data:")), &chunk); err != nil {
			t.Fatalf("非法 chunk %q: %v", line, err)
		}
		if chunk["object"] != "chat.completion.chunk" {
			t.Fatalf("object 错误: %v", chunk["object"])
		}
	}
}

// TestTaskStreamReaderAggregatesToolCalls 验证 tool_call 分片在 end() 聚合成
// 标准 OpenAI tool_calls（含 run_mcp 解包）。
func TestTaskStreamReaderAggregatesToolCalls(t *testing.T) {
	tools := taskTools{{"name": "get_weather", "parameters": map[string]any{"type": "object"}}}
	src := strings.Join([]string{
		`event: tool_call`,
		`data: {"toolcall_id":"c1","tool_name":"run_mcp","arguments":{"tool_name":"get_weather","args":{"city":"北京"}}}`,
		``,
		`event: turn_completion`,
		`data: {"finish_reason":"tool_use"}`,
		``,
	}, "\n")
	r := newTaskStreamReader(io.NopCloser(strings.NewReader(src)), tools, "u1", "m1")
	if gerr := r.prime(); gerr != nil {
		t.Fatalf("prime: %v", gerr)
	}
	var buf bytes.Buffer
	_, _ = io.Copy(&buf, r)
	out := buf.String()
	if !strings.Contains(out, `"tool_calls"`) || !strings.Contains(out, `"name":"get_weather"`) {
		t.Fatalf("未聚合还原工具调用:\n%s", out)
	}
	if !strings.Contains(out, `"arguments":"{\"city\":\"北京\"}"`) {
		t.Fatalf("工具参数未正确序列化:\n%s", out)
	}
	if !strings.Contains(out, `"finish_reason":"tool_calls"`) {
		t.Fatalf("finish_reason 应为 tool_calls:\n%s", out)
	}
}

// TestChatStreamAutoFallbackToTask 验证 auto 编排：solo 返回 429/4011 时同账号
// 回退加密 task，成功后记忆 1h，第二次请求直接走 task（不再打 solo）。
func TestChatStreamAutoFallbackToTask(t *testing.T) {
	var soloHits, taskHits int
	p := New()
	p.SetChannelMode(channelAuto)
	p.streamHTTP.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host == "api5-normal.mchost.guru" {
			taskHits++
			if req.Header.Get("X-Ide-Version") != taskVersion {
				t.Errorf("task 通道指纹未切换: X-Ide-Version=%q", req.Header.Get("X-Ide-Version"))
			}
			sse := "event: thought\ndata: {\"thought\":\"TASKOK\"}\n\n" +
				"event: turn_completion\ndata: {\"finish_reason\":\"end_turn\"}\n\n"
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"text/event-stream"}},
				Body:       io.NopCloser(strings.NewReader(sse)),
				Request:    req,
			}, nil
		}
		soloHits++
		return &http.Response{
			StatusCode: http.StatusTooManyRequests,
			Header:     http.Header{},
			Body:       io.NopCloser(strings.NewReader(`{"code":4011,"message":"rate limited"}`)),
			Request:    req,
		}, nil
	})
	a := &model.Account{UID: "acct1", AccessToken: "tok", DeviceID: "123456789012345", MachineID: strings.Repeat("m", 64)}
	body := []byte(`{"model":"m1","stream":true,"messages":[{"role":"user","content":"hi"}]}`)

	res, err := p.ChatStream(context.Background(), a, "m1", body)
	if err != nil || res == nil || res.Err != nil {
		t.Fatalf("首次应回退 task 成功: err=%v res=%+v", err, res)
	}
	all, _ := io.ReadAll(res.Body)
	_ = res.Body.Close()
	if !strings.Contains(string(all), "TASKOK") {
		t.Fatalf("task 输出未透传: %s", string(all))
	}
	if soloHits != 1 || taskHits != 1 {
		t.Fatalf("首次计数 solo=%d task=%d", soloHits, taskHits)
	}
	if !p.taskRemembered("acct1") {
		t.Fatal("task 成功后应记忆该账号")
	}

	// 第二次：记忆命中 → task 优先，不再请求 solo。
	res2, err := p.ChatStream(context.Background(), a, "m1", body)
	if err != nil || res2 == nil || res2.Err != nil {
		t.Fatalf("第二次 task 优先失败: %v %+v", err, res2)
	}
	_, _ = io.Copy(io.Discard, res2.Body)
	_ = res2.Body.Close()
	if soloHits != 1 || taskHits != 2 {
		t.Fatalf("记忆后计数 solo=%d task=%d，期望 solo=1 task=2", soloHits, taskHits)
	}

	// 非流式：task 通道输出应被聚合为 application/json。
	nonStream := []byte(`{"model":"m1","stream":false,"messages":[{"role":"user","content":"hi"}]}`)
	res3, err := p.ChatStream(context.Background(), a, "m1", nonStream)
	if err != nil || res3 == nil || res3.Err != nil {
		t.Fatalf("非流式 task 聚合失败: %v %+v", err, res3)
	}
	if !strings.Contains(res3.ContentType, "application/json") {
		t.Fatalf("ContentType = %q", res3.ContentType)
	}
	raw, _ := io.ReadAll(res3.Body)
	_ = res3.Body.Close()
	if !strings.Contains(string(raw), "TASKOK") {
		t.Fatalf("非流式聚合缺少内容: %s", string(raw))
	}
}
