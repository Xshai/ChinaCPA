// task_stream.go 把 create_agent_task 的私有 SSE 事件流转换为 OpenAI 兼容 SSE。
//
// 与主通道的 SOLO SSE 不同，task 通道的工具调用不是逐参数增量，而是在多个
// event: tool_call 帧里按字段分片（同一 key 的字符串前缀递增），直到整轮结束
// （turn_completion 后上游可能靠心跳保活而不主动关流，故 1s tail 强制收尾）
// 才在 end() 聚合成完整 tool_calls；usage 同理累计多帧后在末尾一次性输出。
//
// 状态机口径移植自 work2api/internal/trae/task_stream.go（MIT）。
package trae

import (
	"bufio"
	"encoding/json"
	"io"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"chinacpa/internal/provider"
)

type taskCall struct {
	id     string
	name   string
	args   map[string]any
	pieces map[string]*strings.Builder
}

type taskStreamReader struct {
	body  io.ReadCloser
	sc    *bufio.Scanner
	tools taskTools

	uid     string
	model   string
	id      string
	created int64

	// 工具分片聚合
	calls map[string]*taskCall
	order []*taskCall

	// usage 多帧累计
	usage                              map[string]any
	lastInput, lastOutput, lastThought float64
	output, thought                    float64
	multiple                           bool

	// 回合状态
	done   bool
	said   bool
	finish string
	primed bool // 已产出正文/思考/工具等有效输出（首帧门控通过）

	// turn_completion 后的 tail 排空计时器
	tail        *time.Timer
	tailExpired atomic.Bool

	// 输出缓冲（OpenAI SSE 字节）
	out []byte
	eof bool

	// 首帧门控：在产出任何正文前收到的致命错误（供 ChatStream 决定是否回退）
	gateErr *provider.Error
}

func newTaskStreamReader(body io.ReadCloser, tools taskTools, uid, modelName string) *taskStreamReader {
	sc := bufio.NewScanner(body)
	sc.Buffer(make([]byte, 64*1024), 8*1024*1024)
	return &taskStreamReader{
		body:    body,
		sc:      sc,
		tools:   tools,
		uid:     uid,
		model:   modelName,
		id:      "chatcmpl-" + hex16(),
		created: time.Now().Unix(),
	}
}

// prime 在把流交给网关前同步驱动到「首个有效 OpenAI 输出块」或终态，用于通道
// 门控：若 task 通道在建流后立即报错/空回复，ChatStream 可在写出 200 之前回退。
func (s *taskStreamReader) prime() *provider.Error {
	for s.gateErr == nil && !s.eof && !s.primed {
		s.step()
	}
	return s.gateErr
}

func (s *taskStreamReader) Close() error {
	s.stopTail()
	return s.body.Close()
}

// Read 实现 io.ReadCloser：懒驱动事件状态机并吐出 OpenAI SSE 字节。
func (s *taskStreamReader) Read(p []byte) (int, error) {
	for len(s.out) == 0 {
		if s.eof {
			return 0, io.EOF
		}
		s.step()
	}
	n := copy(p, s.out)
	s.out = s.out[n:]
	return n, nil
}

func (s *taskStreamReader) stopTail() {
	if s.tail != nil {
		s.tail.Stop()
		s.tail = nil
	}
}

// ── 输出构造 ──────────────────────────────────────────────

func (s *taskStreamReader) writeChunk(delta map[string]any, finish any, usage map[string]any) {
	msg := map[string]any{"role": "assistant", "content": nil}
	for k, v := range delta {
		msg[k] = v
	}
	obj := map[string]any{
		"id":      s.id,
		"object":  "chat.completion.chunk",
		"created": s.created,
		"model":   s.model,
		"choices": []any{map[string]any{"index": 0, "delta": msg, "finish_reason": finish}},
	}
	if usage != nil {
		obj["usage"] = usage
	}
	raw, err := json.Marshal(obj)
	if err != nil {
		return
	}
	s.out = append(s.out, "data: "...)
	s.out = append(s.out, raw...)
	s.out = append(s.out, '\n', '\n')
}

func (s *taskStreamReader) writeErrorChunk(msg string) {
	errObj, _ := json.Marshal(map[string]any{"error": map[string]any{
		"message": msg, "type": "upstream_error",
	}})
	s.out = append(s.out, "data: "...)
	s.out = append(s.out, errObj...)
	s.out = append(s.out, '\n', '\n')
	s.out = append(s.out, "data: [DONE]\n\n"...)
}

// ── usage 累计（移植 recordUsage） ────────────────────────

func taskNumber(v any) float64 {
	switch n := v.(type) {
	case float64:
		return n
	case json.Number:
		f, _ := n.Float64()
		return f
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(n), 64)
		if err == nil {
			return f
		}
		return 0
	}
	return 0
}

func (s *taskStreamReader) recordUsage(u map[string]any) {
	if inner := taskMap(u["usage"]); inner != nil {
		u = inner
	}
	n := func(keys ...string) float64 {
		for _, k := range keys {
			if v, ok := u[k]; ok {
				if f := taskNumber(v); f != 0 {
					return f
				}
			}
		}
		return 0
	}
	p := n("prompt_tokens", "input_tokens", "promptTokens", "inputTokens")
	c := n("completion_tokens", "output_tokens", "completionTokens", "outputTokens")
	if p == 0 && c == 0 {
		return
	}
	if s.usage != nil {
		if p == s.lastInput {
			s.output -= s.lastOutput
			s.thought -= s.lastThought
		} else {
			s.multiple = true
		}
	}
	if !s.multiple {
		s.usage = map[string]any{"prompt_tokens": p}
		details := taskMap(u["prompt_tokens_details"])
		cached := taskNumber(details["cached_tokens"])
		if cached == 0 {
			cached = taskNumber(taskMap(u["input_tokens_details"])["cached_tokens"])
		}
		if cached == 0 {
			cached = n("prompt_cache_hit_tokens", "cached_tokens")
		}
		write := taskNumber(details["cache_write_tokens"])
		if cached != 0 || write != 0 {
			s.usage["prompt_tokens_details"] = map[string]any{"cached_tokens": cached, "cache_write_tokens": write}
		} else if x := n("cache_read_input_tokens", "cacheReadInputTokens"); x > 0 {
			s.usage["cache_read_input_tokens"] = x
		} else if x := n("cache_creation_input_tokens", "cacheCreationInputTokens"); x > 0 {
			s.usage["cache_creation_input_tokens"] = x
		}
	}
	thought := n("reasoning_tokens")
	if u["reasoning_tokens"] == nil {
		thought = taskNumber(taskMap(u["completion_tokens_details"])["reasoning_tokens"])
	}
	s.lastInput, s.lastOutput, s.lastThought = p, c, thought
	s.output += c
	s.thought += thought
	s.usage["completion_tokens"] = s.output
	s.usage["total_tokens"] = taskNumber(s.usage["prompt_tokens"]) + s.output
	if s.thought > 0 {
		s.usage["completion_tokens_details"] = map[string]any{"reasoning_tokens": s.thought}
	} else {
		delete(s.usage, "completion_tokens_details")
	}
}

// ── 工具分片累积（移植 call） ─────────────────────────────

func (s *taskStreamReader) collectToolCall(d map[string]any, size int) {
	id := taskField(d, "toolcall_id", "tool_call_id", "toolCallId")
	name := taskField(d, "tool_name", "name")
	key := id
	if id == "" {
		if name == "" {
			return
		}
		key = "name:" + name
		id = "call_" + hex32()[:24]
	}
	c := s.calls[key]
	if c == nil {
		if s.calls == nil {
			s.calls = map[string]*taskCall{}
		}
		c = &taskCall{id: id, args: map[string]any{}, pieces: map[string]*strings.Builder{}}
		s.calls[key] = c
		s.order = append(s.order, c)
	}
	if name != "" {
		c.name = name
	}
	raw := d["arguments"]
	if raw == nil {
		raw = d["args"]
	}
	for k, v := range taskObject(raw) {
		str, ok := v.(string)
		if !ok {
			c.args[k] = v
			continue
		}
		if str == "" {
			continue
		}
		b := c.pieces[k]
		if b == nil {
			b = &strings.Builder{}
			c.pieces[k] = b
		}
		// 上游按前缀递增重发同一字段时，去掉已累积前缀，只追加增量。
		if strings.HasPrefix(str, b.String()) {
			str = str[b.Len():]
		}
		b.WriteString(str)
	}
}

func taskField(d map[string]any, keys ...string) string {
	for _, k := range keys {
		if v := taskText(d[k]); v != "" {
			return v
		}
	}
	return ""
}

// ── 事件状态机 ────────────────────────────────────────────

// step 读取并处理一个完整 SSE 事件块（event:+data:，空行分隔），把产生的
// OpenAI 字节追加到 s.out。扫描结束时执行 end() 收尾。
func (s *taskStreamReader) step() {
	var evName string
	var dataLines []string
	dispatch := func() {
		if len(dataLines) == 0 {
			evName = ""
			return
		}
		name, data := evName, strings.Join(dataLines, "\n")
		evName, dataLines = "", nil
		s.handleEvent(name, data)
	}
	for s.sc.Scan() {
		line := strings.TrimRight(s.sc.Text(), "\r")
		if line == "" {
			dispatch()
			if len(s.out) > 0 || s.eof || s.gateErr != nil {
				return
			}
			continue
		}
		if strings.HasPrefix(line, "event:") {
			evName = strings.TrimSpace(line[6:])
		} else if strings.HasPrefix(line, "data:") {
			dataLines = append(dataLines, strings.TrimSpace(line[5:]))
		}
	}
	// 扫描结束（EOF / tail 强制关闭 / 连接错误）：派发残余事件后收尾。
	dispatch()
	if s.gateErr != nil {
		s.eof = true
		return
	}
	s.end()
}

func (s *taskStreamReader) handleEvent(name, data string) {
	if data == "[DONE]" {
		if s.done {
			s.end()
		}
		return
	}
	var d map[string]any
	if err := json.Unmarshal([]byte(data), &d); err != nil {
		if name == "error" {
			s.fail(0, "上游错误（非法 JSON）")
		}
		return
	}
	if name == "error" || (name == "" && (d["code"] != nil || d["error"] != nil)) {
		inner := taskMap(d["error"])
		code := taskCode(d, "code", "biz_code")
		if code == 0 {
			code = taskCode(inner, "code")
		}
		msg := taskField(d, "message", "msg")
		if msg == "" {
			msg = taskText(inner["message"])
		}
		s.fail(code, msg)
		return
	}
	switch name {
	case "thought", "output", "message", "":
		var content, reasoning string
		reasoning = taskText(d["reasoning_content"])
		content = taskField(d, "response", "content")
		if name == "thought" {
			// 抓包口径：thought 帧的 thought 字段作为正文，reasoning_content 作为思考链。
			content = taskText(d["thought"])
		}
		if content == "" && reasoning == "" {
			return
		}
		if s.done {
			// 收尾后又来迟到正文：复活回合（取消 tail）。
			s.done = false
			s.finish = ""
			s.stopTail()
		}
		s.said = s.said || content != ""
		s.primed = true
		delta := map[string]any{}
		if content != "" {
			delta["content"] = content
		}
		if reasoning != "" {
			delta["reasoning_content"] = reasoning
		}
		s.writeChunk(delta, nil, nil)
	case "tool_call":
		// 收到合法工具分片即说明通道可用（完整调用在 end() 聚合后一次性吐出）。
		s.primed = true
		s.collectToolCall(d, len(data))
	case "token_usage":
		s.recordUsage(d)
	case "turn_completion", "done", "chat_done":
		s.done = true
		if s.tail == nil {
			// turn_completion 且无工具时上游通常会关流；有迟到 usage/工具分片或
			// 心跳保活时，1s 后强制收尾，避免非流式聚合永久等待。
			s.tail = time.AfterFunc(time.Second, func() {
				s.tailExpired.Store(true)
				_ = s.body.Close()
			})
		}
		switch strings.ToLower(taskField(d, "finish_reason", "stop_reason")) {
		case "end_turn", "stop":
			s.finish = "stop"
		case "max_tokens", "length":
			s.finish = "length"
		case "tool_use", "tool_calls":
			s.finish = "tool_calls"
		case "content_filter":
			s.finish = "content_filter"
		}
	}
}

// end 聚合工具分片与累计 usage，输出尾部 tool_calls/usage/finish/[DONE]。
func (s *taskStreamReader) end() {
	if s.eof {
		return
	}
	s.stopTail()
	var calls []map[string]any
	for i, c := range s.order {
		for k, b := range c.pieces {
			c.args[k] = b.String()
		}
		name, args := s.tools.resolve(c.name, c.args)
		if name == "" {
			continue
		}
		rawArgs, _ := json.Marshal(args)
		calls = append(calls, map[string]any{
			"index": i,
			"id":    c.id,
			"type":  "function",
			"function": map[string]any{
				"name":      name,
				"arguments": string(rawArgs),
			},
		})
	}
	if len(calls) > 0 {
		s.writeChunk(map[string]any{"tool_calls": calls}, nil, nil)
		if s.finish != "length" {
			s.finish = "tool_calls"
		}
	} else if !s.said {
		s.fail(0, "Trae 任务接口未返回有效回复（空响应）")
		return
	}
	if s.usage != nil {
		s.writeChunk(map[string]any{}, nil, s.usage)
	}
	if s.finish == "" {
		s.finish = "stop"
	}
	s.writeChunk(map[string]any{}, s.finish, nil)
	s.out = append(s.out, "data: [DONE]\n\n"...)
	s.eof = true
	_ = s.body.Close()
}

// fail 在首帧阶段记录门控错误并输出错误帧；已产出内容后仅写错误帧（不可回退）。
func (s *taskStreamReader) fail(code int64, msg string) {
	if msg == "" {
		msg = "Trae task 通道上游错误"
	}
	if s.gateErr == nil && !s.said && len(s.order) == 0 {
		kind := provider.ErrUpstream
		switch code {
		case 401, 1001:
			kind = provider.ErrAuth
		case 429, 4011:
			kind = provider.ErrRate
		case 1005, 4008:
			kind = provider.ErrQuota
		}
		s.gateErr = &provider.Error{Kind: kind, Code: strconv.FormatInt(code, 10), Msg: msg}
	}
	s.writeErrorChunk(msg)
	s.eof = true
	_ = s.body.Close()
}

func taskCode(m map[string]any, keys ...string) int64 {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			if f := taskNumber(v); f != 0 {
				return int64(f)
			}
		}
	}
	return 0
}
