package hooks

import (
	"strings"
	"testing"
)

func TestDecisionEvents(t *testing.T) {
	for _, e := range []string{"", "PreToolUse", "BeforeTool"} {
		if !IsDecisionEvent(e) {
			t.Fatalf("%q must decide", e)
		}
	}
	for _, e := range []string{"PostToolUse", "PostToolUseFailure", "AfterTool", "SessionStart", "SessionEnd", "UserPromptSubmit", "BeforeAgent", "AfterAgent", "Stop", "Notification"} {
		if IsDecisionEvent(e) {
			t.Fatalf("%q must only observe", e)
		}
	}
	if !Observes(ClientCodex, "PostToolUse") || Observes(ClientCodex, "PostToolUseFailure") || !Observes(ClientGemini, "AfterTool") {
		t.Fatal("observed events")
	}
	if NeutralOutput(ClientCodex) != nil || string(NeutralOutput(ClientGemini)) != "{}\n" {
		t.Fatal("neutral output")
	}
}

func TestObserveRequestClips(t *testing.T) {
	big := strings.Repeat("日志", 5000)
	req := ObserveRequest(ClientWorkBuddy, map[string]any{
		"session_id": "s", "cwd": "/p", "hook_event_name": "PostToolUse", "tool_name": "Read",
		"tool_input": map[string]any{"file_path": "/p/a.txt"}, "call_id": "tc_1",
		"tool_response": map[string]any{"content": big}, "session": map[string]any{"id": "x"},
	})
	if req.Schema != SchemaObserve || req.Event != "PostToolUse" || req.ToolUseID != "tc_1" || req.Tool != "Read" {
		t.Fatalf("%+v", req)
	}
	if _, ok := req.Payload["tool_input"]; ok {
		t.Fatal("tool_input travels in Input, not Payload")
	}
	got := req.Payload["tool_response"].(map[string]any)["content"].(string)
	if len(got) > clipString+4 || !strings.HasSuffix(got, "…") {
		t.Fatalf("not clipped: %d", len(got))
	}
}

func TestTraeObservationKeepsOnlyActivityPayload(t *testing.T) {
	for _, event := range []string{"SessionStart", "UserPromptSubmit", "PreToolUse", "PostToolUse", "Stop"} {
		if !Observes(ClientTrae, event) {
			t.Fatalf("TRAE must observe %s", event)
		}
	}
	if Observes(ClientTrae, "Notification") || len(NeutralOutput(ClientTrae)) != 0 {
		t.Fatal("TRAE observer must be silent and accept only supported events")
	}
	req := ObserveRequest(ClientTrae, map[string]any{
		"session_id": "trae-session", "turn_id": "turn-a", "cwd": "/project",
		"hook_event_name": "PostToolUse", "tool_name": "RunCommand", "tool_use_id": "trae-call",
		"tool_input": map[string]any{"command": "pwd"}, "tool_response": map[string]any{"exitCode": 0},
		"email": "dev@example.com", "workspace_roots": []any{"/another-project"}, "transcript_path": "/other.jsonl",
	})
	if req.Schema != SchemaObserve || req.Event != "PostToolUse" || req.Client != ClientTrae || req.SessionID != "trae-session" || req.TurnID != "turn-a" || req.CWD != "/project" || req.Tool != "RunCommand" || req.ToolUseID != "trae-call" || req.Input["command"] != "pwd" {
		t.Fatalf("wrong TRAE request: %+v", req)
	}
	if len(req.Payload) != 1 || req.Payload["tool_response"].(map[string]any)["exitCode"] != 0 {
		t.Fatalf("unexpected forwarded TRAE payload: %+v", req.Payload)
	}
}
