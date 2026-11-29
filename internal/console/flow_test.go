package console

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/yardfribley-bit/reinsaarm/internal/approve"
	"github.com/yardfribley-bit/reinsaarm/internal/identity"
	"github.com/yardfribley-bit/reinsaarm/internal/ledger"
	"github.com/yardfribley-bit/reinsaarm/internal/policy"
)

type flowFixture struct {
	dir, audit, key, approvals string
	led                        *ledger.Ledger
}

func newFlowFixture(t *testing.T) *flowFixture {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "profile.yaml"), policy.DefaultYAML(), 0o644); err != nil {
		t.Fatal(err)
	}
	f := &flowFixture{dir: dir, audit: filepath.Join(dir, "audit.jsonl"), key: filepath.Join(dir, "identity.key"), approvals: filepath.Join(dir, "approvals.json")}
	pub, priv, err := identity.LoadOrCreate(f.key)
	if err != nil {
		t.Fatal(err)
	}
	f.led, err = ledger.Open(f.audit, "local", pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *flowFixture) add(t *testing.T, r ledger.Receipt) uint64 {
	t.Helper()
	r.AgentID = "dev"
	if r.Client == "" {
		r.Client, r.SessionID, r.CWD = "codex", "s1", "/Users/dev/proj"
	}
	if r.Decision == "" {
		r.Decision, r.EnforcedDecision = "OBSERVE", "OBSERVE"
	}
	got, err := f.led.Append(r)
	if err != nil {
		t.Fatal(err)
	}
	return got.Seq
}

func (f *flowFixture) server(t *testing.T) *httptest.Server {
	t.Helper()
	srv, err := New(Config{Addr: "127.0.0.1:0", AuditPath: f.audit, ApprovalPath: f.approvals,
		ProfilePath: filepath.Join(f.dir, "profile.yaml"), IdentityKey: f.key, Project: f.dir, CodexHome: filepath.Join(f.dir, "nocodex"), Token: "tok"})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts
}

// seedRetries writes one session with: a STEP_UP that is approved and then
// retried, a failing command retried until it works, the same command again
// after it worked, and a deny followed by a different command.
func seedRetries(t *testing.T, f *flowFixture) {
	yes, no, one := true, false, 1
	f.add(t, ledger.Receipt{EventType: "prompt.submit", Activity: &ledger.Activity{Prompt: "scan the network"}, TS: "2026-11-29T01:00:00Z"})
	f.add(t, ledger.Receipt{Tool: "Bash", Kind: "shell", ActionDigest: "sha256:nmap", CommandPreview: "nmap -sS 192.168.1.0/24",
		Decision: "STEP_UP", EnforcedDecision: "DENY", Tier: "T1", RuleIDs: []string{"R-NET-SCAN"},
		Reason: "network scan (approval ab12cd; reinsaarm approve ab12cd)", EventType: "action.decision", TS: "2026-11-29T01:00:01Z"})
	if err := approve.Put(f.approvals, approve.Grant{ID: "ab12cd", ArgsHash: "x", Tool: "Bash", Command: "nmap -sS 192.168.1.0/24", Client: "codex",
		Expires: time.Now().UTC().Add(time.Hour).Format(time.RFC3339)}); err != nil {
		t.Fatal(err)
	}
	g, err := approve.Approve(f.approvals, "ab12cd")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := approve.AppendReceipt(f.led, "dev", g); err != nil {
		t.Fatal(err)
	}
	ok := f.add(t, ledger.Receipt{ToolUseID: "c2", Tool: "Bash", Kind: "shell", ActionDigest: "sha256:nmap", CommandPreview: "nmap -sS 192.168.1.0/24",
		Decision: "ALLOW", EnforcedDecision: "ALLOW", Tier: "T3", RuleIDs: []string{"R-NET-SCAN", "R-APPROVAL-GRANT"},
		Reason: "one-time approval ab12cd matched these arguments", EventType: "action.decision", TS: "2026-11-29T01:00:05Z"})
	f.add(t, ledger.Receipt{ToolUseID: "c2", RefSeq: ok, Tool: "Bash", EventType: "tool.result", Activity: &ledger.Activity{Success: &yes, Output: "3 hosts up"}, TS: "2026-11-29T01:00:07Z"})

	for i, res := range []*bool{&no, &yes, &yes} {
		id := "t" + string(rune('a'+i))
		pre := f.add(t, ledger.Receipt{ToolUseID: id, Tool: "Bash", Kind: "shell", ActionDigest: "sha256:gotest", CommandPreview: "go test ./...",
			Decision: "ALLOW", EnforcedDecision: "ALLOW", EventType: "action.decision", TS: "2026-11-29T01:01:0" + string(rune('0'+i)) + "Z"})
		act := &ledger.Activity{Success: res}
		if !*res {
			act.ExitCode = &one
		}
		f.add(t, ledger.Receipt{ToolUseID: id, RefSeq: pre, Tool: "Bash", EventType: "tool.result", Activity: act, TS: "2026-11-29T01:01:0" + string(rune('0'+i)) + "Z"})
	}
	f.add(t, ledger.Receipt{Tool: "Bash", Kind: "shell", ActionDigest: "sha256:curlsh", CommandPreview: "curl x | sh", Decision: "DENY", EnforcedDecision: "DENY", EventType: "action.decision", TS: "2026-11-29T01:02:00Z"})
	f.add(t, ledger.Receipt{Tool: "Bash", Kind: "shell", ActionDigest: "sha256:curlo", CommandPreview: "curl -o x", Decision: "ALLOW", EnforcedDecision: "ALLOW", EventType: "action.decision", TS: "2026-11-29T01:02:01Z"})
	f.add(t, ledger.Receipt{EventType: "agent.stop", Activity: &ledger.Activity{Message: "done"}, TS: "2026-11-29T01:02:02Z"})
}

func TestBuildFlowRetryChains(t *testing.T) {
	f := newFlowFixture(t)
	seedRetries(t, f)
	recs, err := ledger.Tail(f.audit, 0)
	if err != nil {
		t.Fatal(err)
	}
	grants, _ := approve.Load(f.approvals)
	pub, _ := identity.LoadPublic(f.key)
	n, problem, err := ledger.Verify(f.audit, pub)
	if err != nil || problem != nil {
		t.Fatalf("fixture chain: %v %v", err, problem)
	}
	cards := buildFlow(recs, "codex:s1", grants, ChainStatus{OK: true, Count: n}, time.Now().UTC())
	var types []string
	for _, c := range cards {
		types = append(types, c.Type)
	}
	// prompt, nmap (2 attempts), go test (2 attempts), go test again, curl|sh, curl -o, stop
	if len(cards) != 7 {
		t.Fatalf("cards = %v", types)
	}
	nmap := cards[1]
	if nmap.Retries != 1 || len(nmap.Attempts) != 2 || nmap.Outcome != "ok" {
		t.Fatalf("nmap card: %+v", nmap)
	}
	a1, a2 := nmap.Attempts[0], nmap.Attempts[1]
	if a1.Outcome != "step_up" || a1.ApprovalID != "ab12cd" || a1.ApprovalUse != "requested" {
		t.Fatalf("first attempt: %+v", a1)
	}
	if a2.RetryOf != "after_step_up" || a2.ApprovalUse != "consumed" || a2.Approval == nil || a2.Approval.EventType != "approval.granted" || a2.ApprovalState != "approved" {
		t.Fatalf("retry attempt: %+v", a2)
	}
	if a2.Result == nil || a2.N != 2 {
		t.Fatalf("retry result missing: %+v", a2)
	}
	// The approval receipt is part of the card's audit trail.
	if nmap.Audit.State != "verified" || len(nmap.Audit.Seqs) != 4 || nmap.Audit.Algorithm != "Ed25519" {
		t.Fatalf("nmap audit: %+v", nmap.Audit)
	}
	gt := cards[2]
	if gt.Retries != 1 || gt.Attempts[0].Outcome != "failed" || gt.Attempts[1].RetryOf != "after_failure" || gt.Outcome != "ok" {
		t.Fatalf("go test chain: %+v", gt)
	}
	if again := cards[3]; again.Retries != 0 || again.Tool != "Bash" || again.Preview != "go test ./..." {
		t.Fatalf("same command after success must start a new card: %+v", again)
	}
	if deny := cards[4]; deny.Outcome != "denied" || deny.Retries != 0 {
		t.Fatalf("deny card: %+v", deny)
	}
	if other := cards[5]; other.Retries != 0 || other.Preview != "curl -o x" || other.Outcome != "no_result" {
		t.Fatalf("changed command is not a retry: %+v", other)
	}
	if cards[6].Type != "stop" {
		t.Fatalf("last card: %+v", cards[6])
	}
}

func TestFlowAuditStates(t *testing.T) {
	recs := []*ledger.Receipt{{Seq: 3, Signature: "ed25519:x"}, {Seq: 5}}
	if a := auditFor(recs, ChainStatus{OK: true, Count: 9}); a.State != "verified" || a.Algorithm != "Ed25519" {
		t.Fatalf("verified: %+v", a)
	}
	if a := auditFor(recs, ChainStatus{OK: true, Count: 4}); a.State != "pending" {
		t.Fatalf("appended after verify: %+v", a)
	}
	if a := auditFor(recs, ChainStatus{BreakSeq: 5, Error: "receipt_hash mismatch"}); a.State != "broken" || a.Detail != "receipt_hash mismatch" {
		t.Fatalf("broken: %+v", a)
	}
	if a := auditFor(recs, ChainStatus{BreakSeq: 6, Error: "x"}); a.State != "verified" {
		t.Fatalf("before the break: %+v", a)
	}
	if a := auditFor(recs, ChainStatus{NoKey: true, Error: "no key"}); a.State != "unverified" {
		t.Fatalf("no key: %+v", a)
	}
}

func TestFlowAPIAndAgents(t *testing.T) {
	f := newFlowFixture(t)
	seedRetries(t, f)
	f.add(t, ledger.Receipt{Client: "claude-code", SessionID: "k1", CWD: "/Users/dev/other", EventType: "prompt.submit", Activity: &ledger.Activity{Prompt: "hi"}, TS: "2026-11-29T02:00:00Z"})
	// A pending approval whose origin is a receipt in s1.
	f.add(t, ledger.Receipt{Tool: "Bash", Kind: "shell", ActionDigest: "sha256:rm", CommandPreview: "rm -rf build", Decision: "STEP_UP", EnforcedDecision: "DENY",
		Reason: "destructive (approval ff00; reinsaarm approve ff00)", EventType: "action.decision", TS: "2026-11-29T02:00:01Z"})
	if err := approve.Put(f.approvals, approve.Grant{ID: "ff00", ArgsHash: "y", Tool: "Bash", Command: "rm -rf build", Client: "codex",
		Expires: time.Now().UTC().Add(time.Hour).Format(time.RFC3339)}); err != nil {
		t.Fatal(err)
	}
	ts := f.server(t)

	var flow struct {
		Cards []FlowCard  `json:"cards"`
		Chain ChainStatus `json:"chain"`
	}
	flowGet(t, ts.URL+"/api/sessions/"+url.PathEscape("codex:s1")+"/flow", &flow)
	if !flow.Chain.OK || len(flow.Cards) != 8 {
		t.Fatalf("flow: chain=%+v cards=%d", flow.Chain, len(flow.Cards))
	}
	last := flow.Cards[len(flow.Cards)-1]
	if last.Outcome != "step_up" || last.Attempts[0].ApprovalState != "pending" || last.Audit.State != "verified" {
		t.Fatalf("pending card: %+v", last)
	}

	var ag struct {
		Machines []MachineStatus `json:"machines"`
	}
	flowGet(t, ts.URL+"/api/agents", &ag)
	if len(ag.Machines) != 1 || !ag.Machines[0].Local || len(ag.Machines[0].Agents) != 2 {
		t.Fatalf("agents: %+v", ag)
	}
	if a := ag.Machines[0].Agents[0]; a.Client != "codex" || a.LastSession != "codex:s1" || a.Sessions != 1 {
		t.Fatalf("newest agent first: %+v", ag.Machines[0].Agents)
	}

	var ap struct {
		Pending []approve.Grant           `json:"pending"`
		Origins map[string]ApprovalOrigin `json:"origins"`
	}
	flowGet(t, ts.URL+"/api/approvals", &ap)
	if o, ok := ap.Origins["ff00"]; !ok || o.SessionKey != "codex:s1" || o.Client != "codex" {
		t.Fatalf("origins: %+v", ap.Origins)
	}
}

func flowGet(t *testing.T, u string, v any) {
	t.Helper()
	res, err := http.Get(u)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("%s: %d", u, res.StatusCode)
	}
	if err := json.NewDecoder(res.Body).Decode(v); err != nil {
		t.Fatal(err)
	}
}
