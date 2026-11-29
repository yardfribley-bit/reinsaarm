package console

import (
	"net"
	"net/http"
	"os"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/yardfribley-bit/reinsaarm/internal/approve"
	"github.com/yardfribley-bit/reinsaarm/internal/identity"
	"github.com/yardfribley-bit/reinsaarm/internal/ledger"
)

// The 完整时间线 (flow) view groups a session's receipts into cards. A tool
// card shows each attempt as decision > execution > result, then any retries,
// then audit verification. Everything on a card comes from receipts and the
// approval store; nothing is inferred beyond the retry rule below.
//
// Retry rule (retryChains): within one session (client + session_id), a tool
// call is a retry of an earlier call when both have the same non-empty
// action_digest and the earlier attempt did not succeed: its enforced
// decision was DENY or DEFER, its policy decision was STEP_UP (waiting for an
// approval), or its tool.result reported failure (success=false, a non-zero
// exit code, an interruption, or failure text in output without an exit
// code). A successful attempt closes the chain, so running the same command
// again later after it worked starts a new card. The action_digest covers the
// tool, the normalized command, paths, and hosts, so a changed command (for
// example a retry with fewer privileges) is a different digest and a new card.
// When the sidecar consumes a one-time approval it records the approval id in
// the receipt reason; that id links the retry to the approval and its
// approval.granted / approval.denied receipt.

// FlowAttempt is one try of a tool call.
type FlowAttempt struct {
	N        int             `json:"n"`
	Decision *ledger.Receipt `json:"decision,omitempty"`
	Result   *ledger.Receipt `json:"result,omitempty"`
	// Outcome is ok, failed, denied, step_up, observed (OBSERVE with no
	// result yet), or no_result (allowed, no tool.result recorded).
	Outcome string `json:"outcome"`
	// RetryOf is why this attempt counts as a retry of the previous one:
	// after_deny, after_step_up, or after_failure. Empty for the first try.
	RetryOf string `json:"retry_of,omitempty"`
	// ApprovalID is the one-time approval this attempt asked for (STEP_UP)
	// or consumed (allowed by R-APPROVAL-GRANT).
	ApprovalID string `json:"approval_id,omitempty"`
	// ApprovalUse is requested or consumed.
	ApprovalUse string `json:"approval_use,omitempty"`
	// ApprovalState is pending, approved, denied, used, or expired, read
	// from the approval store when the grant is still there.
	ApprovalState string          `json:"approval_state,omitempty"`
	Approval      *ledger.Receipt `json:"approval,omitempty"`
	DurationMS    *int64          `json:"duration_ms,omitempty"`
}

// FlowAudit says whether a card's receipts are on a verified chain.
type FlowAudit struct {
	// State is verified (every receipt is before any chain problem and was
	// covered by this verification), broken (a receipt is at or after the
	// first problem), pending (appended after the verification ran), or
	// unverified (no public key to verify with).
	State     string   `json:"state"`
	Seqs      []uint64 `json:"seqs"`
	Hash      string   `json:"hash,omitempty"`
	PrevHash  string   `json:"prev_hash,omitempty"`
	Algorithm string   `json:"algorithm,omitempty"`
	Detail    string   `json:"detail,omitempty"`
}

// FlowCard is one card on the 完整时间线.
type FlowCard struct {
	Type     string          `json:"type"` // prompt, tool, stop, start, end, other
	TS       string          `json:"ts"`
	Seq      uint64          `json:"seq"`
	Event    *ledger.Receipt `json:"event,omitempty"`
	Tool     string          `json:"tool,omitempty"`
	Kind     string          `json:"kind,omitempty"`
	Preview  string          `json:"preview,omitempty"`
	Digest   string          `json:"digest,omitempty"`
	Attempts []FlowAttempt   `json:"attempts,omitempty"`
	Retries  int             `json:"retries"`
	// Outcome is the last attempt's outcome.
	Outcome string    `json:"outcome,omitempty"`
	Audit   FlowAudit `json:"audit"`
}

// ChainStatus is one run of ledger.Verify.
type ChainStatus struct {
	OK        bool   `json:"ok"`
	Count     int    `json:"count"`
	BreakSeq  uint64 `json:"break_seq,omitempty"`
	Error     string `json:"error,omitempty"`
	NoKey     bool   `json:"no_key,omitempty"`
	CheckedAt string `json:"checked_at"`
}

func (s *Server) chainStatus() ChainStatus {
	st := ChainStatus{CheckedAt: time.Now().UTC().Format(time.RFC3339)}
	pub, err := identity.LoadPublic(s.cfg.IdentityKey)
	if err != nil {
		st.NoKey = true
		st.Error = err.Error()
		return st
	}
	n, problem, err := ledger.Verify(s.cfg.AuditPath, pub)
	st.Count = n
	switch {
	case err != nil && os.IsNotExist(err):
		st.OK = true
	case err != nil:
		st.Error = err.Error()
	case problem != nil:
		st.BreakSeq = problem.Seq
		st.Error = problem.Reason
	default:
		st.OK = true
	}
	return st
}

// auditFor classifies a set of receipts against one chain verification.
// Verify walks the chain in order and stops at the first problem, so every
// receipt before BreakSeq was checked (hash, prev_hash link, signature).
func auditFor(recs []*ledger.Receipt, cs ChainStatus) FlowAudit {
	a := FlowAudit{State: "verified", Seqs: []uint64{}}
	for _, r := range recs {
		a.Seqs = append(a.Seqs, r.Seq)
		a.Hash, a.PrevHash = r.ReceiptHash, r.PrevHash
		if strings.HasPrefix(r.Signature, "ed25519:") {
			a.Algorithm = "Ed25519"
		}
		switch {
		case cs.NoKey:
			a.State = "unverified"
		case !cs.OK && cs.BreakSeq == 0:
			a.State = "unverified"
		case !cs.OK && r.Seq >= cs.BreakSeq:
			a.State = "broken"
		case a.State == "verified" && cs.OK && r.Seq > uint64(cs.Count):
			a.State = "pending"
		}
		if a.State == "broken" || a.State == "unverified" {
			break
		}
	}
	switch a.State {
	case "broken":
		a.Detail = cs.Error
	case "unverified":
		a.Detail = cs.Error
	}
	return a
}

var (
	approvalAsked    = regexp.MustCompile(`\(approval ([0-9A-Za-z_-]+); reinsaarm approve `)
	approvalConsumed = regexp.MustCompile(`one-time approval ([0-9A-Za-z_-]+) matched`)
)

func approvalRef(d *ledger.Receipt) (id, use string) {
	if d == nil {
		return "", ""
	}
	if m := approvalConsumed.FindStringSubmatch(d.Reason); m != nil {
		return m[1], "consumed"
	}
	if m := approvalAsked.FindStringSubmatch(d.Reason); m != nil {
		return m[1], "requested"
	}
	return "", ""
}

// attemptOutcome reads what happened to one attempt.
func attemptOutcome(d, r *ledger.Receipt) string {
	if d != nil {
		if d.Decision == "STEP_UP" {
			return "step_up"
		}
		if d.EnforcedDecision == "DENY" || d.EnforcedDecision == "DEFER" {
			return "denied"
		}
	}
	if r != nil {
		if a := r.Activity; a != nil {
			switch {
			case a.Success != nil && !*a.Success:
				return "failed"
			case a.ExitCode != nil && *a.ExitCode != 0:
				return "failed"
			case a.Interrupted:
				return "failed"
			case a.Success == nil && a.ExitCode == nil && looksFailed(a.Output):
				return "failed"
			}
		}
		return "ok"
	}
	if d != nil && d.Decision == "OBSERVE" {
		return "observed"
	}
	return "no_result"
}

func retryReason(prev string) string {
	switch prev {
	case "denied":
		return "after_deny"
	case "step_up":
		return "after_step_up"
	case "failed":
		return "after_failure"
	}
	return ""
}

// retryChains turns a session timeline into cards, applying the retry rule
// documented at the top of this file.
func retryChains(items []TimelineItem) []FlowCard {
	var cards []FlowCard
	open := map[string]int{} // action_digest -> card index whose last attempt did not succeed
	for _, it := range items {
		if it.Type != "tool" {
			cards = append(cards, FlowCard{Type: it.Type, TS: it.TS, Seq: it.Seq, Event: it.Event})
			continue
		}
		head := it.Decision
		if head == nil {
			head = it.Result
		}
		at := FlowAttempt{Decision: it.Decision, Result: it.Result, Outcome: attemptOutcome(it.Decision, it.Result)}
		at.ApprovalID, at.ApprovalUse = approvalRef(it.Decision)
		if it.Result != nil && it.Result.Activity != nil {
			at.DurationMS = it.Result.Activity.DurationMS
		}
		digest := head.ActionDigest
		if idx, ok := open[digest]; ok && digest != "" {
			c := &cards[idx]
			at.N = len(c.Attempts) + 1
			at.RetryOf = retryReason(c.Attempts[len(c.Attempts)-1].Outcome)
			c.Attempts = append(c.Attempts, at)
			c.Retries++
			c.Outcome = at.Outcome
			if retryReason(at.Outcome) == "" {
				delete(open, digest)
			}
			continue
		}
		at.N = 1
		preview := head.CommandPreview
		if preview == "" && head.Activity != nil {
			preview = head.Activity.ArgsPreview
		}
		cards = append(cards, FlowCard{
			Type: "tool", TS: it.TS, Seq: it.Seq, Tool: head.Tool, Kind: head.Kind,
			Preview: preview, Digest: digest, Attempts: []FlowAttempt{at}, Outcome: at.Outcome,
		})
		if digest != "" && retryReason(at.Outcome) != "" {
			open[digest] = len(cards) - 1
		}
	}
	return cards
}

// attachApprovals fills approval state and receipts on attempts.
func attachApprovals(cards []FlowCard, recs []ledger.Receipt, grants []approve.Grant, now time.Time) {
	byEvent := map[string]*ledger.Receipt{}
	for i := range recs {
		r := &recs[i]
		switch r.EventType {
		case "approval.granted":
			byEvent[r.EventID] = r
		case "approval.denied":
			byEvent[strings.TrimPrefix(r.EventID, "deny-")] = r
		}
	}
	byID := map[string]approve.Grant{}
	for _, g := range grants {
		byID[g.ID] = g
	}
	for ci := range cards {
		for ai := range cards[ci].Attempts {
			at := &cards[ci].Attempts[ai]
			if at.ApprovalID == "" {
				continue
			}
			at.Approval = byEvent[at.ApprovalID]
			if g, ok := byID[at.ApprovalID]; ok {
				at.ApprovalState = grantState(g, now)
			} else if at.Approval != nil && at.Approval.EventType == "approval.denied" {
				at.ApprovalState = "denied"
			} else if at.Approval != nil {
				at.ApprovalState = "approved"
			}
		}
	}
}

func grantState(g approve.Grant, now time.Time) string {
	switch {
	case g.Denied:
		return "denied"
	case g.Used:
		return "used"
	case g.Approved:
		return "approved"
	}
	if g.Expires != "" {
		if exp, err := time.Parse(time.RFC3339, g.Expires); err == nil && now.After(exp) {
			return "expired"
		}
	}
	return "pending"
}

func cardReceipts(c FlowCard) []*ledger.Receipt {
	var out []*ledger.Receipt
	seen := map[uint64]bool{}
	add := func(r *ledger.Receipt) {
		if r != nil && !seen[r.Seq] {
			seen[r.Seq] = true
			out = append(out, r)
		}
	}
	add(c.Event)
	for _, a := range c.Attempts {
		add(a.Decision)
		add(a.Result)
		add(a.Approval)
	}
	return out
}

// buildFlow is the whole 完整时间线 for one session.
func buildFlow(recs []ledger.Receipt, key string, grants []approve.Grant, cs ChainStatus, now time.Time) []FlowCard {
	cards := retryChains(timeline(recs, key))
	attachApprovals(cards, recs, grants, now)
	for i := range cards {
		rs := cardReceipts(cards[i])
		sort.SliceStable(rs, func(a, b int) bool { return rs[a].Seq < rs[b].Seq })
		cards[i].Audit = auditFor(rs, cs)
	}
	if cards == nil {
		cards = []FlowCard{}
	}
	return cards
}

func (s *Server) sessionFlow(w http.ResponseWriter, sum *SessionSummary, key string) {
	// Verify first: receipts appended after this point show as pending.
	cs := s.chainStatus()
	recs, err := s.tail(sessionScan)
	if err != nil && !os.IsNotExist(err) {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	grants, _ := approve.Load(s.cfg.ApprovalPath)
	writeJSON(w, map[string]any{"session": sum, "cards": buildFlow(recs, key, grants, cs, time.Now().UTC()), "chain": cs})
}

// AgentStatus is one agent client on one machine.
type AgentStatus struct {
	Client      string `json:"client"`
	Sessions    int    `json:"sessions"`
	Active      int    `json:"active"`
	Running     bool   `json:"running"`
	LastTS      string `json:"last_ts"`
	LastSession string `json:"last_session"`
	LastStatus  string `json:"last_status"`
	LastProject string `json:"last_project,omitempty"`
}

// MachineStatus is one machine whose receipts this console reads. Today the
// console reads only the local ledger, so there is exactly one entry; a later
// multi-machine collector would add more without changing this shape.
type MachineStatus struct {
	ID      string        `json:"id"`
	Name    string        `json:"name"`
	OS      string        `json:"os"`
	Arch    string        `json:"arch"`
	Local   bool          `json:"local"`
	Sidecar bool          `json:"sidecar"`
	Agents  []AgentStatus `json:"agents"`
}

// agentStatus groups session summaries (newest first) by client.
func agentStatus(sums []SessionSummary) []AgentStatus {
	by := map[string]*AgentStatus{}
	var order []string
	for _, ss := range sums {
		a := by[ss.Client]
		if a == nil {
			a = &AgentStatus{Client: ss.Client, LastTS: ss.LastTS, LastSession: ss.Key, LastStatus: ss.Status, LastProject: ss.Project}
			by[ss.Client] = a
			order = append(order, ss.Client)
		}
		a.Sessions++
		if ss.Status == "running" || ss.Status == "turn_done" {
			a.Active++
		}
		if ss.Status == "running" {
			a.Running = true
		}
	}
	out := make([]AgentStatus, 0, len(order))
	for _, c := range order {
		out = append(out, *by[c])
	}
	return out
}

func (s *Server) agents(w http.ResponseWriter, r *http.Request) {
	recs, err := s.tail(sessionScan)
	if err != nil && !os.IsNotExist(err) {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	host, _ := os.Hostname()
	m := MachineStatus{
		ID: "local", Name: strings.TrimSuffix(host, ".local"), OS: runtime.GOOS, Arch: runtime.GOARCH,
		Local: true, Sidecar: s.sidecarUp(), Agents: agentStatus(s.summarizeTurns(recs, "")),
	}
	writeJSON(w, map[string]any{"machines": []MachineStatus{m}})
}

// sidecarUp dials the sidecar socket, the same check as the health item.
func (s *Server) sidecarUp() bool {
	if s.cfg.Socket == "" {
		return false
	}
	conn, err := net.DialTimeout("unix", s.cfg.Socket, 200*time.Millisecond)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

// ApprovalOrigin is the receipt that asked for a pending approval, so the
// approval panel can say which agent, session, and step it belongs to.
type ApprovalOrigin struct {
	SessionKey string   `json:"session_key"`
	Client     string   `json:"client"`
	Seq        uint64   `json:"seq"`
	TS         string   `json:"ts"`
	CWD        string   `json:"cwd,omitempty"`
	Tier       string   `json:"tier,omitempty"`
	RuleIDs    []string `json:"rule_ids,omitempty"`
}

func (s *Server) approvalOrigins(pending []approve.Grant) map[string]ApprovalOrigin {
	out := map[string]ApprovalOrigin{}
	if len(pending) == 0 {
		return out
	}
	want := map[string]bool{}
	for _, g := range pending {
		want[g.ID] = true
	}
	recs, err := s.tail(sessionScan)
	if err != nil {
		return out
	}
	for i := len(recs) - 1; i >= 0 && len(out) < len(want); i-- {
		r := &recs[i]
		if r.EventType != "action.decision" && r.EventType != "" {
			continue
		}
		id, use := approvalRef(r)
		if use != "requested" || !want[id] {
			continue
		}
		if _, done := out[id]; done {
			continue
		}
		out[id] = ApprovalOrigin{SessionKey: sessionKey(r.Client, r.SessionID), Client: r.Client, Seq: r.Seq, TS: r.TS, CWD: r.CWD, Tier: r.Tier, RuleIDs: r.RuleIDs}
	}
	return out
}
