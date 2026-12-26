package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"regexp"
	"strings"
	"time"
)

// conversationFailure is one model's failure inside one conversation.
type conversationFailure struct {
	Kind    string    `json:"kind"`
	Reason  string    `json:"reason,omitempty"`
	AtBytes int       `json:"at_bytes,omitempty"`
	At      time.Time `json:"at"`
	// FirstRefusalHash is the sha256 of the first payload this model refused.
	// A byte-identical repeat is not new information and its notice is suppressed.
	FirstRefusalHash string `json:"first_refusal_hash,omitempty"`
	// FirstRefusalNotified records whether the switch notice for this hash was shown.
	FirstRefusalNotified bool `json:"first_refusal_notified,omitempty"`
}

// conversationState is the routing state of exactly one conversation (one
// transcript). It never merges state across parent/child or helper requests:
// conversationKey() guarantees that. All access is guarded by stateMu.
type conversationState struct {
	Key              string                          `json:"key"`
	Current          string                          `json:"current,omitempty"`
	Failures         map[string]*conversationFailure `json:"failures,omitempty"`
	Turns            int                             `json:"turns,omitempty"`
	LastPayloadBytes int                             `json:"last_payload_bytes,omitempty"`
	LastMessageCount int                             `json:"last_message_count,omitempty"`
	CacheWarm        bool                            `json:"cache_warm,omitempty"`
	LastSeen         time.Time                       `json:"last_seen"`
	BoundAt          time.Time                       `json:"bound_at"`
}

// skipReasonLocked returns why model should not be attempted for payload, or "".
// A nil receiver means the conversation has no state yet: nothing is skipped.
func (s *conversationState) skipReasonLocked(model string, payload []byte) string {
	if s == nil || len(s.Failures) == 0 {
		return ""
	}
	f, ok := s.Failures[model]
	if !ok || f == nil {
		return ""
	}
	switch f.Kind {
	case "no_tools", "not_found":
		return f.Reason
	case "no_vision":
		if payloadHasImage(payload) {
			return f.Reason
		}
		delete(s.Failures, model)
		return ""
	case "context_too_long":
		// Kept while the payload is smaller: the model failed at AtBytes and fails there again.
		if f.AtBytes > 0 && len(payload) >= f.AtBytes {
			return f.Reason
		}
		return ""
	case "refusal":
		if f.Reason == "empty response" {
			delete(s.Failures, model)
			return ""
		}
		// Skip the model only while the payload is byte-identical to the one it refused.
		// A new turn adds messages, so the model is eligible again instead of staying
		// banned until compaction.
		if f.FirstRefusalHash != "" && refusalPayloadHash(payload) != f.FirstRefusalHash {
			delete(s.Failures, model)
			return ""
		}
		return f.Reason
	}
	return ""
}

// conversationCompactedLocked reports whether payload replaced a long
// transcript with a summary. A byte shrink alone is Claude Code clearing old
// tool results, not compaction: the message list must collapse too.
func (s *conversationState) conversationCompactedLocked(payload []byte) bool {
	if s.LastPayloadBytes < compactionMinPrevBytes || s.LastMessageCount < compactionMinMessages || len(payload) == 0 {
		return false
	}
	if float64(len(payload)) >= float64(s.LastPayloadBytes)*compactionShrinkRatio {
		return false
	}
	messageCount := payloadMessageCount(payload)
	return messageCount > 0 && messageCount*2 <= s.LastMessageCount
}

// contextLimitFailures keeps the context_too_long failures across a compaction reset. Each one
// only applies while the payload is at least the size that failed, so after a real compaction the
// model is usable again, and a request misread as compaction cannot route the full history back to
// a model that rejected it.
func contextLimitFailures(failures map[string]*conversationFailure) map[string]*conversationFailure {
	kept := make(map[string]*conversationFailure)
	for model, f := range failures {
		if f.Kind == "context_too_long" {
			kept[model] = f
		}
	}
	return kept
}

func payloadMessageCount(payload []byte) int {
	var body struct {
		Messages []json.RawMessage `json:"messages"`
		Request  struct {
			Messages []json.RawMessage `json:"messages"`
		} `json:"request"`
	}
	if len(payload) == 0 {
		return 0
	}
	if err := json.Unmarshal(payload, &body); err != nil {
		panic(fmt.Errorf("decode group history payload: %w", err))
	}
	if n := len(body.Messages); n > 0 {
		return n
	}
	return len(body.Request.Messages)
}

// groupStates maps conversationKey()+"\x00"+groupID to its routing state.
var groupStates = make(map[string]*conversationState)

func ensureConversationLocked(key, groupID string, now time.Time) *conversationState {
	full := key + "\x00" + groupID
	state, ok := groupStates[full]
	if !ok || state == nil {
		state = &conversationState{
			Key:      key,
			Failures: make(map[string]*conversationFailure),
			LastSeen: now,
		}
		groupStates[full] = state
		return state
	}
	if state.Failures == nil {
		state.Failures = make(map[string]*conversationFailure)
	}
	return state
}

// logRouting records a routing transition in the decision ring buffer.
func logRouting(group modelGroup, key, event, detail string) {
	stateMu.Lock()
	recordDecision(decision{Time: time.Now(), Kind: "route", Model: group.ID, Session: key, AuthID: event, Reason: detail, Version: pluginVersion})
	stateMu.Unlock()
}

// logRoutingLocked records a routing transition; callers hold stateMu.
func logRoutingLocked(group modelGroup, key, event, detail string) {
	recordDecision(decision{Time: time.Now(), Kind: "route", Model: group.ID, Session: key, AuthID: event, Reason: detail, Version: pluginVersion})
}

const (
	// Softmax temperature over all eligible models' scores (0-100 scale):
	// T=10 turns a 5-point gap into ~60/35 and a 25-point gap into ~5%, so every model
	// still gets occasional traffic to measure speed/latency while top models take the majority.
	modelScoreTemperature = 10.0
	// CacheWarmBonus lifts the pinned model's score while its provider prefix cache is live, so a
	// competitor must beat it by more than the bonus before selection invalidates the cache.
	cacheWarmBonus = 2.0
	// agyInlinePromptBytes is cliproxy-antigravity's default max_prompt_bytes. Above it the bridge
	// stages the request as prompt.txt and the model reads it in chunks; in real sessions it then
	// never sees the newest messages and re-reads the same files every step.
	agyInlinePromptBytes = 150000
)

type modelScore struct {
	Model   string  `json:"model"`
	Quality float64 `json:"quality"`
	Speed   float64 `json:"speed,omitempty"`
	// LatencyPenalty is the quality-mode deduction for measured first-token latency.
	LatencyPenalty float64 `json:"latency_penalty,omitempty"`
	// QuotaPace is the model's summed credential pace (remaining fraction per hour to reset);
	// QuotaBonus is the score shift it earned against the group (see applyQuotaPace).
	QuotaPace   float64 `json:"quota_pace,omitempty"`
	QuotaBonus  float64 `json:"quota_bonus,omitempty"`
	Score       float64 `json:"score"`
	Probability float64 `json:"probability"`
	Excluded    string  `json:"excluded,omitempty"`
}

func scoreModels(group modelGroup, effort string) []modelScore {
	scores := make([]modelScore, 0, len(group.Models))
	for _, model := range group.Models {
		if model.Disabled {
			continue
		}
		if group.Mode == groupModeOrdered {
			scores = append(scores, modelScore{Model: model.ID})
			continue
		}
		quality := benchmarkQualityForModel(model.ID, effort)
		speed := 0.0
		latencyPenalty := 0.0
		var score float64
		switch group.Mode {
		case groupModeQuality:
			latencyPenalty = firstTokenLatencyPenalty(model.ID)
			score = math.Max(0, quality-latencyPenalty)
		case groupModeSpeed:
			speed = measuredModelSpeed(model.ID)
			score = (2*speed + quality) / 3
		default:
			panic(fmt.Errorf("group %s has invalid mode %q", group.ID, group.Mode))
		}
		scores = append(scores, modelScore{Model: model.ID, Quality: quality, Speed: speed, LatencyPenalty: latencyPenalty, Score: score})
	}
	return scores
}

// Ordered groups keep conversation history for exclusions and notices, not model selection.
func planConversation(cfg pluginConfig, session string, group modelGroup, payload []byte, now time.Time) groupRoutingPlan {
	plan := groupRoutingPlan{Ordered: group.Mode == groupModeOrdered}
	var effort string
	if !plan.Ordered {
		ensureBenchmarksFresh()
		effort = requestEffort(payload)
	}
	plan.Scores = scoreModels(group, effort)
	stateMu.Lock()
	var state *conversationState
	if session != "" {
		state = groupStates[session+"\x00"+group.ID]
	}
	if state != nil {
		if state.conversationCompactedLocked(payload) {
			beforeBytes, beforeMessages := state.LastPayloadBytes, state.LastMessageCount
			plan.Compacted = true
			state.Current = ""
			state.Failures = contextLimitFailures(state.Failures)
			state.CacheWarm = false
			state.LastPayloadBytes = len(payload)
			state.LastMessageCount = payloadMessageCount(payload)
			savePersistedSessionsLocked()
			logRoutingLocked(group, session, "compaction", fmt.Sprintf("payload %d to %d bytes, messages %d to %d", beforeBytes, len(payload), beforeMessages, state.LastMessageCount))
		}
		plan.PrevModel = state.Current
	}
	cacheWarm := state != nil && state.CacheWarm
	for i := range plan.Scores {
		plan.Scores[i].Excluded = state.skipReasonLocked(plan.Scores[i].Model, payload)
	}
	stateMu.Unlock()

	for i := range plan.Scores {
		candidate := &plan.Scores[i]
		if candidate.Excluded == "" && cfg.Features.SkipAgyStagedPrompts && modelIsAgy(candidate.Model) && len(payload) > agyInlinePromptBytes {
			candidate.Excluded = fmt.Sprintf("request %d bytes exceeds agy inline prompt limit %d", len(payload), agyInlinePromptBytes)
		}
		if candidate.Excluded == "" {
			reason, err := skipReason(cfg, candidate.Model, now)
			if err != nil {
				plan.Err = err
				return plan
			}
			candidate.Excluded = reason
		}
		if candidate.Excluded != "" {
			plan.Skipped = append(plan.Skipped, groupAttempt{Model: candidate.Model, Result: "skipped: " + candidate.Excluded})
		} else if !plan.Ordered && candidate.Model == plan.PrevModel {
			plan.Sticky = true
			if cacheWarm {
				candidate.Score += cacheWarmBonus
			}
		}
	}
	if !plan.Ordered && cfg.QuotaPaceWeight > 0 && cfg.ManagementKey != "" {
		if errPace := applyQuotaPace(cfg, plan.Scores, now); errPace != nil {
			plan.Err = errPace
			return plan
		}
	}
	plan.updateProbabilities()
	if session != "" {
		stateMu.Lock()
		reason := "weighted selection across eligible models"
		if plan.Ordered {
			reason = "first eligible model in configured order"
		} else if plan.Sticky {
			reason = "conversation pinned to " + plan.PrevModel
		}
		recordDecision(decision{Time: now, Kind: "route", Model: group.ID, Session: session, AuthID: "selection", Reason: reason, Version: pluginVersion, Mode: group.Mode, ModelScores: append([]modelScore(nil), plan.Scores...)})
		stateMu.Unlock()
	}
	return plan
}

// maxQuotaPaceDoublings caps the quota term: a window resetting within minutes would otherwise
// outweigh any quality gap.
const maxQuotaPaceDoublings = 4

// applyQuotaPace shifts each eligible model's score by quota_pace_weight points per doubling of its
// quota pace against the geometric mean of the eligible models that report one, capped at
// maxQuotaPaceDoublings either way. Quota that resets soon with plenty left gains, quota that just
// reset loses: the same use-it-or-lose-it rule credential balancing applies between logins,
// applied between models. Models without a pace (no quota source, no reset time) keep their score.
func applyQuotaPace(cfg pluginConfig, scores []modelScore, now time.Time) error {
	known := make([]bool, len(scores))
	logSum, counted := 0.0, 0
	for i := range scores {
		if scores[i].Excluded != "" {
			continue
		}
		pace, ok, errPace := modelQuotaPace(cfg, scores[i].Model, now)
		if errPace != nil {
			return errPace
		}
		if !ok {
			continue
		}
		known[i] = true
		scores[i].QuotaPace = pace
		if pace > 0 {
			logSum += math.Log2(pace)
			counted++
		}
	}
	if counted < 2 {
		return nil
	}
	mean := logSum / float64(counted)
	for i := range scores {
		if !known[i] {
			continue
		}
		doublings := -float64(maxQuotaPaceDoublings)
		if scores[i].QuotaPace > 0 {
			doublings = math.Max(-maxQuotaPaceDoublings, math.Min(maxQuotaPaceDoublings, math.Log2(scores[i].QuotaPace)-mean))
		}
		scores[i].QuotaBonus = cfg.QuotaPaceWeight * doublings
		scores[i].Score += scores[i].QuotaBonus
	}
	return nil
}

func (p *groupRoutingPlan) updateProbabilities() {
	if !p.Ordered {
		setSelectionProbabilities(p.Scores, p.PrevModel, p.Sticky)
		return
	}
	for i := range p.Scores {
		if p.Scores[i].Excluded == "" {
			p.Scores[i].Probability = 1
			return
		}
		p.Scores[i].Probability = 0
	}
}

func setSelectionProbabilities(scores []modelScore, active string, sticky bool) {
	best := math.Inf(-1)
	for i := range scores {
		scores[i].Probability = 0
		if scores[i].Excluded == "" && scores[i].Score > best {
			best = scores[i].Score
		}
	}
	total := 0.0
	for i := range scores {
		if scores[i].Excluded != "" {
			continue
		}
		if sticky {
			if scores[i].Model == active {
				scores[i].Probability = 1
			}
		} else {
			scores[i].Probability = math.Exp((scores[i].Score - best) / modelScoreTemperature)
			total += scores[i].Probability
		}
	}
	if !sticky && total > 0 {
		for i := range scores {
			scores[i].Probability /= total
		}
	}
}

// Each unsuccessful attempt removes one candidate before recalculating the shortlist.
func (p *groupRoutingPlan) nextModel(draw float64) (string, bool) {
	if p.Err != nil {
		return "", false
	}
	cumulative := 0.0
	last := -1
	for i := range p.Scores {
		if p.Scores[i].Probability <= 0 {
			continue
		}
		last = i
		cumulative += p.Scores[i].Probability
		if draw < cumulative {
			last = i
			break
		}
	}
	if last < 0 {
		return "", false
	}
	p.SelectedScores = append([]modelScore(nil), p.Scores...)
	model := p.Scores[last].Model
	p.Scores[last].Excluded = "attempted"
	p.Sticky = false
	p.updateProbabilities()
	return model, true
}

// recordConversationFailure records how a model failed within a conversation
// so subsequent turns apply the right skip. Caller does not hold stateMu.
func recordConversationFailure(session, groupID, model, rawDetail string, payload []byte, now time.Time) {
	payloadBytes := len(payload)
	if summarizeAttemptReason(rawDetail) == "insufficient quota" {
		noteQuotaDenied(model, now)
	}
	if session == "" || groupID == "" || model == "" {
		return
	}
	kind := classifyAttemptFailure(rawDetail)
	stateMu.Lock()
	state := ensureConversationLocked(session, groupID, now)
	f, ok := state.Failures[model]
	if !ok || f == nil {
		f = &conversationFailure{}
		state.Failures[model] = f
	}
	if kind == "refusal" {
		hash := refusalPayloadHash(payload)
		switch {
		case f.FirstRefusalHash == "" || f.FirstRefusalHash != hash:
			f.FirstRefusalHash = hash
			f.FirstRefusalNotified = true
		default:
			f.FirstRefusalNotified = false
		}
	}
	f.Kind = kind
	f.Reason = summarizeAttemptReason(rawDetail)
	f.AtBytes = payloadBytes
	f.At = now
	savePersistedSessionsLocked()
	stateMu.Unlock()
	logRouting(modelGroup{ID: groupID}, session, "failure", model+" "+kind)
}

// suppressedRefusals returns the set of models whose latest refusal is a
// byte-identical repeat of an already-notified refusal. The flag is consumed:
// a third identical refusal stays suppressed via the hash, a changed payload
// re-notifies once.
func suppressedRefusals(session, groupID string, models []string) map[string]bool {
	out := make(map[string]bool)
	if session == "" || groupID == "" {
		return out
	}
	stateMu.Lock()
	defer stateMu.Unlock()
	state, ok := groupStates[session+"\x00"+groupID]
	if !ok || state == nil {
		return out
	}
	for _, model := range models {
		f, ok := state.Failures[model]
		if !ok || f == nil {
			continue
		}
		if f.Kind == "refusal" && f.FirstRefusalHash != "" && !f.FirstRefusalNotified {
			f.FirstRefusalNotified = true
			out[model] = true
		}
	}
	return out
}

// recordServed records the model that served a group request and returns the
// model that served the previous turn in this conversation ("" if none).
func recordServed(cfg pluginConfig, session, groupID, served, prevFromLookup string, payload []byte, now time.Time) string {
	if session == "" {
		return prevFromLookup
	}
	stateMu.Lock()
	state := ensureConversationLocked(session, groupID, now)
	prev := prevFromLookup
	if prev == "" {
		prev = state.Current
	}
	if state.Current != served || state.BoundAt.IsZero() {
		state.BoundAt = now
	}
	state.Current = served
	state.LastSeen = now
	state.Turns++
	if len(payload) > 0 {
		state.LastPayloadBytes = len(payload)
		state.LastMessageCount = payloadMessageCount(payload)
	}
	delete(state.Failures, served)
	savePersistedSessionsLocked()
	stateMu.Unlock()
	return prev
}

// A mid-stream refusal is already visible to the client; the continuation selects a fresh eligible model.
func advanceConversationOnRefusal(session string, group modelGroup, failedModel string, now time.Time) {
	if session == "" {
		return
	}
	stateMu.Lock()
	state := ensureConversationLocked(session, group.ID, now)
	state.Failures[failedModel] = &conversationFailure{Kind: "refusal", Reason: "refusal: stream", AtBytes: state.LastPayloadBytes, At: now}
	state.LastSeen = now
	savePersistedSessionsLocked()
	logRoutingLocked(group, session, "stream-refusal", failedModel+" refused; continuation reselects")
	stateMu.Unlock()
}

// observeConversationUsage updates cache telemetry from a streamed chunk.
func observeConversationUsage(session, groupID string, chunk []byte) {
	if session == "" || groupID == "" || len(chunk) == 0 {
		return
	}
	if !bytes.Contains(chunk, []byte(`"usage"`)) {
		return
	}
	trimmed := bytes.TrimSpace(chunk)
	var inTok, crTok, ccTok int
	found := false
	if len(trimmed) > 0 && trimmed[0] == '{' {
		inTok, crTok, ccTok, found = extractUsageFromJSON(trimmed)
	} else {
		for _, line := range bytes.Split(chunk, []byte("\n")) {
			line = bytes.TrimSpace(line)
			if !bytes.HasPrefix(line, []byte("data:")) {
				continue
			}
			data := bytes.TrimSpace(bytes.TrimPrefix(line, []byte("data:")))
			if len(data) == 0 || data[0] != '{' || !bytes.Contains(data, []byte(`"usage"`)) {
				continue
			}
			if in, cr, cc, ok := extractUsageFromJSON(data); ok {
				if in > 0 {
					inTok = in
				}
				if cr > 0 {
					crTok = cr
				}
				if cc > 0 {
					ccTok = cc
				}
				found = true
			}
		}
	}
	if !found {
		return
	}
	stateMu.Lock()
	if state, ok := groupStates[session+"\x00"+groupID]; ok && state != nil {
		if inTok > 0 || crTok > 0 {
			state.CacheWarm = crTok > 0 || ccTok > 0
		}
	}
	stateMu.Unlock()
}

// conversationKey extracts the conversation identity for a group executor
// request from host metadata, the request payload (Claude metadata.user_id or
// OpenAI/Codex session fields), or headers. A parent identity describes
// ancestry, not the transcript whose routing state may be reset.
func conversationKey(req executorRequest) string {
	key := sessionKey(req.Metadata)
	var body struct {
		SessionID      string `json:"session_id"`
		ConversationID string `json:"conversation_id"`
		PromptCacheKey string `json:"prompt_cache_key"`
		Metadata       struct {
			UserID     string `json:"user_id"`
			AgentID    string `json:"agent_id"`
			SubagentID string `json:"subagent_id"`
		} `json:"metadata"`
		Request struct {
			Metadata struct {
				UserID     string `json:"user_id"`
				AgentID    string `json:"agent_id"`
				SubagentID string `json:"subagent_id"`
			} `json:"metadata"`
		} `json:"request"`
	}
	var agentID string
	if len(req.Payload) > 0 {
		if err := json.Unmarshal(req.Payload, &body); err != nil {
			panic(fmt.Errorf("decode group session payload: %w", err))
		}
		userID := strings.TrimSpace(body.Metadata.UserID)
		if userID == "" {
			userID = strings.TrimSpace(body.Request.Metadata.UserID)
		}
		for _, candidate := range []string{body.Metadata.AgentID, body.Metadata.SubagentID, body.Request.Metadata.AgentID, body.Request.Metadata.SubagentID} {
			if trimmed := strings.TrimSpace(candidate); trimmed != "" {
				agentID = trimmed
				break
			}
		}
		if strings.HasPrefix(userID, "{") {
			var parsed struct {
				SessionID  string `json:"session_id"`
				AgentID    string `json:"agent_id"`
				SubagentID string `json:"subagent_id"`
			}
			if err := json.Unmarshal([]byte(userID), &parsed); err != nil {
				panic(fmt.Errorf("decode Claude session metadata: %w", err))
			}
			if sid := strings.TrimSpace(parsed.SessionID); sid != "" {
				key = "claude:" + sid
			}
			for _, candidate := range []string{parsed.AgentID, parsed.SubagentID} {
				if trimmed := strings.TrimSpace(candidate); trimmed != "" {
					agentID = trimmed
					break
				}
			}
		} else if idx := strings.LastIndex(userID, "_session_"); idx != -1 {
			if sid := strings.TrimSpace(userID[idx+len("_session_"):]); sid != "" {
				key = "claude:" + sid
			}
		}
		if key == "" {
			for _, candidate := range []string{body.SessionID, body.ConversationID, body.PromptCacheKey} {
				if trimmed := strings.TrimSpace(candidate); trimmed != "" {
					key = "session:" + trimmed
					break
				}
			}
		}
	}
	if key == "" {
		for _, header := range []string{"Session_id", "X-Session-Id", "Conversation_id", "X-Claude-Code-Session-Id"} {
			if val := strings.TrimSpace(http.Header(req.Headers).Get(header)); val != "" {
				key = "header:" + val
				break
			}
		}
	}
	if key == "" {
		return ""
	}
	if agentID != "" {
		key += "\x00agent:" + agentID
	}
	if isAuxiliaryRequest(req.Payload) {
		key += "\x00auxiliary"
	}
	return key
}

type groupRoutingPlan struct {
	Scores         []modelScore
	SelectedScores []modelScore
	Skipped        []groupAttempt
	PrevModel      string
	Compacted      bool
	Ordered        bool
	Sticky         bool
	Err            error
}

func payloadHasImage(payload []byte) bool {
	return bytes.Contains(payload, []byte(`"type":"image"`)) ||
		bytes.Contains(payload, []byte(`"type": "image"`)) ||
		bytes.Contains(payload, []byte(`"image_url"`))
}

func classifyAttemptFailure(rawDetail string) string {
	summary := summarizeAttemptReason(rawDetail)
	switch summary {
	case "no tools":
		return "no_tools"
	case "not found":
		return "not_found"
	case "no vision":
		return "no_vision"
	case "context too long":
		return "context_too_long"
	case "refusal":
		return "refusal"
	}
	if strings.HasPrefix(summary, "refusal:") {
		return "refusal"
	}
	return "transient"
}

// codingHarnessUA matches interactive coding harnesses (Claude Code CLI, IDE, and claudio entrypoints,
// OpenCode, Codex) whose users read Safeguard Killer's notices in the chat. Other clients, such
// as custom harnesses built on the Claude Agent SDK ("sdk-py", "sdk-ts"), get no notices in the
// model's reply, and a real error when every model in a group fails, so they can handle it
// themselves.
var codingHarnessUA = regexp.MustCompile(`^(claude-cli/\S+ \(external, (cli|claude-vscode|claude-jetbrains|claudio)[,)]|opencode/|codex)`)

func isCodingHarness(headers http.Header) bool {
	return codingHarnessUA.MatchString(headers.Get("User-Agent"))
}

// isAuxiliaryRequest reports whether the request is a background helper call (such as Claude Code's
// away_summary recap, prompt_suggestion, session rename, agent_summary, the agent-state
// notification classifier, or the WebFetch page summarizer) where injecting a
// human-facing router banner would corrupt the caller's parsed output.
func isAuxiliaryRequest(payload []byte) bool {
	for _, marker := range []string{
		"The user stepped away and is coming back. Recap in under",
		"Reply with ONLY the suggestion, no quotes or explanation.",
		`Return JSON with a "name" field.`,
		"most recent action in 3-5 words using present tense (-ing).",
		"Never consult the advisor tool.",
		"Your task is to create a detailed summary of the conversation",
		"Read the tail of what the agent just said and decide which of four states it's in",
		"Provide a concise response based only on the content above. In your response:",
		"Provide a concise response based on the content above. Include relevant details, code examples, and documentation excerpts as needed.",
	} {
		if bytes.Contains(payload, []byte(marker)) {
			return true
		}
	}
	return false
}
func extractUsageFromJSON(raw []byte) (inputTok, cacheReadTok, cacheCreateTok int, found bool) {
	var env struct {
		Usage *struct {
			InputTokens              int `json:"input_tokens"`
			PromptTokens             int `json:"prompt_tokens"`
			CacheReadInputTokens     int `json:"cache_read_input_tokens"`
			CacheCreationInputTokens int `json:"cache_creation_input_tokens"`
			PromptTokensDetails      *struct {
				CachedTokens int `json:"cached_tokens"`
			} `json:"prompt_tokens_details"`
			InputTokensDetails *struct {
				CachedTokens int `json:"cached_tokens"`
			} `json:"input_tokens_details"`
		} `json:"usage"`
		Message *struct {
			Usage *struct {
				InputTokens              int `json:"input_tokens"`
				CacheReadInputTokens     int `json:"cache_read_input_tokens"`
				CacheCreationInputTokens int `json:"cache_creation_input_tokens"`
			} `json:"usage"`
		} `json:"message"`
		Response *struct {
			Usage *struct {
				InputTokens        int `json:"input_tokens"`
				InputTokensDetails *struct {
					CachedTokens int `json:"cached_tokens"`
				} `json:"input_tokens_details"`
			} `json:"usage"`
		} `json:"response"`
	}
	if json.Unmarshal(raw, &env) != nil {
		return 0, 0, 0, false
	}
	if u := env.Usage; u != nil {
		in := u.InputTokens
		if in == 0 {
			in = u.PromptTokens
		}
		cr := u.CacheReadInputTokens
		if cr == 0 && u.PromptTokensDetails != nil {
			cr = u.PromptTokensDetails.CachedTokens
		}
		if cr == 0 && u.InputTokensDetails != nil {
			cr = u.InputTokensDetails.CachedTokens
		}
		if in > 0 || cr > 0 || u.CacheCreationInputTokens > 0 {
			return in, cr, u.CacheCreationInputTokens, true
		}
	}
	if env.Message != nil && env.Message.Usage != nil {
		u := env.Message.Usage
		if u.InputTokens > 0 || u.CacheReadInputTokens > 0 || u.CacheCreationInputTokens > 0 {
			return u.InputTokens, u.CacheReadInputTokens, u.CacheCreationInputTokens, true
		}
	}
	if env.Response != nil && env.Response.Usage != nil {
		u := env.Response.Usage
		cr := 0
		if u.InputTokensDetails != nil {
			cr = u.InputTokensDetails.CachedTokens
		}
		if u.InputTokens > 0 || cr > 0 {
			return u.InputTokens, cr, 0, true
		}
	}
	return 0, 0, 0, false
}

// conversationBindingView projects a conversationState for the sessionBinding
// consumers (UI, persistence migration).
func conversationBindingView(s *conversationState) sessionBinding {
	if s == nil {
		return sessionBinding{}
	}
	view := sessionBinding{
		Session:          s.Key,
		AuthID:           s.Current,
		Provider:         groupProvider,
		LastSeen:         s.LastSeen,
		BoundAt:          s.BoundAt,
		Turns:            s.Turns,
		LastPayloadBytes: s.LastPayloadBytes,
		LastMessageCount: s.LastMessageCount,
		CacheWarm:        s.CacheWarm,
		ModelStates:      make(map[string]*modelSessionState, len(s.Failures)),
	}
	for model, f := range s.Failures {
		if f != nil {
			view.ModelStates[model] = &modelSessionState{
				FailureKind:   f.Kind,
				Reason:        f.Reason,
				FailedAtBytes: f.AtBytes,
				FailedAt:      f.At,
			}
		}
	}
	return view
}

// trailEntry is one persisted routing event for a conversation.
type trailEntry struct {
	Time        time.Time      `json:"time"`
	Version     string         `json:"version"`
	Mode        string         `json:"mode,omitempty"`
	ModelScores []modelScore   `json:"model_scores,omitempty"`
	Attempts    []groupAttempt `json:"attempts,omitempty"`
	Event       string         `json:"event"`
	Model       string         `json:"model"`
	Reason      string         `json:"reason"`
}

// buildConversationTrail returns the full decision trail for one conversation
// key (as recorded in the decision ring buffer), newest first. Key is the
// conversation key (optionally group-qualified with \x00groupID); the empty
// key returns every decision.
func buildConversationTrail(key string) []trailEntry {
	stateMu.Lock()
	defer stateMu.Unlock()
	out := make([]trailEntry, 0, len(decisions))
	for i := len(decisions) - 1; i >= 0; i-- {
		d := decisions[i]
		if key != "" && d.Session != key && !strings.HasPrefix(d.Session, key+"\x00") {
			continue
		}
		out = append(out, trailEntry{Time: d.Time, Version: d.Version, Event: d.AuthID, Model: d.Model, Reason: d.Reason, Mode: d.Mode, ModelScores: d.ModelScores, Attempts: d.Attempts})
	}
	return out
}

// drainConversationState removes one conversation's routing state without
// restarting the proxy. An empty groupID drains every group for the key.
func drainConversationState(key, groupID string) {
	stateMu.Lock()
	defer stateMu.Unlock()
	if key == "" {
		return
	}
	if groupID != "" {
		delete(groupStates, key+"\x00"+groupID)
	} else {
		prefix := key + "\x00"
		for full := range groupStates {
			if strings.HasPrefix(full, prefix) {
				delete(groupStates, full)
			}
		}
	}
	savePersistedSessionsLocked()
}

// routingMetrics aggregates routing decisions for the UI chart row.
type routingMetrics struct {
	RefusalsByModelAndCategory map[string]int `json:"refusals_by_model_category"`
	FallbackRate               float64        `json:"fallback_rate"`
	CompactionResets           int            `json:"compaction_resets"`
	SuppressedNotices          int            `json:"suppressed_notices"`
	TurnsOnFallback            int            `json:"turns_on_fallback"`
}

// computeRoutingMetrics aggregates live failures and retained routing decisions.
func computeRoutingMetrics() routingMetrics {
	stateMu.Lock()
	defer stateMu.Unlock()
	m := routingMetrics{RefusalsByModelAndCategory: make(map[string]int)}
	for _, state := range groupStates {
		for model, f := range state.Failures {
			if f == nil {
				continue
			}
			if f.Kind == "refusal" {
				category := f.Reason
				if category == "" {
					category = "refusal"
				}
				m.RefusalsByModelAndCategory[fmt.Sprintf("%s (%s)", model, category)]++
			}
		}
	}
	served, failed := 0, 0
	for _, d := range decisions {
		switch d.Kind {
		case "route":
			switch d.AuthID {
			case "compaction":
				m.CompactionResets++
			case "failure":
				failed++
			}
		case "group":
			if d.AuthID != "" {
				served++
				for _, attempt := range d.Attempts {
					if strings.HasPrefix(attempt.Result, "failed:") {
						m.TurnsOnFallback++
						break
					}
				}
			}
		}
	}
	if total := served + failed; total > 0 {
		m.FallbackRate = float64(failed) / float64(total)
	}
	return m
}

// refusalPayloadHash returns a stable digest of the request payload, used to
// detect a byte-identical repeat refusal.
func refusalPayloadHash(payload []byte) string {
	if len(payload) == 0 {
		return ""
	}
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:])
}
