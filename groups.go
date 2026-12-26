package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	methodHostModelExecute     = "host.model.execute"
	methodHostModelStream      = "host.model.execute_stream"
	methodHostModelStreamRead  = "host.model.stream_read"
	methodHostModelStreamClose = "host.model.stream_close"
	methodHostStreamEmit       = "host.stream.emit"
	methodHostStreamClose      = "host.stream.close"
)

type modelInfo struct {
	ID          string `json:"ID"`
	Object      string `json:"Object"`
	OwnedBy     string `json:"OwnedBy"`
	DisplayName string `json:"DisplayName"`
}

type modelRegistrationResponse struct {
	Provider string      `json:"Provider"`
	Models   []modelInfo `json:"Models"`
}

type modelRouteRequest struct {
	SourceFormat   string         `json:"SourceFormat"`
	RequestedModel string         `json:"RequestedModel"`
	Stream         bool           `json:"Stream"`
	Headers        http.Header    `json:"Headers"`
	Body           []byte         `json:"Body"`
	Metadata       map[string]any `json:"Metadata"`
}

type modelRouteResponse struct {
	Handled    bool   `json:"Handled"`
	TargetKind string `json:"TargetKind,omitempty"`
	Reason     string `json:"Reason,omitempty"`
}

type executorRequest struct {
	Model          string         `json:"Model"`
	Format         string         `json:"Format"`
	Stream         bool           `json:"Stream"`
	Alt            string         `json:"Alt"`
	Headers        http.Header    `json:"Headers"`
	Query          url.Values     `json:"Query"`
	SourceFormat   string         `json:"SourceFormat"`
	Payload        []byte         `json:"Payload"`
	Metadata       map[string]any `json:"Metadata"`
	StreamID       string         `json:"stream_id"`
	HostCallbackID string         `json:"host_callback_id"`
}

type executorResponse struct {
	Payload []byte      `json:"Payload"`
	Headers http.Header `json:"Headers,omitempty"`
}

type executorStreamOpenResponse struct {
	Headers http.Header `json:"headers"`
}

type hostModelRequest struct {
	EntryProtocol  string      `json:"entry_protocol"`
	ExitProtocol   string      `json:"exit_protocol"`
	Model          string      `json:"model"`
	Stream         bool        `json:"stream"`
	Body           []byte      `json:"body"`
	Headers        http.Header `json:"headers"`
	Query          url.Values  `json:"query"`
	Alt            string      `json:"alt"`
	HostCallbackID string      `json:"host_callback_id,omitempty"`
}

type hostModelResponse struct {
	StatusCode int         `json:"status_code"`
	Headers    http.Header `json:"headers"`
	Body       []byte      `json:"body"`
}

type hostModelStreamResponse struct {
	StatusCode int         `json:"status_code"`
	Headers    http.Header `json:"headers"`
	StreamID   string      `json:"stream_id"`
}

type hostStreamRef struct {
	StreamID       string `json:"stream_id"`
	HostCallbackID string `json:"host_callback_id,omitempty"`
}

type hostStreamReadResponse struct {
	Payload []byte `json:"payload"`
	Error   string `json:"error"`
	Done    bool   `json:"done"`
}

type hostStreamEmit struct {
	StreamID       string `json:"stream_id"`
	Payload        []byte `json:"payload,omitempty"`
	Error          string `json:"error,omitempty"`
	HostCallbackID string `json:"host_callback_id,omitempty"`
}

// groupRandFloat64 is the random draw source for weighted model selection; unit tests replace it for deterministic order.
var groupRandFloat64 = rand.Float64

// groupAttempt is one target model tried (or skipped) for a group request.
type groupAttempt struct {
	Model    string        `json:"model"`
	Result   string        `json:"result"`
	Duration time.Duration `json:"duration,omitempty"`
	Salvaged string        `json:"salvaged,omitempty"`
}

func groupModelRegistration(cfg pluginConfig) modelRegistrationResponse {
	models := make([]modelInfo, 0, len(cfg.Groups))
	for _, group := range cfg.Groups {
		models = append(models, modelInfo{ID: group.ID, Object: "model", OwnedBy: groupProvider, DisplayName: group.Name})
	}
	return modelRegistrationResponse{Provider: groupProvider, Models: models}
}

// routeGroup sends requests for group codenames, Claude Code's hardcoded refusal-fallback model IDs,
// and direct single-model chat requests (when fallback_on_refusal and refusal_retries > 0) to this
// plugin's executor.
func routeGroup(raw []byte, cfg pluginConfig) ([]byte, error) {
	var req modelRouteRequest
	if errUnmarshal := json.Unmarshal(raw, &req); errUnmarshal != nil {
		return nil, errUnmarshal
	}
	if _, ok := resolveTargetGroup(cfg, req.RequestedModel, ""); ok {
		return okEnvelope(modelRouteResponse{Handled: true, TargetKind: "self", Reason: "model group"})
	}
	if shouldRouteDirectModel(req, cfg) {
		return okEnvelope(modelRouteResponse{Handled: true, TargetKind: "self", Reason: "direct model refusal retry"})
	}
	return okEnvelope(modelRouteResponse{Handled: false})
}

func shouldRouteDirectModel(req modelRouteRequest, cfg pluginConfig) bool {
	if !cfg.Features.FallbackOnRefusal || cfg.RefusalRetries <= 0 {
		return false
	}
	if strings.TrimSpace(req.RequestedModel) == "" {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(req.SourceFormat)) {
	case "", "claude", "openai", "openai-response", "gemini":
	default:
		return false
	}
	if strings.EqualFold(req.Headers.Get("Upgrade"), "websocket") {
		return false
	}
	if path, ok := req.Metadata["request_path"].(string); ok {
		lowerPath := strings.ToLower(path)
		for _, skip := range []string{"count_tokens", "counttokens", "/compact", "/images/", "/embeddings", "/audio/", "/moderations", "/videos"} {
			if strings.Contains(lowerPath, skip) {
				return false
			}
		}
	}
	if len(req.Body) > 0 {
		if isAuxiliaryRequest(req.Body) {
			return false
		}
		if cfg.Features.BypassAutoModeClassifier && detectAutoModeClassifierKind(req.Body, req.Stream) != "" {
			return false
		}
	}
	return true
}

// resolveTargetGroup finds the configured group for a requested model ID, or maps Claude Code's
// hardcoded refusal-fallback model ("claude-opus-4-8") to the session's active group (or the
// first configured group, excluding claude-* models since Claude just refused).
func resolveTargetGroup(cfg pluginConfig, requestedModel, session string) (modelGroup, bool) {
	if group, ok := cfg.group(requestedModel); ok {
		return group, true
	}
	if !cfg.Features.FallbackOnRefusal || len(cfg.Groups) == 0 {
		return modelGroup{}, false
	}
	lower := strings.ToLower(strings.TrimSpace(requestedModel))
	if lower != "claude-opus-4-8" && lower != "claude-opus-4.8" {
		return modelGroup{}, false
	}
	picked := cfg.Groups[0]
	if session != "" {
		stateMu.Lock()
		for _, g := range cfg.Groups {
			if _, ok := groupStates[session+"\x00"+g.ID]; ok {
				picked = g
				break
			}
		}
		stateMu.Unlock()
	}
	nonClaude := make([]groupModel, 0, len(picked.Models))
	for _, m := range picked.Models {
		if !m.Disabled && !strings.HasPrefix(strings.ToLower(m.ID), "claude-") {
			nonClaude = append(nonClaude, m)
		}
	}
	if len(nonClaude) > 0 {
		picked.Models = nonClaude
	}
	return picked, true
}

const maxGroupAttempts = 3

func executeGroup(raw []byte, cfg pluginConfig) ([]byte, error) {
	var req executorRequest
	if errUnmarshal := json.Unmarshal(raw, &req); errUnmarshal != nil {
		return nil, errUnmarshal
	}
	session := conversationKey(req)
	group, ok := resolveTargetGroup(cfg, req.Model, session)
	if !ok {
		if cfg.Features.FallbackOnRefusal && cfg.RefusalRetries > 0 && strings.TrimSpace(req.Model) != "" {
			return executeDirectModel(req, session, cfg)
		}
		return nil, fmt.Errorf("model group %s is not configured", req.Model)
	}
	now := time.Now()
	aux := isAuxiliaryRequest(req.Payload)
	sanitizedPayload, sanitizedHeaders, _, _, errSanitize := sanitizeRequest(req.Payload, req.Headers, cfg)
	if errSanitize != nil {
		return nil, errSanitize
	}
	plan := planConversation(cfg, session, group, req.Payload, now)
	attempts := plan.Skipped
	prevLookupModel := plan.PrevModel
	var lastErr error

	if plan.Err != nil {
		return nil, plan.Err
	}
models:
	for model, available := plan.nextModel(groupRandFloat64()); available; model, available = plan.nextModel(groupRandFloat64()) {
		body, errBody := attemptBody(sanitizedPayload, model, cfg)
		if errBody != nil {
			return nil, errBody
		}
		var resp hostModelResponse
		var attemptStart time.Time
		for attempt := 1; ; attempt++ {
			attemptStart = time.Now()
			rawResp, errAttempt := hostCall(methodHostModelExecute, hostModelRequest{
				EntryProtocol: req.SourceFormat, ExitProtocol: req.Format, Model: model, Body: body,
				Headers: sanitizedHeaders, Query: req.Query, Alt: req.Alt, HostCallbackID: req.HostCallbackID,
			})
			var salvaged string
			if errAttempt == nil {
				resp = hostModelResponse{}
				if errDecode := json.Unmarshal(rawResp, &resp); errDecode != nil {
					return nil, fmt.Errorf("decode host.model.execute response: %w", errDecode)
				}
				if cfg.Features.FallbackOnRefusal {
					errAttempt, salvaged = checkNonStreamResponse(resp.Body)
				}
			}
			if errAttempt == nil {
				break
			}
			attempts = append(attempts, groupAttempt{Model: model, Result: "failed: " + errAttempt.Error(), Duration: time.Since(attemptStart), Salvaged: salvaged})
			if attempt < maxGroupAttempts && cfg.Features.FallbackOnRefusal && isRetryableRefusalError(errAttempt) {
				continue
			}
			recordConversationFailure(session, group.ID, model, errAttempt.Error(), req.Payload, time.Now())
			lastErr = errAttempt
			continue models
		}
		attempts = append(attempts, groupAttempt{Model: model, Result: "served", Duration: time.Since(attemptStart)})
		bodyOut := salvageFencedToolCallsNonStream(resp.Body, effectiveFormat(req.Format, req.SourceFormat))
		recordGroupDecision(group, session, attempts, model, plan.SelectedScores)
		prevModel := recordServed(cfg, session, group.ID, model, prevLookupModel, req.Payload, time.Now())
		observeConversationUsage(session, group.ID, bodyOut)
		if !aux && isCodingHarness(req.Headers) {
			// Without a session identity every turn looks new, so only identified conversations announce a start.
			started := session != "" && prevModel == ""
			notice := buildGroupNotice(cfg, group, attempts, model, prevModel, started, suppressedRefusals(session, group.ID, failedModels(attempts)), plan.SelectedScores)
			bodyOut = injectNonStreamNotice(resp.Body, effectiveFormat(req.Format, req.SourceFormat), notice)
		}
		return okEnvelope(executorResponse{Payload: bodyOut, Headers: cleanResponseHeaders(resp.Headers)})
	}
	recordGroupDecision(group, session, attempts, "", plan.Scores)
	if !aux && cfg.Features.ClientFallbackNotices && isCodingHarness(req.Headers) && hasRefusalAttempt(attempts) {
		notice := buildGroupExhaustedNotice(cfg, group, attempts)
		bodyOut := buildExhaustedNonStreamBody(effectiveFormat(req.Format, req.SourceFormat), group.ID, notice)
		return okEnvelope(executorResponse{Payload: bodyOut, Headers: http.Header{"Content-Type": []string{"application/json"}}})
	}
	return nil, groupFailure(group, attempts, lastErr)
}

// executeGroupStream prefetches one selected model at a time before committing output.
func executeGroupStream(raw []byte, cfg pluginConfig) ([]byte, error) {
	var req executorRequest
	if errUnmarshal := json.Unmarshal(raw, &req); errUnmarshal != nil {
		return nil, errUnmarshal
	}
	if req.StreamID == "" {
		return nil, fmt.Errorf("executor.execute_stream request has no stream_id")
	}
	session := conversationKey(req)
	group, ok := resolveTargetGroup(cfg, req.Model, session)
	if !ok {
		if cfg.Features.FallbackOnRefusal && cfg.RefusalRetries > 0 && strings.TrimSpace(req.Model) != "" {
			return executeDirectModelStream(req, session, cfg)
		}
		return nil, fmt.Errorf("model group %s is not configured", req.Model)
	}
	now := time.Now()
	out := &groupStream{req: req, format: effectiveFormat(req.Format, req.SourceFormat), ready: make(chan error)}
	go func() {
		err := out.run(cfg, group, session, now)
		if err != nil {
			if out.opened {
				closeStream(req.StreamID, req.HostCallbackID, err.Error())
			} else {
				out.ready <- err
			}
		}
	}()
	if err := <-out.ready; err != nil {
		return nil, err
	}
	return okEnvelope(executorStreamOpenResponse{Headers: out.headers})
}

// The host starts draining emitted chunks only after executeGroupStream returns headers.
type groupStream struct {
	req     executorRequest
	format  string
	ready   chan error
	headers http.Header
	opened  bool
	blocks  int
	sent    int
	notice  func() string
	emitErr error
	chatID  string
}

func (out *groupStream) open() {
	if !out.opened {
		out.opened = true
		out.ready <- nil
	}
}

func (out *groupStream) run(cfg pluginConfig, group modelGroup, session string, now time.Time) error {
	req := out.req
	notices := !isAuxiliaryRequest(req.Payload) && isCodingHarness(req.Headers)
	sanitizedPayload, sanitizedHeaders, _, hadSafeguards, errSanitize := sanitizeRequest(req.Payload, req.Headers, cfg)
	if errSanitize != nil {
		return errSanitize
	}
	stampSafeguards := cfg.Features.BypassAutoModeClassifier && hadSafeguards
	plan := planConversation(cfg, session, group, req.Payload, now)
	attempts := plan.Skipped
	var lastErr error

	if plan.Err != nil {
		return plan.Err
	}
models:
	for model, available := plan.nextModel(groupRandFloat64()); available; model, available = plan.nextModel(groupRandFloat64()) {
		body, errBody := attemptBody(sanitizedPayload, model, cfg)
		if errBody != nil {
			return errBody
		}
		var resp hostModelStreamResponse
		var prefetched [][]byte
		var done bool
		var attemptStart time.Time
		for attempt := 1; ; attempt++ {
			attemptStart = time.Now()
			rawResp, errAttempt := hostCall(methodHostModelStream, hostModelRequest{
				EntryProtocol: req.SourceFormat, ExitProtocol: req.Format, Model: model, Stream: true, Body: body,
				Headers: sanitizedHeaders, Query: req.Query, Alt: req.Alt, HostCallbackID: req.HostCallbackID,
			})
			var salvaged string
			if errAttempt == nil {
				resp = hostModelStreamResponse{}
				if errDecode := json.Unmarshal(rawResp, &resp); errDecode != nil {
					return fmt.Errorf("decode host.model.execute_stream response: %w", errDecode)
				}
				if !out.opened {
					out.headers = cleanResponseHeaders(resp.Headers)
				}
				out.sent = 0
				out.notice = func() string {
					if !notices {
						return ""
					}
					started := session != "" && plan.PrevModel == ""
					return buildGroupNotice(cfg, group, attempts, model, plan.PrevModel, started, suppressedRefusals(session, group.ID, failedModels(attempts)), plan.SelectedScores)
				}
				prefetched, done, salvaged, errAttempt = prefetchStream(resp.StreamID, req.HostCallbackID, cfg.Features.FallbackOnRefusal, 0, out)
				if out.emitErr != nil {
					return out.emitErr
				}
			}
			if errAttempt == nil {
				break
			}
			attempts = append(attempts, groupAttempt{Model: model, Result: "failed: " + errAttempt.Error(), Duration: time.Since(attemptStart), Salvaged: salvaged})
			if attempt < maxGroupAttempts && cfg.Features.FallbackOnRefusal && isRetryableRefusalError(errAttempt) {
				continue
			}
			recordConversationFailure(session, group.ID, model, errAttempt.Error(), req.Payload, time.Now())
			lastErr = errAttempt
			continue models
		}
		attempts = append(attempts, groupAttempt{Model: model, Result: "served", Duration: time.Since(attemptStart)})
		recordGroupDecision(group, session, attempts, model, plan.SelectedScores)
		shiftIndices := false
		recordServed(cfg, session, group.ID, model, plan.PrevModel, req.Payload, time.Now())
		for _, ch := range prefetched {
			observeConversationUsage(session, group.ID, ch)
		}
		if out.sent == 0 && notices {
			prefetched, shiftIndices = injectStreamNotice(prefetched, out.format, out.notice())
		}
		out.open()
		forwardStream(resp.StreamID, req.StreamID, req.HostCallbackID, prefetched, done, shiftIndices, stampSafeguards, cfg.Features.FallbackOnRefusal, session, group, model, out)
		return nil
	}
	recordGroupDecision(group, session, attempts, "", plan.Scores)
	if notices && cfg.Features.ClientFallbackNotices && len(attempts) > 0 {
		if !out.opened {
			out.headers = http.Header{"Content-Type": []string{"text/event-stream; charset=utf-8"}}
			out.open()
		}
		out.sent = 0
		emitExhaustedNoticeStream(out, group.ID, buildGroupExhaustedNotice(cfg, group, attempts))
		return nil
	}
	return groupFailure(group, attempts, lastErr)
}

// forwardStream flushes prefetched chunks and copies the remainder of the target model's stream.
func forwardStream(source, target, callbackID string, prefetched [][]byte, sourceDone, shiftIndices, stampSafeguards, checkRefusal bool, session string, group modelGroup, model string, out *groupStream) {
	seenToolIDs := make(map[string]bool)
	for len(prefetched) > 0 || !sourceDone {
		var chunk hostStreamReadResponse
		if len(prefetched) > 0 {
			chunk.Payload = prefetched[0]
			prefetched = prefetched[1:]
		} else {
			rawRead, errRead := hostCall(methodHostModelStreamRead, hostStreamRef{StreamID: source, HostCallbackID: callbackID})
			if errRead != nil {
				closeStream(target, callbackID, errRead.Error())
				return
			}
			if errDecode := json.Unmarshal(rawRead, &chunk); errDecode != nil {
				closeStream(target, callbackID, "decode host.model.stream_read response: "+errDecode.Error())
				return
			}
			sourceDone = chunk.Done
			observeConversationUsage(session, group.ID, chunk.Payload)
			if checkRefusal && streamChunkRefusal(chunk.Payload) != "" {
				advanceConversationOnRefusal(session, group, model, time.Now())
			}
			if shiftIndices {
				chunk.Payload, _ = shiftClaudeStreamChunk(chunk.Payload, false, "")
			}
		}
		// Direct streams have no group reply to splice into.
		if out != nil && len(chunk.Payload) > 0 {
			payload, err := out.tail(chunk.Payload)
			if err != nil {
				_, _ = hostCall(methodHostModelStreamClose, hostStreamRef{StreamID: source, HostCallbackID: callbackID})
				closeStream(target, callbackID, err.Error())
				return
			}
			chunk.Payload = payload
		}
		if len(chunk.Payload) > 0 {
			payload := processStreamSafeguardChunk(chunk.Payload, seenToolIDs, stampSafeguards)
			if _, errEmit := hostCall(methodHostStreamEmit, hostStreamEmit{StreamID: target, Payload: payload, HostCallbackID: callbackID}); errEmit != nil {
				if !sourceDone {
					_, _ = hostCall(methodHostModelStreamClose, hostStreamRef{StreamID: source, HostCallbackID: callbackID})
				}
				return
			}
		}
		if chunk.Error != "" {
			closeStream(target, callbackID, chunk.Error)
			return
		}
	}
	closeStream(target, callbackID, "")
}

func closeStream(target, callbackID, errText string) {
	// The host owns the client connection; a failed close has no other channel to report through.
	_, _ = hostCall(methodHostStreamClose, hostStreamEmit{StreamID: target, Error: errText, HostCallbackID: callbackID})
}

// quotaDenials remembers models whose upstream just returned insufficient_quota, so the next
// turns skip them instead of spending a request on an error that comes back in 0s.
var quotaDenials = map[string]time.Time{}

// noteQuotaDenied blocks model until the soonest applicable quota reset, or quotaDenialFallback
// when no window reports one. A later denial only extends the block.
func noteQuotaDenied(model string, now time.Time) {
	if model == "" {
		return
	}
	until := now.Add(quotaDenialFallback)
	minRemaining := currentConfig().MinRemaining
	if snapshot, errHost := hostState(now); errHost == nil {
		var soonest time.Time
		for _, auth := range snapshot.auths {
			if auth.Disabled || !containsString(snapshot.models[auth.ID], model) {
				continue
			}
			quota, ok := quotaFor(auth.ID)
			if !ok || quota.Error != "" {
				continue
			}
			for _, window := range quota.Windows {
				if len(window.Models) > 0 && !containsString(window.Models, model) {
					continue
				}
				remaining, resetAt := rolledWindow(window, now)
				if remaining >= minRemaining || !resetAt.After(now) {
					continue
				}
				if soonest.IsZero() || resetAt.Before(soonest) {
					soonest = resetAt
				}
			}
		}
		if !soonest.IsZero() {
			until = soonest
		}
	}
	quotaMu.Lock()
	if prev, ok := quotaDenials[model]; !ok || until.After(prev) {
		quotaDenials[model] = until
	}
	quotaMu.Unlock()
}

func quotaDenied(model string, now time.Time) bool {
	quotaMu.Lock()
	defer quotaMu.Unlock()
	until, ok := quotaDenials[model]
	if !ok {
		return false
	}
	if !now.Before(until) {
		delete(quotaDenials, model)
		return false
	}
	return true
}

// skipReason reports why a target model should not be tried: it recently returned
// insufficient_quota, or every credential serving it is below min_remaining. Credentials without
// quota data (API keys, unsupported providers) are assumed usable, so a model is only skipped on
// positive evidence.
func skipReason(cfg pluginConfig, model string, now time.Time) (string, error) {
	if quotaDenied(model, now) {
		return "insufficient quota", nil
	}
	if cfg.ManagementKey == "" {
		return "", nil
	}
	snapshot, errHost := hostState(now)
	if errHost != nil {
		return "", errHost
	}
	ensureQuotaFresh(cfg.ManagementKey, snapshot.auths)
	var excluded []string
	for _, auth := range snapshot.auths {
		if auth.Disabled || !containsString(snapshot.models[auth.ID], model) {
			continue
		}
		if auth.Unavailable && (auth.NextRetryAfter.IsZero() || now.Before(auth.NextRetryAfter)) {
			excluded = append(excluded, auth.ID+" unavailable")
			continue
		}
		entry := rankEntry{AuthID: auth.ID}
		rateCredential(&entry, model, cfg.MinRemaining, now)
		if entry.Excluded == "" {
			return "", nil
		}
		excluded = append(excluded, auth.ID+" ("+entry.Excluded+")")
	}
	if len(excluded) == 0 {
		return "not found: no enabled credential serves model", nil
	}
	return "no usable credentials: " + strings.Join(excluded, ", "), nil
}

// modelQuotaPace sums the pace (remaining / hours to reset of the bottleneck window, as credential
// balancing rates it) over the usable credentials that serve model. ok is false when no credential
// reports an applicable window with a reset time.
func modelQuotaPace(cfg pluginConfig, model string, now time.Time) (pace float64, ok bool, err error) {
	snapshot, errHost := hostState(now)
	if errHost != nil {
		return 0, false, errHost
	}
	for _, auth := range snapshot.auths {
		if auth.Disabled || !containsString(snapshot.models[auth.ID], model) {
			continue
		}
		if auth.Unavailable && (auth.NextRetryAfter.IsZero() || now.Before(auth.NextRetryAfter)) {
			continue
		}
		entry := rankEntry{AuthID: auth.ID}
		rateCredential(&entry, model, cfg.MinRemaining, now)
		if entry.Excluded != "" || entry.HoursToReset == 0 {
			continue
		}
		pace += entry.Rate
		ok = true
	}
	return pace, ok, nil
}

// attemptBody builds one attempt's request in a single decode/encode pass: the top-level model,
// redacted_thinking hidden from non-Claude targets, and the model-keyed prompt adaptations.
func attemptBody(payload []byte, model string, cfg pluginConfig) ([]byte, error) {
	var body map[string]json.RawMessage
	if errUnmarshal := json.Unmarshal(payload, &body); errUnmarshal != nil {
		return nil, fmt.Errorf("decode group request body: %w", errUnmarshal)
	}
	changed := false
	if _, ok := body["model"]; ok {
		body["model"], _ = marshalNoEscape(model)
		changed = true
	}
	stripped, errStrip := stripRedactedThinking(body, model)
	if errStrip != nil {
		return nil, errStrip
	}
	adapted, errAdapt := adaptPromptBody(body, model, cfg)
	if errAdapt != nil {
		return nil, errAdapt
	}
	if !changed && !stripped && !adapted {
		return payload, nil
	}
	return marshalNoEscape(body)
}

func groupFailure(group modelGroup, attempts []groupAttempt, lastErr error) error {
	parts := make([]string, 0, len(attempts))
	for _, attempt := range attempts {
		parts = append(parts, attempt.Model+": "+attempt.Result)
	}
	status := http.StatusServiceUnavailable
	var errStatus *statusError
	if errors.As(lastErr, &errStatus) && errStatus.HTTPStatus != 0 {
		status = errStatus.HTTPStatus
	}
	return &statusError{Code: "model_group_exhausted", Message: fmt.Sprintf("model group %s: every model failed (%s)", group.ID, strings.Join(parts, "; ")), HTTPStatus: status}
}

func recordGroupDecision(group modelGroup, session string, attempts []groupAttempt, served string, scores []modelScore) {
	reason := "every model failed"
	if served != "" {
		reason = "served by " + served
	}
	stateMu.Lock()
	recordDecision(decision{Time: time.Now(), Kind: "group", Model: group.ID, Session: session, AuthID: served, Reason: reason, Attempts: attempts, Version: pluginVersion, Mode: group.Mode, ModelScores: append([]modelScore(nil), scores...)})
	stateMu.Unlock()
}

// failedModels lists the models that failed (rather than served/skipped) in a turn.
func failedModels(attempts []groupAttempt) []string {
	var out []string
	for _, a := range attempts {
		if strings.HasPrefix(a.Result, "failed: ") {
			out = append(out, a.Model)
		}
	}
	return out
}

func isRetryableRefusalError(err error) bool {
	if err == nil {
		return false
	}
	raw := err.Error()
	return summarizeAttemptReason(raw) == "empty response" || classifyAttemptFailure(raw) == "refusal"
}

const directRefusalRetryBudget = 30 * time.Second

// directRefusalRetryNow is the clock source for direct refusal retry budgets; unit tests override it.
var directRefusalRetryNow = time.Now

func unwrapHostCallbackError(err error) error {
	var errStatus *statusError
	if !errors.As(err, &errStatus) {
		return err
	}
	return &statusError{Code: errStatus.Code, Message: stripHostCallbackPrefix(errStatus.Message), HTTPStatus: errStatus.HTTPStatus}
}

func directRefusalFailure(model string, attempts []groupAttempt, lastErr error) error {
	parts := make([]string, 0, len(attempts))
	for _, attempt := range attempts {
		parts = append(parts, attempt.Result)
	}
	status := http.StatusBadRequest
	var errStatus *statusError
	if errors.As(lastErr, &errStatus) && errStatus.HTTPStatus != 0 {
		status = errStatus.HTTPStatus
	}
	return &statusError{
		Code:       "refusal",
		Message:    fmt.Sprintf("model %s refused after %d attempts (%s)", model, len(attempts), strings.Join(parts, "; ")),
		HTTPStatus: status,
	}
}

func recordDirectRetryDecision(model, session string, attempts []groupAttempt, served string) {
	reason := fmt.Sprintf("refused after %d attempts", len(attempts))
	if served != "" {
		reason = fmt.Sprintf("served by %s on attempt %d", served, len(attempts))
	}
	stateMu.Lock()
	recordDecision(decision{Time: time.Now(), Kind: "retry", Model: model, Session: session, AuthID: served, Reason: reason, Attempts: attempts, Version: pluginVersion})
	stateMu.Unlock()
}

func executeDirectModel(req executorRequest, session string, cfg pluginConfig) ([]byte, error) {
	model := strings.TrimSpace(req.Model)
	aux := isAuxiliaryRequest(req.Payload)
	sanitizedPayload, sanitizedHeaders, _, _, errSanitize := sanitizeRequest(req.Payload, req.Headers, cfg)
	if errSanitize != nil {
		return nil, errSanitize
	}
	maxAttempts := 1 + cfg.RefusalRetries
	attempts := make([]groupAttempt, 0, maxAttempts)
	body, errBody := attemptBody(sanitizedPayload, model, cfg)
	if errBody != nil {
		return nil, errBody
	}
	var lastErr error

	retryStart := directRefusalRetryNow()
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if attempt > 0 && directRefusalRetryNow().Sub(retryStart) >= directRefusalRetryBudget {
			break
		}
		attemptStart := time.Now()
		rawResp, errCall := hostCall(methodHostModelExecute, hostModelRequest{
			EntryProtocol: req.SourceFormat, ExitProtocol: req.Format, Model: model, Body: body,
			Headers: sanitizedHeaders, Query: req.Query, Alt: req.Alt, HostCallbackID: req.HostCallbackID,
		})
		if errCall != nil {
			if !isRetryableRefusalError(errCall) {
				return nil, unwrapHostCallbackError(errCall)
			}
			attempts = append(attempts, groupAttempt{Model: model, Result: "failed: " + errCall.Error(), Duration: time.Since(attemptStart)})
			lastErr = errCall
			continue
		}
		var resp hostModelResponse
		if errDecode := json.Unmarshal(rawResp, &resp); errDecode != nil {
			return nil, fmt.Errorf("decode host.model.execute response: %w", errDecode)
		}
		errRefusal, attemptSalvaged := checkNonStreamResponse(resp.Body)
		if errRefusal != nil {
			if !isRetryableRefusalError(errRefusal) {
				return nil, unwrapHostCallbackError(errRefusal)
			}
			attempts = append(attempts, groupAttempt{Model: model, Result: "failed: " + errRefusal.Error(), Duration: time.Since(attemptStart), Salvaged: attemptSalvaged})
			lastErr = errRefusal
			continue
		}
		attempts = append(attempts, groupAttempt{Model: model, Result: "served", Duration: time.Since(attemptStart)})
		payload := resp.Body
		if len(attempts) > 1 {
			recordDirectRetryDecision(model, session, attempts, model)
			if !aux && isCodingHarness(req.Headers) {
				ensureBenchmarksFresh()
				notice := buildDirectRetryNotice(cfg, model, attempts)
				payload = injectNonStreamNotice(payload, effectiveFormat(req.Format, req.SourceFormat), notice)
			}
		}
		return okEnvelope(executorResponse{Payload: payload, Headers: cleanResponseHeaders(resp.Headers)})
	}
	recordDirectRetryDecision(model, session, attempts, "")
	return nil, directRefusalFailure(model, attempts, lastErr)
}

func executeDirectModelStream(req executorRequest, session string, cfg pluginConfig) ([]byte, error) {
	model := strings.TrimSpace(req.Model)
	aux := isAuxiliaryRequest(req.Payload)
	sanitizedPayload, sanitizedHeaders, _, hadSafeguards, errSanitize := sanitizeRequest(req.Payload, req.Headers, cfg)
	if errSanitize != nil {
		return nil, errSanitize
	}
	stampSafeguards := cfg.Features.BypassAutoModeClassifier && hadSafeguards
	maxAttempts := 1 + cfg.RefusalRetries
	attempts := make([]groupAttempt, 0, maxAttempts)
	body, errBody := attemptBody(sanitizedPayload, model, cfg)
	if errBody != nil {
		return nil, errBody
	}
	var lastErr error

	retryStart := directRefusalRetryNow()
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if attempt > 0 && directRefusalRetryNow().Sub(retryStart) >= directRefusalRetryBudget {
			break
		}
		attemptStart := time.Now()
		rawResp, errCall := hostCall(methodHostModelStream, hostModelRequest{
			EntryProtocol: req.SourceFormat, ExitProtocol: req.Format, Model: model, Stream: true, Body: body,
			Headers: sanitizedHeaders, Query: req.Query, Alt: req.Alt, HostCallbackID: req.HostCallbackID,
		})
		if errCall != nil {
			if !isRetryableRefusalError(errCall) {
				return nil, unwrapHostCallbackError(errCall)
			}
			attempts = append(attempts, groupAttempt{Model: model, Result: "failed: " + errCall.Error(), Duration: time.Since(attemptStart)})
			lastErr = errCall
			continue
		}
		var resp hostModelStreamResponse
		if errDecode := json.Unmarshal(rawResp, &resp); errDecode != nil {
			return nil, fmt.Errorf("decode host.model.execute_stream response: %w", errDecode)
		}
		prefetched, done, attemptSalvaged, errPrefetch := prefetchStream(resp.StreamID, req.HostCallbackID, true, cfg.StreamPrefetchBytes, nil)
		if errPrefetch != nil {
			if !isRetryableRefusalError(errPrefetch) {
				return nil, unwrapHostCallbackError(errPrefetch)
			}
			attempts = append(attempts, groupAttempt{Model: model, Result: "failed: " + errPrefetch.Error(), Duration: time.Since(attemptStart), Salvaged: attemptSalvaged})
			lastErr = errPrefetch
			continue
		}
		attempts = append(attempts, groupAttempt{Model: model, Result: "served", Duration: time.Since(attemptStart)})
		shiftIndices := false
		if len(attempts) > 1 {
			recordDirectRetryDecision(model, session, attempts, model)
			if !aux && isCodingHarness(req.Headers) {
				ensureBenchmarksFresh()
				notice := buildDirectRetryNotice(cfg, model, attempts)
				prefetched, shiftIndices = injectStreamNotice(prefetched, effectiveFormat(req.Format, req.SourceFormat), notice)
			}
		}
		go forwardStream(resp.StreamID, req.StreamID, req.HostCallbackID, prefetched, done, shiftIndices, stampSafeguards, false, "", modelGroup{}, model, nil)
		return okEnvelope(executorStreamOpenResponse{Headers: cleanResponseHeaders(resp.Headers)})
	}
	recordDirectRetryDecision(model, session, attempts, "")
	return nil, directRefusalFailure(model, attempts, lastErr)
}
