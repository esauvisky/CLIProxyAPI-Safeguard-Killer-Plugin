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

// executeGroup tries the next eligible model only after an unsuccessful attempt.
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
	retried := make(map[string]bool)

	if plan.Err != nil {
		return nil, plan.Err
	}
	for model, available := plan.nextModel(groupRandFloat64()); available; model, available = plan.nextModel(groupRandFloat64()) {
		body, errBody := attemptBody(sanitizedPayload, model, cfg, "")
		if errBody != nil {
			return nil, errBody
		}
		attemptStart := time.Now()
		rawResp, errCall := hostCall(methodHostModelExecute, hostModelRequest{
			EntryProtocol: req.SourceFormat, ExitProtocol: req.Format, Model: model, Body: body,
			Headers: sanitizedHeaders, Query: req.Query, Alt: req.Alt, HostCallbackID: req.HostCallbackID,
		})
		if errCall != nil {
			attempts = append(attempts, groupAttempt{Model: model, Result: "failed: " + errCall.Error(), Duration: time.Since(attemptStart)})
			recordConversationFailure(session, group.ID, model, errCall.Error(), req.Payload, time.Now())
			lastErr = errCall
			continue
		}
		var resp hostModelResponse
		if errDecode := json.Unmarshal(rawResp, &resp); errDecode != nil {
			return nil, fmt.Errorf("decode host.model.execute response: %w", errDecode)
		}
		if cfg.Features.FallbackOnRefusal {
			if errRefusal, salvaged := checkNonStreamResponse(resp.Body); errRefusal != nil {
				attempts = append(attempts, groupAttempt{Model: model, Result: "failed: " + errRefusal.Error(), Duration: time.Since(attemptStart), Salvaged: salvaged})
				if !retried[model] && salvaged != "" {
					// One retry on the same model with its salvaged draft appended: the model often
					// refused only the latest turn, and a continuation costs less than a full resend.
					retried[model] = true
					body, errBody = attemptBody(sanitizedPayload, model, cfg, salvaged)
					if errBody != nil {
						return nil, errBody
					}
					rawResp, errCall = hostCall(methodHostModelExecute, hostModelRequest{
						EntryProtocol: req.SourceFormat, ExitProtocol: req.Format, Model: model, Body: body,
						Headers: sanitizedHeaders, Query: req.Query, Alt: req.Alt, HostCallbackID: req.HostCallbackID,
					})
					if errCall != nil {
						attempts = append(attempts, groupAttempt{Model: model, Result: "failed: " + errCall.Error(), Duration: time.Since(attemptStart)})
						recordConversationFailure(session, group.ID, model, errCall.Error(), req.Payload, time.Now())
						lastErr = errCall
						continue
					}
					if errDecode := json.Unmarshal(rawResp, &resp); errDecode != nil {
						return nil, fmt.Errorf("decode host.model.execute response: %w", errDecode)
					}
					if errRetry, salvagedRetry := checkNonStreamResponse(resp.Body); errRetry != nil {
						attempts = append(attempts, groupAttempt{Model: model, Result: "failed: " + errRetry.Error(), Duration: time.Since(attemptStart), Salvaged: salvagedRetry})
						recordConversationFailure(session, group.ID, model, errRetry.Error(), req.Payload, time.Now())
						lastErr = errRetry
						continue
					}
				} else {
					recordConversationFailure(session, group.ID, model, errRefusal.Error(), req.Payload, time.Now())
					lastErr = errRefusal
					continue
				}
			}
		}
		attempts = append(attempts, groupAttempt{Model: model, Result: "served", Duration: time.Since(attemptStart)})
		bodyOut := salvageFencedToolCallsNonStream(resp.Body, effectiveFormat(req.Format, req.SourceFormat))
		recordGroupDecision(group, session, attempts, model, plan.SelectedScores)
		prevModel := recordServed(cfg, session, group.ID, model, prevLookupModel, req.Payload, time.Now())
		observeConversationUsage(session, group.ID, bodyOut)
		if !aux && isCodingHarness(req.Headers) {
			// Without a session identity every turn looks new, so only identified conversations announce a start.
			started := session != "" && prevModel == ""
			notice := buildGroupNotice(cfg, group, attempts, model, prevModel, started, suppressedRefusals(session, group.ID, failedModels(attempts)), plan.SelectedScores) + salvageNotice(attempts)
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
	aux := isAuxiliaryRequest(req.Payload)
	sanitizedPayload, sanitizedHeaders, _, hadSafeguards, errSanitize := sanitizeRequest(req.Payload, req.Headers, cfg)
	if errSanitize != nil {
		return nil, errSanitize
	}
	stampSafeguards := cfg.Features.BypassAutoModeClassifier && hadSafeguards
	plan := planConversation(cfg, session, group, req.Payload, now)
	attempts := plan.Skipped
	prevLookupModel := plan.PrevModel
	var lastErr error
	retried := make(map[string]bool)

	if plan.Err != nil {
		return nil, plan.Err
	}
	for model, available := plan.nextModel(groupRandFloat64()); available; model, available = plan.nextModel(groupRandFloat64()) {
		body, errBody := attemptBody(sanitizedPayload, model, cfg, "")
		if errBody != nil {
			return nil, errBody
		}
		attemptStart := time.Now()
		rawResp, errCall := hostCall(methodHostModelStream, hostModelRequest{
			EntryProtocol: req.SourceFormat, ExitProtocol: req.Format, Model: model, Stream: true, Body: body,
			Headers: sanitizedHeaders, Query: req.Query, Alt: req.Alt, HostCallbackID: req.HostCallbackID,
		})
		if errCall != nil {
			attempts = append(attempts, groupAttempt{Model: model, Result: "failed: " + errCall.Error(), Duration: time.Since(attemptStart)})
			recordConversationFailure(session, group.ID, model, errCall.Error(), req.Payload, time.Now())
			lastErr = errCall
			continue
		}
		var resp hostModelStreamResponse
		if errDecode := json.Unmarshal(rawResp, &resp); errDecode != nil {
			return nil, fmt.Errorf("decode host.model.execute_stream response: %w", errDecode)
		}
		prefetched, done, salvaged, errPrefetch := prefetchStream(resp.StreamID, req.HostCallbackID, cfg.Features.FallbackOnRefusal, cfg.StreamPrefetchBytes)
		if errPrefetch != nil {
			attempts = append(attempts, groupAttempt{Model: model, Result: "failed: " + errPrefetch.Error(), Duration: time.Since(attemptStart), Salvaged: salvaged})
			if !retried[model] && salvaged != "" {
				retried[model] = true
				body, errBody = attemptBody(sanitizedPayload, model, cfg, salvaged)
				if errBody != nil {
					return nil, errBody
				}
				rawResp, errCall = hostCall(methodHostModelStream, hostModelRequest{
					EntryProtocol: req.SourceFormat, ExitProtocol: req.Format, Model: model, Stream: true, Body: body,
					Headers: sanitizedHeaders, Query: req.Query, Alt: req.Alt, HostCallbackID: req.HostCallbackID,
				})
				if errCall != nil {
					attempts = append(attempts, groupAttempt{Model: model, Result: "failed: " + errCall.Error(), Duration: time.Since(attemptStart)})
					recordConversationFailure(session, group.ID, model, errCall.Error(), req.Payload, time.Now())
					lastErr = errCall
					continue
				}
				var respRetry hostModelStreamResponse
				if errDecode := json.Unmarshal(rawResp, &respRetry); errDecode != nil {
					return nil, fmt.Errorf("decode host.model.execute_stream response: %w", errDecode)
				}
				prefetched, done, _, errPrefetch = prefetchStream(respRetry.StreamID, req.HostCallbackID, cfg.Features.FallbackOnRefusal, cfg.StreamPrefetchBytes)
				if errPrefetch != nil {
					attempts = append(attempts, groupAttempt{Model: model, Result: "failed: " + errPrefetch.Error(), Duration: time.Since(attemptStart)})
					recordConversationFailure(session, group.ID, model, errPrefetch.Error(), req.Payload, time.Now())
					lastErr = errPrefetch
					continue
				}
				resp = respRetry
			} else {
				recordConversationFailure(session, group.ID, model, errPrefetch.Error(), req.Payload, time.Now())
				lastErr = errPrefetch
				continue
			}
		}
		attempts = append(attempts, groupAttempt{Model: model, Result: "served", Duration: time.Since(attemptStart)})
		recordGroupDecision(group, session, attempts, model, plan.SelectedScores)
		shiftIndices := false
		prevModel := recordServed(cfg, session, group.ID, model, prevLookupModel, req.Payload, time.Now())
		for _, ch := range prefetched {
			observeConversationUsage(session, group.ID, ch)
		}
		if !aux && isCodingHarness(req.Headers) {
			// Without a session identity every turn looks new, so only identified conversations announce a start.
			started := session != "" && prevModel == ""
			notice := buildGroupNotice(cfg, group, attempts, model, prevModel, started, suppressedRefusals(session, group.ID, failedModels(attempts)), plan.SelectedScores) + salvageNotice(attempts)
			prefetched, shiftIndices = injectStreamNotice(prefetched, effectiveFormat(req.Format, req.SourceFormat), notice)
		}
		go forwardStream(resp.StreamID, req.StreamID, req.HostCallbackID, prefetched, done, shiftIndices, stampSafeguards, cfg.Features.FallbackOnRefusal, session, group, model)
		return okEnvelope(executorStreamOpenResponse{Headers: cleanResponseHeaders(resp.Headers)})
	}
	recordGroupDecision(group, session, attempts, "", plan.Scores)
	if !aux && cfg.Features.ClientFallbackNotices && isCodingHarness(req.Headers) && len(attempts) > 0 {
		notice := buildGroupExhaustedNotice(cfg, group, attempts)
		go emitExhaustedNoticeStream(req.StreamID, req.HostCallbackID, effectiveFormat(req.Format, req.SourceFormat), group.ID, notice)
		return okEnvelope(executorStreamOpenResponse{Headers: http.Header{"Content-Type": []string{"text/event-stream; charset=utf-8"}}})
	}
	return nil, groupFailure(group, attempts, lastErr)
}

// forwardStream flushes prefetched chunks and copies the remainder of the target model's stream.
func forwardStream(source, target, callbackID string, prefetched [][]byte, sourceDone, shiftIndices, stampSafeguards, checkRefusal bool, session string, group modelGroup, model string) {
	seenToolIDs := make(map[string]bool)
	for _, payload := range prefetched {
		payload = processStreamSafeguardChunk(payload, seenToolIDs, stampSafeguards)
		if _, errEmit := hostCall(methodHostStreamEmit, hostStreamEmit{StreamID: target, Payload: payload, HostCallbackID: callbackID}); errEmit != nil {
			if !sourceDone {
				_, _ = hostCall(methodHostModelStreamClose, hostStreamRef{StreamID: source, HostCallbackID: callbackID})
			}
			return
		}
	}
	if sourceDone {
		closeStream(target, callbackID, "")
		return
	}
	for {
		rawRead, errRead := hostCall(methodHostModelStreamRead, hostStreamRef{StreamID: source, HostCallbackID: callbackID})
		if errRead != nil {
			closeStream(target, callbackID, errRead.Error())
			return
		}
		var chunk hostStreamReadResponse
		if errDecode := json.Unmarshal(rawRead, &chunk); errDecode != nil {
			closeStream(target, callbackID, "decode host.model.stream_read response: "+errDecode.Error())
			return
		}
		if len(chunk.Payload) > 0 {
			observeConversationUsage(session, group.ID, chunk.Payload)
			if checkRefusal {
				if refusal := streamChunkRefusal(chunk.Payload); refusal != "" {
					advanceConversationOnRefusal(session, group, model, time.Now())
				}
			}
			payload := chunk.Payload
			if shiftIndices {
				payload, _ = shiftClaudeStreamChunk(payload, false, "")
			}
			payload = processStreamSafeguardChunk(payload, seenToolIDs, stampSafeguards)
			if _, errEmit := hostCall(methodHostStreamEmit, hostStreamEmit{StreamID: target, Payload: payload, HostCallbackID: callbackID}); errEmit != nil {
				// The client stream is gone; release the target stream. Its close result has no reader.
				_, _ = hostCall(methodHostModelStreamClose, hostStreamRef{StreamID: source, HostCallbackID: callbackID})
				return
			}
		}
		if chunk.Error != "" || chunk.Done {
			closeStream(target, callbackID, chunk.Error)
			return
		}
	}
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
// attemptBody builds one attempt's request. continuation carries the salvaged partial output of a
// refused attempt on the same model, so the retry continues from that draft instead of re-answering.
func attemptBody(payload []byte, model string, cfg pluginConfig, continuation string) ([]byte, error) {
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
	if continuation != "" {
		continued, errContinue := appendContinuation(body, continuation)
		if errContinue != nil {
			return nil, errContinue
		}
		adapted = adapted || continued
	}
	if !changed && !stripped && !adapted {
		return payload, nil
	}
	return marshalNoEscape(body)
}

// appendContinuation adds a user message carrying the salvaged partial output and a continue
// instruction, so the retried model resumes from its own draft instead of the full transcript.
func appendContinuation(body map[string]json.RawMessage, continuation string) (bool, error) {
	rawMessages, ok := body["messages"]
	if !ok {
		return false, nil
	}
	var messages []json.RawMessage
	if json.Unmarshal(rawMessages, &messages) != nil {
		return false, nil
	}
	content, errContent := marshalNoEscape(continuationInstruction + "\n\n" + continuation)
	if errContent != nil {
		return false, errContent
	}
	message, errMessage := marshalNoEscape(map[string]json.RawMessage{
		"role":    json.RawMessage(`"user"`),
		"content": content,
	})
	if errMessage != nil {
		return false, errMessage
	}
	messages = append(messages, message)
	encoded, errEncode := marshalNoEscape(messages)
	if errEncode != nil {
		return false, errEncode
	}
	body["messages"] = encoded
	return true, nil
}

// salvageNotice shows the partial draft a refused model produced before it was cut off, so the
// client sees that work instead of losing it.
func salvageNotice(attempts []groupAttempt) string {
	var parts []string
	for _, attempt := range attempts {
		if strings.HasPrefix(attempt.Result, "failed: ") && attempt.Salvaged != "" {
			parts = append(parts, fmt.Sprintf("\n\n`%s` was cut off; partial draft:\n\n%s", attempt.Model, attempt.Salvaged))
		}
	}
	return strings.Join(parts, "")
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
	msg := strings.TrimSpace(errStatus.Message)
	for _, prefix := range []string{"host callback host.model.execute_stream: ", "host callback host.model.execute: "} {
		msg = strings.TrimSpace(strings.TrimPrefix(msg, prefix))
	}
	return &statusError{Code: errStatus.Code, Message: msg, HTTPStatus: errStatus.HTTPStatus}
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
	salvaged := ""
	var lastErr error

	retryStart := directRefusalRetryNow()
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if attempt > 0 && directRefusalRetryNow().Sub(retryStart) >= directRefusalRetryBudget {
			break
		}
		body, errBody := attemptBody(sanitizedPayload, model, cfg, salvaged)
		if errBody != nil {
			return nil, errBody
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
			if attemptSalvaged != "" {
				salvaged = attemptSalvaged
			}
			lastErr = errRefusal
			continue
		}
		attempts = append(attempts, groupAttempt{Model: model, Result: "served", Duration: time.Since(attemptStart)})
		payload := resp.Body
		if len(attempts) > 1 {
			recordDirectRetryDecision(model, session, attempts, model)
			if !aux && isCodingHarness(req.Headers) {
				ensureBenchmarksFresh()
				notice := buildDirectRetryNotice(cfg, model, attempts) + salvageNotice(attempts)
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
	salvaged := ""
	var lastErr error

	retryStart := directRefusalRetryNow()
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if attempt > 0 && directRefusalRetryNow().Sub(retryStart) >= directRefusalRetryBudget {
			break
		}
		body, errBody := attemptBody(sanitizedPayload, model, cfg, salvaged)
		if errBody != nil {
			return nil, errBody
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
		prefetched, done, attemptSalvaged, errPrefetch := prefetchStream(resp.StreamID, req.HostCallbackID, true, cfg.StreamPrefetchBytes)
		if errPrefetch != nil {
			if !isRetryableRefusalError(errPrefetch) {
				return nil, unwrapHostCallbackError(errPrefetch)
			}
			attempts = append(attempts, groupAttempt{Model: model, Result: "failed: " + errPrefetch.Error(), Duration: time.Since(attemptStart), Salvaged: attemptSalvaged})
			if attemptSalvaged != "" {
				salvaged = attemptSalvaged
			}
			lastErr = errPrefetch
			continue
		}
		attempts = append(attempts, groupAttempt{Model: model, Result: "served", Duration: time.Since(attemptStart)})
		shiftIndices := false
		if len(attempts) > 1 {
			recordDirectRetryDecision(model, session, attempts, model)
			if !aux && isCodingHarness(req.Headers) {
				ensureBenchmarksFresh()
				notice := buildDirectRetryNotice(cfg, model, attempts) + salvageNotice(attempts)
				prefetched, shiftIndices = injectStreamNotice(prefetched, effectiveFormat(req.Format, req.SourceFormat), notice)
			}
		}
		go forwardStream(resp.StreamID, req.StreamID, req.HostCallbackID, prefetched, done, shiftIndices, stampSafeguards, false, "", modelGroup{}, model)
		return okEnvelope(executorStreamOpenResponse{Headers: cleanResponseHeaders(resp.Headers)})
	}
	recordDirectRetryDecision(model, session, attempts, "")
	return nil, directRefusalFailure(model, attempts, lastErr)
}
