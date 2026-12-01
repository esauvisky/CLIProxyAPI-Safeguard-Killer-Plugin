package main

import (
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	defaultBenchmarkModelsURL = "https://artificialanalysis.ai/leaderboards/models"
	benchmarkUserAgent        = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
	benchmarkRefreshAge       = 6 * time.Hour
	benchmarkHTTPTimeout      = 25 * time.Second
	unscoredQualityRating     = 50.0
)

var benchmarkEffortLevels = []string{"minimal", "low", "medium", "high", "xhigh", "max"}

// modelBenchmark holds harness-independent Artificial Analysis scores for a model,
// plus per-effort-level primary scores when AA evaluates multiple effort settings.
type modelBenchmark struct {
	ModelName       string             `json:"model_name,omitempty"`
	CodingComposite float64            `json:"coding_composite,omitempty"`
	Intelligence    float64            `json:"intelligence,omitempty"`
	FrontierCode    float64            `json:"frontier_code,omitempty"`
	TerminalBench   float64            `json:"terminal_bench,omitempty"`
	ByEffort        map[string]float64 `json:"by_effort,omitempty"`
	Source          string             `json:"source,omitempty"`
}

// PrimaryScore returns the best single 0-100 harness-independent score:
// Coding Composite (average of FrontierCode 2.0 + Terminal-Bench 4.1) first,
// else Intelligence Index.
func (b modelBenchmark) PrimaryScore() (float64, string) {
	if b.CodingComposite > 0 {
		return b.CodingComposite, "AA Code"
	}
	if b.Intelligence > 0 {
		return b.Intelligence, "AA Intel"
	}
	return 0, ""
}

// ScoreForEffort returns the score for the requested effort level when available,
// otherwise the model's primary score.
func (b modelBenchmark) ScoreForEffort(effort string) (float64, string) {
	if effort != "" && len(b.ByEffort) > 0 {
		if v, ok := b.ByEffort[effort]; ok && v > 0 {
			return v, "AA Code"
		}
	}
	return b.PrimaryScore()
}

type benchmarkCatalog struct {
	// byKey maps normalized model keys (both variant-specific and base family) to best benchmark.
	byKey     map[string]modelBenchmark
	fetchedAt time.Time
	errText   string
}

var (
	benchmarkModelsURL   = defaultBenchmarkModelsURL
	benchmarkHTTPClient  = &http.Client{Timeout: benchmarkHTTPTimeout}
	benchmarkMu          sync.RWMutex
	benchmarkCache       = benchmarkCatalog{byKey: map[string]modelBenchmark{}}
	benchmarkRefreshing  atomic.Bool
	nextFPushChunkRegexp = regexp.MustCompile(`self\.__next_f\.push\(\[1,"((?:[^"\\]|\\.)*)"\]\)`)
)

// ensureBenchmarksFresh kicks off a non-blocking background fetch when the cache is missing or stale.
func ensureBenchmarksFresh() {
	if testing.Testing() && benchmarkModelsURL == defaultBenchmarkModelsURL {
		return
	}
	benchmarkMu.RLock()
	fresh := !benchmarkCache.fetchedAt.IsZero() && time.Since(benchmarkCache.fetchedAt) < benchmarkRefreshAge
	benchmarkMu.RUnlock()
	if fresh || !benchmarkRefreshing.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer benchmarkRefreshing.Store(false)
		_ = refreshBenchmarksNow()
	}()
}

// refreshBenchmarksNow fetches the Artificial Analysis models leaderboard synchronously and replaces the cache.
func refreshBenchmarksNow() error {
	modelsHTML, errModels := fetchBenchmarkPage(benchmarkModelsURL)

	merged := map[string]modelBenchmark{}
	var errMsg string
	if errModels != nil {
		errMsg = "leaderboards/models: " + errModels.Error()
	} else {
		for _, entry := range parseLeaderboardModelsHTML(modelsHTML) {
			indexBenchmarkEntry(merged, entry)
		}
	}

	now := time.Now()
	benchmarkMu.Lock()
	if len(merged) > 0 {
		benchmarkCache = benchmarkCatalog{
			byKey:     merged,
			fetchedAt: now,
			errText:   errMsg,
		}
		benchmarkMu.Unlock()
		savePersistedSessions()
		return nil
	}
	if errMsg == "" {
		errMsg = "no Artificial Analysis benchmark rows parsed"
	}
	benchmarkCache.errText = errMsg
	benchmarkCache.fetchedAt = now
	benchmarkMu.Unlock()
	return fmt.Errorf("%s", errMsg)
}

func fetchBenchmarkPage(pageURL string) ([]byte, error) {
	if strings.TrimSpace(pageURL) == "" {
		return nil, fmt.Errorf("empty url")
	}
	req, errReq := http.NewRequest(http.MethodGet, pageURL, nil)
	if errReq != nil {
		return nil, errReq
	}
	req.Header.Set("User-Agent", benchmarkUserAgent)
	req.Header.Set("Accept", "text/html,application/xhtml+xml")
	resp, errDo := benchmarkHTTPClient.Do(req)
	if errDo != nil {
		return nil, errDo
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	// Cap read at 8 MB to bound memory on unexpected upstream responses.
	return io.ReadAll(io.LimitReader(resp.Body, 8<<20))
}

func decodeNextRSC(html []byte) string {
	matches := nextFPushChunkRegexp.FindAllSubmatch(html, -1)
	if len(matches) == 0 {
		return string(html)
	}
	var b strings.Builder
	b.Grow(len(html) / 2)
	for _, m := range matches {
		var unquoted string
		if err := json.Unmarshal(append([]byte{'"'}, append(m[1], '"')...), &unquoted); err == nil {
			b.WriteString(unquoted)
		} else {
			b.Write(m[1])
		}
	}
	return b.String()
}

func extractJSONArrayAfterKey(text, key string) ([]json.RawMessage, bool) {
	needle := `"` + key + `":[`
	idx := strings.Index(text, needle)
	if idx < 0 {
		return nil, false
	}
	start := idx + len(needle) - 1
	dec := json.NewDecoder(strings.NewReader(text[start:]))
	var arr []json.RawMessage
	if err := dec.Decode(&arr); err != nil {
		return nil, false
	}
	return arr, true
}

func parseLeaderboardModelsHTML(html []byte) []modelBenchmark {
	rsc := decodeNextRSC(html)
	rawRows, ok := extractJSONArrayAfterKey(rsc, "initialModels")
	if !ok {
		return nil
	}
	out := make([]modelBenchmark, 0, len(rawRows))
	for _, raw := range rawRows {
		var row struct {
			Slug              string              `json:"slug"`
			Name              string              `json:"name"`
			IntelligenceIndex float64             `json:"intelligenceIndex"`
			FrontierCode20    *float64            `json:"frontierCode20"`
			TerminalBench41   *float64            `json:"terminalBench41"`
			TerminalBench40   *float64            `json:"terminalBench40"`
			Scores            map[string]*float64 `json:"scores"`
		}
		if json.Unmarshal(raw, &row) != nil {
			continue
		}
		name := strings.TrimSpace(row.Name)
		if name == "" {
			name = strings.TrimSpace(row.Slug)
		}
		if name == "" {
			continue
		}

		var fc20, tb41 float64
		var hasFC20, hasTB41 bool
		if v := row.Scores["frontiercode-2-0"]; v != nil {
			fc20, hasFC20 = *v*100, true
		} else if row.FrontierCode20 != nil {
			fc20, hasFC20 = *row.FrontierCode20*100, true
		}
		if v := row.Scores["terminalbench-4-1"]; v != nil {
			tb41, hasTB41 = *v*100, true
		} else if row.TerminalBench41 != nil {
			tb41, hasTB41 = *row.TerminalBench41*100, true
		} else if v := row.Scores["terminalbench-4-0"]; v != nil {
			tb41, hasTB41 = *v*100, true
		} else if row.TerminalBench40 != nil {
			tb41, hasTB41 = *row.TerminalBench40*100, true
		}

		var composite float64
		if hasFC20 && hasTB41 {
			composite = round1((fc20 + tb41) / 2)
		}
		intel := round1(row.IntelligenceIndex)
		if composite <= 0 && intel <= 0 {
			continue
		}

		out = append(out, modelBenchmark{
			ModelName:       name,
			CodingComposite: composite,
			Intelligence:    intel,
			FrontierCode:    round1(fc20),
			TerminalBench:   round1(tb41),
			Source:          "leaderboards/models",
		})
	}
	return out
}

func round1(v float64) float64 { return math.Round(v*10) / 10 }

// normalizeBenchmarkKey converts a model name or CPA ID into a canonical hyphenated key.
func normalizeBenchmarkKey(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.TrimPrefix(s, "models/")
	if i := strings.LastIndex(s, "/"); i >= 0 {
		s = s[i+1:]
	}
	// Strip CPA colon tags like :free
	if i := strings.Index(s, ":"); i >= 0 {
		s = s[:i]
	}
	var b strings.Builder
	prevDash := false
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			prevDash = false
		} else if !prevDash && b.Len() > 0 {
			b.WriteByte('-')
			prevDash = true
		}
	}
	return strings.Trim(b.String(), "-")
}

// splitNameAndLevel extracts base model name and optional reasoning effort from AA names like
// "Gemini 4 Neon (Xhigh)" or "Claude Fable 5.2 (High, Default Fallback)".
func splitNameAndLevel(name string) (baseKey, level string) {
	base := name
	if open := strings.Index(name, "("); open >= 0 {
		base = strings.TrimSpace(name[:open])
		inner := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name[open+1:]), ")"))
		for _, part := range strings.Split(inner, ",") {
			p := strings.TrimSpace(part)
			if isEffortLevel(p) {
				level = p
				break
			}
		}
	}
	baseKey = normalizeBenchmarkKey(base)
	// Normalize vendor prefixes / release-date suffixes used in AA names
	baseKey = strings.TrimPrefix(baseKey, "tencent-")
	baseKey = strings.TrimPrefix(baseKey, "reflection-")
	// Strip 4-digit MMDD release suffixes like deepseek-v4-1-flash-1017 -> deepseek-v4-1-flash
	parts := strings.Split(baseKey, "-")
	if len(parts) > 2 && len(parts[len(parts)-1]) == 4 && isAllDigits(parts[len(parts)-1]) {
		baseKey = strings.Join(parts[:len(parts)-1], "-")
	}
	// Map "beam-1-0" -> "beam"
	if baseKey == "beam-1-0" {
		baseKey = "beam"
	}
	return baseKey, level
}

func isEffortLevel(s string) bool {
	switch s {
	case "minimal", "low", "medium", "high", "xhigh", "max":
		return true
	}
	return false
}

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

func indexBenchmarkEntry(dst map[string]modelBenchmark, entry modelBenchmark) {
	baseKey, level := splitNameAndLevel(entry.ModelName)
	if baseKey == "" {
		return
	}
	primary, _ := entry.PrimaryScore()
	mergeInto := func(k string, recordEffort string) {
		prev, exists := dst[k]
		if !exists {
			copied := entry
			if recordEffort != "" && primary > 0 {
				copied.ByEffort = map[string]float64{recordEffort: primary}
			}
			dst[k] = copied
			return
		}
		if entry.CodingComposite > prev.CodingComposite {
			prev.CodingComposite = entry.CodingComposite
			prev.FrontierCode = entry.FrontierCode
			prev.TerminalBench = entry.TerminalBench
			prev.ModelName = entry.ModelName
			prev.Source = entry.Source
		}
		if entry.Intelligence > prev.Intelligence {
			prev.Intelligence = entry.Intelligence
		}
		if prev.ModelName == "" {
			prev.ModelName = entry.ModelName
		}
		if recordEffort != "" && primary > 0 {
			if prev.ByEffort == nil {
				prev.ByEffort = make(map[string]float64)
			}
			if primary > prev.ByEffort[recordEffort] {
				prev.ByEffort[recordEffort] = primary
			}
		}
		dst[k] = prev
	}
	if level != "" {
		mergeInto(baseKey+"-"+level, "")
	}
	mergeInto(baseKey, level)
}

// requestEffort extracts the normalized reasoning effort level from a Claude or OpenAI request payload.
func requestEffort(payload []byte) string {
	if len(payload) == 0 {
		return ""
	}
	var body struct {
		OutputConfig struct {
			Effort string `json:"effort"`
		} `json:"output_config"`
		Reasoning struct {
			Effort string `json:"effort"`
		} `json:"reasoning"`
		ReasoningEffort string `json:"reasoning_effort"`
	}
	if json.Unmarshal(payload, &body) != nil {
		return ""
	}
	for _, raw := range []string{body.OutputConfig.Effort, body.Reasoning.Effort, body.ReasoningEffort} {
		e := strings.ToLower(strings.TrimSpace(raw))
		if isEffortLevel(e) {
			return e
		}
	}
	return ""
}

// modelPinnedEffort returns the effort level baked into a CPA model ID (e.g. "gemini-4-neon-xhigh" or "gemini-4-neon(high)").
func modelPinnedEffort(modelID string) string {
	key := normalizeBenchmarkKey(modelID)
	for _, level := range benchmarkEffortLevels {
		if strings.HasSuffix(key, "-"+level) {
			return level
		}
	}
	return ""
}

// lookupBenchmark returns the cached Artificial Analysis score for a CPA model ID, if available.
func lookupBenchmark(modelID string) (modelBenchmark, bool) {
	benchmarkMu.RLock()
	defer benchmarkMu.RUnlock()
	return lookupBenchmarkLocked(modelID)
}

func lookupBenchmarkLocked(modelID string) (modelBenchmark, bool) {
	key := normalizeBenchmarkKey(modelID)
	if key == "" || len(benchmarkCache.byKey) == 0 {
		return modelBenchmark{}, false
	}
	if b, ok := benchmarkCache.byKey[key]; ok {
		return b, true
	}
	// Strip common CPA variant suffixes to match the base AA model family.
	for _, suffix := range []string{"-free", "-contributor", "-highspeed", "-xhigh", "-high", "-medium", "-low", "-max", "-minimal", "-preview"} {
		if strings.HasSuffix(key, suffix) {
			trimmed := strings.TrimSuffix(key, suffix)
			if b, ok := benchmarkCache.byKey[trimmed]; ok {
				return b, true
			}
			// Handle double suffix like "-contributor-free" or "-preview-free"
			for _, suffix2 := range []string{"-contributor", "-preview", "-flash"} {
				if strings.HasSuffix(trimmed, suffix2) {
					if b, ok := benchmarkCache.byKey[strings.TrimSuffix(trimmed, suffix2)]; ok {
						return b, true
					}
				}
			}
		}
	}
	return modelBenchmark{}, false
}

// benchmarkQualityForModel returns the automatic AA quality score (0-100) for modelID at the
// requested effort level. A model ID that already pins an effort (e.g. gemini-4-neon-high) uses
// its own score rather than overriding with the request's effort. Unscored models get neutral 50.
func benchmarkQualityForModel(modelID, effort string) float64 {
	benchmarkMu.RLock()
	defer benchmarkMu.RUnlock()
	b, ok := lookupBenchmarkLocked(modelID)
	if !ok {
		return unscoredQualityRating
	}
	if effort != "" && modelPinnedEffort(modelID) == "" {
		if score, _ := b.ScoreForEffort(effort); score > 0 {
			return score
		}
	}
	if score, _ := b.PrimaryScore(); score > 0 {
		return score
	}
	return unscoredQualityRating
}

// formatModelWithBenchmark formats `model` with its cached AA score when present (e.g. "`gemini-4-neon-xhigh` (AA Code 54.8)").
func formatModelWithBenchmark(modelID string) string {
	b, ok := lookupBenchmark(modelID)
	if !ok {
		return fmt.Sprintf("`%s`", modelID)
	}
	score, label := b.PrimaryScore()
	if score <= 0 {
		return fmt.Sprintf("`%s`", modelID)
	}
	return fmt.Sprintf("`%s` (%s %.1f)", modelID, label, score)
}

func benchmarkSnapshotForModels(models []string) (map[string]modelBenchmark, time.Time, string) {
	benchmarkMu.RLock()
	defer benchmarkMu.RUnlock()
	out := make(map[string]modelBenchmark)
	if len(benchmarkCache.byKey) > 0 {
		for _, m := range models {
			if b, ok := lookupBenchmarkLocked(m); ok {
				out[m] = b
			}
		}
	}
	return out, benchmarkCache.fetchedAt, benchmarkCache.errText
}

type persistedBenchmarks struct {
	ByKey     map[string]modelBenchmark `json:"by_key,omitempty"`
	FetchedAt time.Time                 `json:"fetched_at,omitempty"`
}

func snapshotBenchmarksForPersist() *persistedBenchmarks {
	benchmarkMu.RLock()
	defer benchmarkMu.RUnlock()
	if len(benchmarkCache.byKey) == 0 {
		return nil
	}
	copied := make(map[string]modelBenchmark, len(benchmarkCache.byKey))
	for k, v := range benchmarkCache.byKey {
		if len(v.ByEffort) > 0 {
			eff := make(map[string]float64, len(v.ByEffort))
			for ek, ev := range v.ByEffort {
				eff[ek] = ev
			}
			v.ByEffort = eff
		}
		copied[k] = v
	}
	return &persistedBenchmarks{ByKey: copied, FetchedAt: benchmarkCache.fetchedAt}
}

func restorePersistedBenchmarks(p *persistedBenchmarks) {
	if p == nil || len(p.ByKey) == 0 {
		return
	}
	benchmarkMu.Lock()
	benchmarkCache = benchmarkCatalog{
		byKey:     p.ByKey,
		fetchedAt: p.FetchedAt,
	}
	benchmarkMu.Unlock()
}
