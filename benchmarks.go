package main

import (
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"regexp"
	"sort"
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

// defaultEffortRatios is used only if a fetched leaderboard contains no multi-effort models to
// derive empirical ratios from.
var defaultEffortRatios = map[string]float64{
	"minimal": 0.60,
	"low":     0.71,
	"medium":  0.87,
	"high":    0.90,
	"xhigh":   0.95,
	"max":     1.00,
}

// modelBenchmark holds Artificial Analysis Intelligence Index scores for a model,
// including per-effort scores (measured directly or scaled via the leaderboard's empirical curve).
type modelBenchmark struct {
	ModelName    string             `json:"model_name,omitempty"`
	Intelligence float64            `json:"intelligence,omitempty"`
	ByEffort     map[string]float64 `json:"by_effort,omitempty"`
	Estimated    map[string]bool    `json:"estimated,omitempty"`
	Source       string             `json:"source,omitempty"`
}

// PrimaryScore returns the model's top Artificial Analysis Intelligence Index score (0-100).
func (b modelBenchmark) PrimaryScore() (float64, string) {
	if b.Intelligence > 0 {
		return b.Intelligence, "AA Intel"
	}
	return 0, ""
}

// ScoreForEffort returns the Intelligence Index for the requested effort level when available,
// otherwise the model's primary score.
func (b modelBenchmark) ScoreForEffort(effort string) (float64, string) {
	if effort != "" && len(b.ByEffort) > 0 {
		if v, ok := b.ByEffort[effort]; ok && v > 0 {
			return v, "AA Intel"
		}
	}
	return b.PrimaryScore()
}

type benchmarkCatalog struct {
	// byKey maps normalized model keys (both effort-pinned variants and base releases) to benchmarks.
	byKey     map[string]modelBenchmark
	fetchedAt time.Time
	errText   string
}

type parsedBenchmarkRow struct {
	baseKey      string
	level        string
	nonReasoning bool
	modelName    string
	intelligence float64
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

	var merged map[string]modelBenchmark
	var errMsg string
	if errModels != nil {
		errMsg = "leaderboards/models: " + errModels.Error()
	} else {
		rows := parseLeaderboardModelsHTML(modelsHTML)
		merged = buildBenchmarkIndex(rows)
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

func parseLeaderboardModelsHTML(html []byte) []parsedBenchmarkRow {
	rsc := decodeNextRSC(html)
	rawRows, ok := extractJSONArrayAfterKey(rsc, "initialModels")
	if !ok {
		return nil
	}
	out := make([]parsedBenchmarkRow, 0, len(rawRows))
	for _, raw := range rawRows {
		var row struct {
			Slug    string `json:"slug"`
			Name    string `json:"name"`
			Release struct {
				Slug string `json:"slug"`
				Name string `json:"name"`
			} `json:"release"`
			IsReasoning       *bool   `json:"isReasoning"`
			IntelligenceIndex float64 `json:"intelligenceIndex"`
		}
		if json.Unmarshal(raw, &row) != nil || row.IntelligenceIndex <= 0 {
			continue
		}
		name := strings.TrimSpace(row.Name)
		if name == "" {
			name = strings.TrimSpace(row.Slug)
		}
		if name == "" {
			continue
		}
		baseFromName, level, nonReasoning := splitNameAndLevel(name)
		if row.IsReasoning != nil && !*row.IsReasoning {
			nonReasoning = true
		}
		baseKey := baseFromName
		if slug := strings.TrimSpace(row.Release.Slug); slug != "" {
			baseKey = canonicalReleaseKey(slug)
		}
		if baseKey == "" {
			continue
		}
		out = append(out, parsedBenchmarkRow{
			baseKey:      baseKey,
			level:        level,
			nonReasoning: nonReasoning,
			modelName:    name,
			intelligence: round1(row.IntelligenceIndex),
		})
	}
	return out
}

// buildBenchmarkIndex indexes every model release and effort-pinned variant, computes empirical
// effort-scaling ratios from multi-effort releases, and fills missing effort levels on base keys.
func buildBenchmarkIndex(rows []parsedBenchmarkRow) map[string]modelBenchmark {
	dst := make(map[string]modelBenchmark, len(rows)*2)
	if len(rows) == 0 {
		return dst
	}

	// Track whether a release has any reasoning row so a "(Non-reasoning)" variant never pollutes it.
	hasReasoning := make(map[string]bool, len(rows))
	for _, r := range rows {
		if !r.nonReasoning {
			hasReasoning[r.baseKey] = true
		}
	}

	// Track measured per-effort scores for each release key.
	measured := make(map[string]map[string]float64, len(rows))
	topLevel := make(map[string]int, len(rows))

	for _, r := range rows {
		if r.nonReasoning && hasReasoning[r.baseKey] {
			continue
		}
		if r.level != "" {
			pinnedKey := r.baseKey + "-" + r.level
			prev, exists := dst[pinnedKey]
			if !exists || r.intelligence > prev.Intelligence {
				dst[pinnedKey] = modelBenchmark{
					ModelName:    r.modelName,
					Intelligence: r.intelligence,
					Source:       "leaderboards/models",
				}
			}
		}

		prev, exists := dst[r.baseKey]
		if !exists || r.intelligence > prev.Intelligence {
			prev.ModelName = r.modelName
			prev.Intelligence = r.intelligence
			prev.Source = "leaderboards/models"
			dst[r.baseKey] = prev
		}

		if r.level != "" {
			m := measured[r.baseKey]
			if m == nil {
				m = make(map[string]float64)
				measured[r.baseKey] = m
			}
			if r.intelligence > m[r.level] {
				m[r.level] = r.intelligence
			}
			if idx := effortIndex(r.level); idx > topLevel[r.baseKey] {
				topLevel[r.baseKey] = idx
			}
		}
	}

	ratios := computeEmpiricalEffortRatios(measured)

	// Fill per-effort scores for every base release key (measured values kept verbatim; missing
	// lower/intermediate levels interpolated or scaled via ratios).
	baseKeys := make(map[string]bool, len(rows))
	for _, r := range rows {
		if r.nonReasoning && hasReasoning[r.baseKey] {
			continue
		}
		baseKeys[r.baseKey] = true
	}
	for key := range baseKeys {
		entry := dst[key]
		if entry.Intelligence <= 0 {
			continue
		}
		m := measured[key]
		byEffort := make(map[string]float64, len(benchmarkEffortLevels))
		estimated := make(map[string]bool)

		// Single-row models with no explicit effort tag (e.g. Kimi K3.1 Pro) are treated as
		// evaluated at max, so lower efforts scale down fairly against multi-effort models.
		if len(m) == 0 {
			maxIdx := effortIndex("max")
			byEffort["max"] = entry.Intelligence
			for i, lvl := range benchmarkEffortLevels {
				if i == maxIdx {
					continue
				}
				byEffort[lvl] = round1(entry.Intelligence * ratios[lvl])
				estimated[lvl] = true
			}
		} else {
			highestIdx := topLevel[key]
			highestScore := m[benchmarkEffortLevels[highestIdx]]
			for i, lvl := range benchmarkEffortLevels {
				if v, ok := m[lvl]; ok && v > 0 {
					byEffort[lvl] = v
					continue
				}
				if i >= highestIdx {
					// Requested effort exceeds this model's maximum tier; it runs at its top tier.
					byEffort[lvl] = highestScore
					continue
				}
				// Find nearest measured lower and upper neighbors.
				lowerIdx, upperIdx := -1, -1
				for j := i - 1; j >= 0; j-- {
					if m[benchmarkEffortLevels[j]] > 0 {
						lowerIdx = j
						break
					}
				}
				for j := i + 1; j < len(benchmarkEffortLevels); j++ {
					if m[benchmarkEffortLevels[j]] > 0 {
						upperIdx = j
						break
					}
				}
				var est float64
				rCur := ratios[lvl]
				switch {
				case lowerIdx >= 0 && upperIdx >= 0:
					rLow := ratios[benchmarkEffortLevels[lowerIdx]]
					rHigh := ratios[benchmarkEffortLevels[upperIdx]]
					vLow := m[benchmarkEffortLevels[lowerIdx]]
					vHigh := m[benchmarkEffortLevels[upperIdx]]
					if rHigh > rLow {
						frac := (rCur - rLow) / (rHigh - rLow)
						est = vLow + (vHigh-vLow)*frac
					} else {
						est = (vLow + vHigh) / 2
					}
				case upperIdx >= 0:
					rHigh := ratios[benchmarkEffortLevels[upperIdx]]
					vHigh := m[benchmarkEffortLevels[upperIdx]]
					if rHigh > 0 {
						est = vHigh * (rCur / rHigh)
					} else {
						est = vHigh * rCur
					}
				default:
					est = highestScore * rCur
				}
				byEffort[lvl] = round1(est)
				estimated[lvl] = true
			}
		}
		entry.ByEffort = byEffort
		if len(estimated) > 0 {
			entry.Estimated = estimated
		}
		dst[key] = entry
	}
	return dst
}

// computeEmpiricalEffortRatios derives the median Intelligence Index ratio of each effort tier
// relative to each multi-effort model's top measured tier, enforced monotonically non-decreasing.
func computeEmpiricalEffortRatios(measured map[string]map[string]float64) map[string]float64 {
	samples := make(map[string][]float64, len(benchmarkEffortLevels))
	for _, levels := range measured {
		if len(levels) < 2 {
			continue
		}
		topIdx := -1
		for i := len(benchmarkEffortLevels) - 1; i >= 0; i-- {
			if levels[benchmarkEffortLevels[i]] > 0 {
				topIdx = i
				break
			}
		}
		if topIdx < 0 {
			continue
		}
		topScore := levels[benchmarkEffortLevels[topIdx]]
		for i := 0; i < topIdx; i++ {
			lvl := benchmarkEffortLevels[i]
			if v := levels[lvl]; v > 0 {
				samples[lvl] = append(samples[lvl], v/topScore)
			}
		}
	}

	ratios := make(map[string]float64, len(benchmarkEffortLevels))
	ratios["max"] = 1.0
	for _, lvl := range benchmarkEffortLevels {
		if lvl == "max" {
			continue
		}
		if vals := samples[lvl]; len(vals) > 0 {
			sort.Float64s(vals)
			mid := len(vals) / 2
			if len(vals)%2 == 1 {
				ratios[lvl] = vals[mid]
			} else {
				ratios[lvl] = (vals[mid-1] + vals[mid]) / 2
			}
		}
	}
	// Fill any tier with zero observations (e.g. minimal) relative to observed neighbors or defaults.
	if ratios["minimal"] == 0 {
		if ratios["low"] > 0 {
			ratios["minimal"] = ratios["low"] * 0.85
		} else {
			ratios["minimal"] = defaultEffortRatios["minimal"]
		}
	}
	for _, lvl := range benchmarkEffortLevels {
		if ratios[lvl] <= 0 {
			ratios[lvl] = defaultEffortRatios[lvl]
		}
		if ratios[lvl] > 1.0 {
			ratios[lvl] = 1.0
		}
	}
	// Enforce monotonic non-decreasing curve from minimal -> max.
	for i := 1; i < len(benchmarkEffortLevels); i++ {
		prev := benchmarkEffortLevels[i-1]
		cur := benchmarkEffortLevels[i]
		if ratios[cur] < ratios[prev] {
			ratios[cur] = ratios[prev]
		}
	}
	return ratios
}

func effortIndex(level string) int {
	for i, l := range benchmarkEffortLevels {
		if l == level {
			return i
		}
	}
	return -1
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

func canonicalReleaseKey(raw string) string {
	key := normalizeBenchmarkKey(raw)
	key = strings.TrimPrefix(key, "tencent-")
	key = strings.TrimPrefix(key, "reflection-")
	// Strip 4-digit MMDD release suffixes like deepseek-v4-1-flash-1017 -> deepseek-v4-1-flash
	parts := strings.Split(key, "-")
	if len(parts) > 2 && len(parts[len(parts)-1]) == 4 && isAllDigits(parts[len(parts)-1]) {
		key = strings.Join(parts[:len(parts)-1], "-")
	}
	if key == "beam-1-0" {
		key = "beam"
	}
	return key
}

// splitNameAndLevel extracts base model name, optional reasoning effort, and non-reasoning flag
// from AA names like "Gemini 4 Neon (Xhigh)" or "Claude Fable 5.2 (High, Default Fallback)".
func splitNameAndLevel(name string) (baseKey, level string, nonReasoning bool) {
	base := name
	if open := strings.Index(name, "("); open >= 0 {
		base = strings.TrimSpace(name[:open])
		inner := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name[open+1:]), ")"))
		for _, part := range strings.Split(inner, ",") {
			p := strings.TrimSpace(part)
			if p == "non-reasoning" {
				nonReasoning = true
			}
			if level == "" && isEffortLevel(p) {
				level = p
			}
		}
	}
	return canonicalReleaseKey(base), level, nonReasoning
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

// benchmarkQualityForModel returns the automatic AA Intelligence Index (0-100) for modelID at the
// requested effort level. A model ID that already pins an effort (e.g. gemini-4-neon-high) uses
// its own pinned score rather than overriding with the request's effort. Unscored models get 50.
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

// formatModelWithBenchmark formats `model` with its cached AA score when present (e.g. "`gemini-4-neon-xhigh` (AA Intel 61.5)").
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
		if len(v.Estimated) > 0 {
			est := make(map[string]bool, len(v.Estimated))
			for ek, ev := range v.Estimated {
				est[ek] = ev
			}
			v.Estimated = est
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
