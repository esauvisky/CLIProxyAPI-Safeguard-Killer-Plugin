package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestParseAndMatchArtificialAnalysisBenchmarks(t *testing.T) {
	leaderboardHTML := `<html><script>self.__next_f.push([1,"{\"initialModels\":[{\"release\":{\"slug\":\"claude-fable-5-2\"},\"name\":\"Claude Fable 5.2 (Max, Default Fallback)\",\"isReasoning\":true,\"intelligenceIndex\":64.8},{\"release\":{\"slug\":\"claude-fable-5-2\"},\"name\":\"Claude Fable 5.2 (High, Default Fallback)\",\"isReasoning\":true,\"intelligenceIndex\":61.9},{\"release\":{\"slug\":\"claude-fable-5-2\"},\"name\":\"Claude Fable 5.2 (Medium, Default Fallback)\",\"isReasoning\":true,\"intelligenceIndex\":56.3},{\"release\":{\"slug\":\"claude-fable-5-2\"},\"name\":\"Claude Fable 5.2 (Low, Default Fallback)\",\"isReasoning\":true,\"intelligenceIndex\":53.9},{\"release\":{\"slug\":\"claude-opus-5-5\"},\"name\":\"Claude Opus 5.5 (Max, Default Fallback)\",\"isReasoning\":true,\"intelligenceIndex\":59.1},{\"release\":{\"slug\":\"claude-opus-5-5\"},\"name\":\"Claude Opus 5.5 (High, Default Fallback)\",\"isReasoning\":true,\"intelligenceIndex\":51.8},{\"release\":{\"slug\":\"claude-opus-5-5\"},\"name\":\"Claude Opus 5.5 (Low, Default Fallback)\",\"isReasoning\":true,\"intelligenceIndex\":34.8},{\"release\":{\"slug\":\"gemini-4-neon\"},\"name\":\"Gemini 4 Neon (Xhigh)\",\"isReasoning\":true,\"intelligenceIndex\":61.5},{\"release\":{\"slug\":\"gemini-4-neon\"},\"name\":\"Gemini 4 Neon (High)\",\"isReasoning\":true,\"intelligenceIndex\":59.8},{\"release\":{\"slug\":\"deepseek-v4-1-flash-1017\"},\"name\":\"DeepSeek V4.1 Flash 1017 (Max)\",\"isReasoning\":true,\"intelligenceIndex\":32.4},{\"release\":{\"slug\":\"deepseek-v4-1-flash-1017\"},\"name\":\"DeepSeek V4.1 Flash 1017 (Non-reasoning)\",\"isReasoning\":false,\"intelligenceIndex\":18.5},{\"release\":{\"slug\":\"kimi-k3-1-pro\"},\"name\":\"Kimi K3.1 Pro\",\"isReasoning\":true,\"intelligenceIndex\":46.6},{\"release\":{\"slug\":\"tencent-hy4\"},\"name\":\"Tencent Hy4\",\"isReasoning\":true,\"intelligenceIndex\":34.6},{\"release\":{\"slug\":\"reflection-beam\"},\"name\":\"Beam 1.0\",\"isReasoning\":true,\"intelligenceIndex\":17.7}]}"])</script></html>`

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(leaderboardHTML))
	}))
	defer srv.Close()

	prevModels := benchmarkModelsURL
	benchmarkModelsURL = srv.URL
	prevSessionPath := sessionStatePath
	sessionStatePath = ""
	t.Cleanup(func() {
		benchmarkModelsURL = prevModels
		sessionStatePath = prevSessionPath
		benchmarkMu.Lock()
		benchmarkCache = benchmarkCatalog{byKey: map[string]modelBenchmark{}}
		benchmarkMu.Unlock()
	})

	if err := refreshBenchmarksNow(); err != nil {
		t.Fatalf("refreshBenchmarksNow: %v", err)
	}

	cases := []struct {
		id        string
		wantIntel float64
		wantFmt   string
	}{
		{"gemini-4-neon-xhigh", 61.5, "`gemini-4-neon-xhigh` (AA Intel 61.5)"},
		{"gemini-4-neon-high", 59.8, "`gemini-4-neon-high` (AA Intel 59.8)"},
		{"claude-fable-5-2", 64.8, "`claude-fable-5-2` (AA Intel 64.8)"},
		{"deepseek-v4.1-flash", 32.4, "`deepseek-v4.1-flash` (AA Intel 32.4)"},
		{"kimi-k3.1-pro-highspeed", 46.6, "`kimi-k3.1-pro-highspeed` (AA Intel 46.6)"},
		{"hy4", 34.6, "`hy4` (AA Intel 34.6)"},
		{"beam-free", 17.7, "`beam-free` (AA Intel 17.7)"},
	}
	for _, tc := range cases {
		b, ok := lookupBenchmark(tc.id)
		if !ok {
			t.Fatalf("lookupBenchmark(%q) = false, want match", tc.id)
		}
		if b.Intelligence != tc.wantIntel {
			t.Fatalf("lookupBenchmark(%q) = %.1f, want %.1f", tc.id, b.Intelligence, tc.wantIntel)
		}
		if got := formatModelWithBenchmark(tc.id); got != tc.wantFmt {
			t.Fatalf("formatModelWithBenchmark(%q) = %q, want %q", tc.id, got, tc.wantFmt)
		}
	}

	// Measured per-effort lookup on multi-effort model vs pinned model ID.
	if got := benchmarkQualityForModel("claude-fable-5-2", "medium"); got != 56.3 {
		t.Fatalf("benchmarkQualityForModel(claude-fable-5-2, medium) = %.1f, want 56.3", got)
	}
	if got := benchmarkQualityForModel("claude-fable-5-2", "max"); got != 64.8 {
		t.Fatalf("benchmarkQualityForModel(claude-fable-5-2, max) = %.1f, want 64.8", got)
	}
	if got := benchmarkQualityForModel("gemini-4-neon-xhigh", "high"); got != 61.5 {
		t.Fatalf("pinned model must keep its pinned effort score, got %.1f, want 61.5", got)
	}
	// Effort above a model's top measured tier uses its top tier (Gemini 4 Neon tops out at xhigh=61.5).
	if got := benchmarkQualityForModel("gemini-4-neon", "max"); got != 61.5 {
		t.Fatalf("gemini-4-neon at max = %.1f, want 61.5 (top tier)", got)
	}

	// Single-row model (Kimi K3.1 Pro = 46.6) scales down empirically at lower efforts and marks them estimated.
	kimi, ok := lookupBenchmark("kimi-k3.1-pro")
	if !ok || !kimi.Estimated["high"] || !kimi.Estimated["low"] || kimi.Estimated["max"] {
		t.Fatalf("kimi estimated flags = %+v", kimi.Estimated)
	}
	kimiHigh := benchmarkQualityForModel("kimi-k3.1-pro", "high")
	kimiLow := benchmarkQualityForModel("kimi-k3.1-pro", "low")
	if !(kimiLow < kimiHigh && kimiHigh < 46.6) {
		t.Fatalf("kimi effort scaling not monotonic below max: low=%.1f high=%.1f max=46.6", kimiLow, kimiHigh)
	}
	// Opus 5.5 at low (34.8) must beat Kimi at low (empirically scaled from 46.6).
	if opusLow := benchmarkQualityForModel("claude-opus-5-5", "low"); opusLow <= kimiLow {
		t.Fatalf("expected opus low (%.1f) > kimi scaled low (%.1f)", opusLow, kimiLow)
	}

	if got := benchmarkQualityForModel("unscored-model", "high"); got != unscoredQualityRating {
		t.Fatalf("unscored model quality = %.1f, want %.1f", got, unscoredQualityRating)
	}

	// Verify requestEffort extraction.
	if got := requestEffort([]byte(`{"output_config":{"effort":"medium"}}`)); got != "medium" {
		t.Fatalf("requestEffort(output_config) = %q, want medium", got)
	}
	if got := requestEffort([]byte(`{"reasoning":{"effort":"XHIGH"}}`)); got != "xhigh" {
		t.Fatalf("requestEffort(reasoning) = %q, want xhigh", got)
	}
	if got := requestEffort([]byte(`{"reasoning_effort":"low"}`)); got != "low" {
		t.Fatalf("requestEffort(reasoning_effort) = %q, want low", got)
	}

	// Verify notices include AA Intel scores when benchmarks are cached.
	cfg := defaultPluginConfig()
	notice := buildGroupNotice(cfg, modelGroup{ID: "groups/heavy-thinkers"}, nil, "claude-fable-5-2", "", true, nil, nil)
	if !strings.Contains(notice, "`claude-fable-5-2` (AA Intel 64.8)") {
		t.Fatalf("start notice = %q, want AA Intel score included", notice)
	}
	switchNotice := buildGroupNotice(cfg, modelGroup{ID: "groups/heavy-thinkers"}, nil, "gemini-4-neon-xhigh", "claude-fable-5-2", false, nil, nil)
	if !strings.Contains(switchNotice, "`claude-fable-5-2` (AA Intel 64.8) → `gemini-4-neon-xhigh` (AA Intel 61.5)") {
		t.Fatalf("switch notice = %q, want AA Intel scores included", switchNotice)
	}
}
