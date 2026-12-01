package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestParseAndMatchArtificialAnalysisBenchmarks(t *testing.T) {
	leaderboardHTML := `<html><script>self.__next_f.push([1,"{\"initialModels\":[{\"slug\":\"claude-fable-5-2-max\",\"name\":\"Claude Fable 5.2 (Max, Default Fallback)\",\"intelligenceIndex\":64.8,\"scores\":{\"frontiercode-2-0\":0.488,\"terminalbench-4-1\":0.616}},{\"slug\":\"claude-fable-5-2-medium\",\"name\":\"Claude Fable 5.2 (Medium, Default Fallback)\",\"intelligenceIndex\":56.3,\"scores\":{\"frontiercode-2-0\":0.413,\"terminalbench-4-1\":0.545}},{\"slug\":\"gemini-4-neon-xhigh\",\"name\":\"Gemini 4 Neon (Xhigh)\",\"intelligenceIndex\":61.5,\"scores\":{\"frontiercode-2-0\":0.444,\"terminalbench-4-1\":0.652}},{\"slug\":\"gemini-4-neon-high\",\"name\":\"Gemini 4 Neon (High)\",\"intelligenceIndex\":59.8,\"scores\":{\"frontiercode-2-0\":0.433,\"terminalbench-4-1\":0.636}},{\"slug\":\"deepseek-v4-1-flash-1017\",\"name\":\"DeepSeek V4.1 Flash 1017 (Max)\",\"intelligenceIndex\":32.4,\"scores\":{\"frontiercode-2-0\":0.282,\"terminalbench-4-1\":0.323}},{\"slug\":\"kimi-k3-1-pro\",\"name\":\"Kimi K3.1 Pro\",\"intelligenceIndex\":46.6,\"scores\":{\"frontiercode-2-0\":0.255,\"terminalbench-4-1\":0.682}},{\"slug\":\"qwen4-max\",\"name\":\"Qwen4 Max\",\"intelligenceIndex\":42.9,\"scores\":{}},{\"slug\":\"tencent-hy4\",\"name\":\"Tencent Hy4\",\"intelligenceIndex\":34.6,\"scores\":{\"frontiercode-2-0\":0.312,\"terminalbench-4-1\":0.379}},{\"slug\":\"beam-1-0\",\"name\":\"Beam 1.0\",\"intelligenceIndex\":17.7,\"scores\":{\"frontiercode-2-0\":0.051,\"terminalbench-4-1\":0.030}}]}"])</script></html>`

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
		id            string
		wantComposite float64
		wantIntel     float64
		wantFmt       string
	}{
		{"gemini-4-neon-xhigh", 54.8, 61.5, "`gemini-4-neon-xhigh` (AA Code 54.8)"},
		{"gemini-4-neon-high", 53.5, 59.8, "`gemini-4-neon-high` (AA Code 53.5)"},
		{"claude-fable-5-2", 55.2, 64.8, "`claude-fable-5-2` (AA Code 55.2)"},
		{"deepseek-v4.1-flash", 30.3, 32.4, "`deepseek-v4.1-flash` (AA Code 30.3)"},
		{"kimi-k3.1-pro-highspeed", 46.9, 46.6, "`kimi-k3.1-pro-highspeed` (AA Code 46.9)"},
		{"qwen4-max", 0, 42.9, "`qwen4-max` (AA Intel 42.9)"},
		{"hy4", 34.6, 34.6, "`hy4` (AA Code 34.6)"},
		{"beam-free", 4.1, 17.7, "`beam-free` (AA Code 4.1)"},
	}
	for _, tc := range cases {
		b, ok := lookupBenchmark(tc.id)
		if !ok {
			t.Fatalf("lookupBenchmark(%q) = false, want match", tc.id)
		}
		if b.CodingComposite != tc.wantComposite || b.Intelligence != tc.wantIntel {
			t.Fatalf("lookupBenchmark(%q) = (composite=%.1f, intel=%.1f), want (%.1f, %.1f)", tc.id, b.CodingComposite, b.Intelligence, tc.wantComposite, tc.wantIntel)
		}
		if got := formatModelWithBenchmark(tc.id); got != tc.wantFmt {
			t.Fatalf("formatModelWithBenchmark(%q) = %q, want %q", tc.id, got, tc.wantFmt)
		}
	}

	// Verify per-effort lookup on unpinned model ID vs effort-pinned model ID.
	if got := benchmarkQualityForModel("claude-fable-5-2", "medium"); got != 47.9 {
		t.Fatalf("benchmarkQualityForModel(claude-fable-5-2, medium) = %.1f, want 47.9", got)
	}
	if got := benchmarkQualityForModel("claude-fable-5-2", "max"); got != 55.2 {
		t.Fatalf("benchmarkQualityForModel(claude-fable-5-2, max) = %.1f, want 55.2", got)
	}
	if got := benchmarkQualityForModel("gemini-4-neon-xhigh", "high"); got != 54.8 {
		t.Fatalf("pinned model must keep its pinned effort score, got %.1f, want 54.8", got)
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

	// Verify notices include AA scores when benchmarks are cached
	cfg := defaultPluginConfig()
	notice := buildGroupNotice(cfg, modelGroup{ID: "groups/heavy-thinkers"}, nil, "claude-fable-5-2", "", true, nil, nil)
	if !strings.Contains(notice, "`claude-fable-5-2` (AA Code 55.2)") {
		t.Fatalf("start notice = %q, want AA score included", notice)
	}
	switchNotice := buildGroupNotice(cfg, modelGroup{ID: "groups/heavy-thinkers"}, nil, "gemini-4-neon-xhigh", "claude-fable-5-2", false, nil, nil)
	if !strings.Contains(switchNotice, "`claude-fable-5-2` (AA Code 55.2) → `gemini-4-neon-xhigh` (AA Code 54.8)") {
		t.Fatalf("switch notice = %q, want AA scores included", switchNotice)
	}
}
