package main

import (
	"context"
	"net/http"
	"strings"
)

// EASM-EXP-011: AI model servers and the tools around them, which usually come without a
// sign-in. One read-only GET each; nothing is sent to a model.
var aiServices = []struct {
	Path, Name, Severity, Why string
	Test                      func(body string) bool
}{
	{"/api/tags", "Ollama", "high", "anyone can run, download, replace or delete its models at your cost", func(b string) bool {
		return strings.Contains(b, `"models"`) && strings.Contains(b, `"digest"`)
	}},
	{"/v1/models", "an OpenAI-compatible model server (such as vLLM, LM Studio or LocalAI)", "high", "anyone can use its models at your cost and reach whatever they are connected to", func(b string) bool {
		return strings.Contains(b, `"data"`) && jsonHas(b, "object", "list") && jsonHas(b, "object", "model")
	}},
	{"/api/contents", "Jupyter without a password", "high", "anyone can read its files and run code on the server", func(b string) bool {
		return strings.Contains(b, `"last_modified"`) && strings.Contains(b, `"writable"`) && jsonHas(b, "type", "directory")
	}},
	{"/api/version", "a Ray cluster dashboard", "high", "anyone can submit jobs, which run code on the cluster (CVE-2023-48022)", func(b string) bool {
		return strings.Contains(b, `"ray_version"`) && strings.Contains(b, `"ray_commit"`)
	}},
	{"/system_stats", "ComfyUI", "high", "anyone can run workflows on it, and its add-ons can run code", func(b string) bool {
		return strings.Contains(b, `"comfyui_version"`)
	}},
	{"/ajax-api/2.0/mlflow/experiments/search?max_results=1", "an MLflow tracking server", "high", "anyone can read and change its experiments and models, and old versions let them read the server's files", func(b string) bool {
		return strings.Contains(b, `"experiments"`) && strings.Contains(b, `"artifact_location"`)
	}},
	{"/collections", "a Qdrant vector database", "high", "anyone can read, change or delete the documents an AI application searches", func(b string) bool {
		return strings.Contains(b, `"collections"`) && strings.Contains(b, `"result"`) && jsonHas(b, "status", "ok")
	}},
	{"/v1/meta", "a Weaviate vector database", "medium", "its details are public, and without a sign-in so is its data", func(b string) bool {
		return strings.Contains(b, `"hostname"`) && strings.Contains(b, `"modules"`) && strings.Contains(b, `"version"`)
	}},
	{"/api/v2/heartbeat", "a Chroma vector database", "medium", "it answers without a sign-in, so the documents it holds can probably be read", func(b string) bool {
		return strings.Contains(b, `"nanosecond heartbeat"`)
	}},
}

// jsonHas looks for "key":"value" with or without a space after the colon.
func jsonHas(b, key, value string) bool {
	return strings.Contains(b, `"`+key+`":"`+value+`"`) || strings.Contains(b, `"`+key+`": "`+value+`"`)
}

func (p *Prober) checkAI(ctx context.Context, wr *WebResult) {
	for _, a := range aiServices {
		if ctx.Err() != nil {
			return
		}
		r, err := p.fetch(ctx, wr.Scheme, wr.Host, wr.IP, wr.Port, a.Path)
		if err != nil || r.Status == http.StatusTooManyRequests || r.Status >= 500 {
			wr.unread(a.Path) // not seen this time, which does not show it is gone
			continue
		}
		b := strings.TrimSpace(string(r.Body))
		if r.Status == http.StatusOK && notHTML(r.Header) && strings.HasPrefix(b, "{") && a.Test(b) {
			path, _, _ := strings.Cut(a.Path, "?")
			wr.AI = append(wr.AI, PathHit{Path: path, Why: a.Name + " answers without a sign-in: " + a.Why, Severity: a.Severity})
		}
	}
}
