//! Chat endpoint for the desktop/web UI: runs one agent turn against a
//! workspace folder and streams every step as Server-Sent Events, so the UI
//! can show tool calls and blocked actions live.

use crate::aci::agent_loop::{AgentLoop, AgentMessage, LoopConfig, LoopEvent, StepOutcome};
use crate::aci::ACIHarness;
use crate::config::user_config::UserConfig;
use axum::extract::State;
use axum::http::StatusCode;
use crate::api::routes::AppState;
use crate::models::AuditEvent;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use std::convert::Infallible;
use std::path::PathBuf;
use tokio_stream::wrappers::UnboundedReceiverStream;
use tokio_stream::StreamExt;

#[derive(Debug, Deserialize)]
pub struct ChatRequest {
    pub message: String,
    #[serde(default)]
    pub history: Vec<AgentMessage>,
    pub workspace: Option<String>,
    pub provider: Option<String>,
    pub api_url: Option<String>,
    pub model: Option<String>,
    pub max_steps: Option<usize>,
}

#[derive(Debug, Deserialize)]
pub struct SaveConfigRequest {
    pub provider: String,
    pub api_url: String,
    pub model: String,
    /// `None` keeps the saved key; `Some("")` clears it.
    pub api_key: Option<String>,
}

/// Folder the agent works in when the UI does not name one: the repo's demo
/// workspace if it exists, else the current directory.
fn default_workspace() -> PathBuf {
    if let Some(ws) = std::env::var_os("ETHOS_WORKSPACE").map(PathBuf::from).filter(|p| p.is_dir()) {
        return ws;
    }
    let demo = PathBuf::from("demo/workspace");
    if demo.is_dir() {
        std::fs::canonicalize(&demo).unwrap_or(demo)
    } else {
        std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
    }
}

fn env_key_for(api_url: &str) -> Option<String> {
    let get = |n: &str| std::env::var(n).ok().filter(|k| !k.trim().is_empty());
    if api_url.contains("api.anthropic.com") {
        get("ANTHROPIC_API_KEY")
    } else if api_url.contains("api.deepseek.com") {
        get("DEEPSEEK_API_KEY").or_else(|| get("OPENAI_API_KEY"))
    } else if api_url.contains("openrouter.ai") {
        get("OPENROUTER_API_KEY")
    } else {
        get("OPENAI_API_KEY")
    }
}

/// Providers whose API key is already set in the environment / .env, so
/// the UI can use them without asking for a key.
fn env_providers() -> Vec<&'static str> {
    let set = |n: &str| std::env::var(n).map(|k| !k.trim().is_empty()).unwrap_or(false);
    let mut out = Vec::new();
    if set("DEEPSEEK_API_KEY") { out.push("deepseek"); }
    if set("OPENAI_API_KEY") { out.push("openai"); }
    if set("ANTHROPIC_API_KEY") { out.push("anthropic"); }
    if set("OPENROUTER_API_KEY") { out.push("openrouter"); }
    out
}

/// Which semantic classifier tier is active, for the UI's status pill.
fn classifier_status() -> serde_json::Value {
    let neural_on = std::env::var("ETHOS_SEMANTIC_NEURAL").map(|v| !v.is_empty() && v != "0").unwrap_or(false);
    let dir = std::env::var("ETHOS_SEMANTIC_MODEL_DIR").ok();
    let loaded = neural_on && cfg!(feature = "semantic-ml")
        && dir.as_deref().map(|d| std::path::Path::new(d).join("model.safetensors").exists()).unwrap_or(false);
    let name = dir
        .as_deref()
        .and_then(|d| std::path::Path::new(d).file_name().map(|n| n.to_string_lossy().to_string()))
        .unwrap_or_default();
    serde_json::json!({ "neural": loaded, "model": if loaded { name } else { "keyword fallback".to_string() } })
}

/// GET /v1/chat/config: what the composer should show. Never returns the key.
pub async fn get_chat_config() -> Json<serde_json::Value> {
    let cfg = UserConfig::load();
    let (provider, api_url, model, saved_key) = match &cfg {
        Some(c) => (
            c.provider.clone(),
            c.api_url.clone(),
            c.model.clone(),
            c.api_key.as_deref().map(|k| !k.trim().is_empty()).unwrap_or(false),
        ),
        None => (String::new(), String::new(), String::new(), false),
    };
    let has_key = saved_key || (!api_url.is_empty() && env_key_for(&api_url).is_some());
    Json(serde_json::json!({
        "configured": cfg.is_some(),
        "provider": provider,
        "api_url": api_url,
        "model": model,
        "has_key": has_key,
        "workspace": default_workspace().display().to_string(),
        "classifier": classifier_status(),
        "env_providers": env_providers(),
        "version": env!("CARGO_PKG_VERSION"),
    }))
}

/// POST /v1/chat/config: save provider/model/key to ~/.ethos/config.json,
/// the same file `ethos tui` -> /connect writes.
pub async fn save_chat_config(Json(req): Json<SaveConfigRequest>) -> Response {
    let mut cfg = UserConfig::load().unwrap_or_default();
    // A saved key belongs to its provider: switching providers without a
    // new key falls back to the environment (.env) instead of reusing it.
    if cfg.provider != req.provider && req.api_key.is_none() {
        cfg.api_key = None;
    }
    cfg.provider = req.provider;
    cfg.api_url = req.api_url;
    cfg.model = req.model;
    if let Some(k) = req.api_key {
        let k = k.trim().to_string();
        cfg.api_key = if k.is_empty() { None } else { Some(k) };
    }
    match cfg.save() {
        Ok(()) => Json(serde_json::json!({ "status": "saved" })).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

fn excerpt(v: &serde_json::Value, max: usize) -> String {
    let s = match v {
        serde_json::Value::String(s) => s.clone(),
        serde_json::Value::Null => String::new(),
        other => other.to_string(),
    };
    if s.chars().count() > max {
        format!("{}…", s.chars().take(max).collect::<String>())
    } else {
        s
    }
}

/// POST /v1/chat: one agent turn, streamed as SSE `data:` JSON events:
/// `start`, `thinking`, `tool_call`, `tool_result`, `done`, `error`.
pub async fn chat(State(app): State<AppState>, Json(req): Json<ChatRequest>) -> Response {
    let saved = UserConfig::load();
    let api_url = req
        .api_url
        .clone()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| saved.as_ref().map(|c| c.api_url.clone()))
        .unwrap_or_else(|| "http://localhost:11434/v1".to_string());
    let model = req
        .model
        .clone()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| saved.as_ref().map(|c| c.model.clone()))
        .unwrap_or_else(|| "qwen2.5-coder".to_string());
    let provider = req
        .provider
        .clone()
        .or_else(|| saved.as_ref().map(|c| c.provider.clone()))
        .unwrap_or_else(|| "auto".to_string());
    let key = saved
        .as_ref()
        .filter(|c| c.api_url.trim_end_matches('/') == api_url.trim_end_matches('/'))
        .and_then(|c| c.api_key.clone())
        .filter(|k| !k.trim().is_empty())
        .or_else(|| env_key_for(&api_url));

    let workspace = req
        .workspace
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(default_workspace);
    if !workspace.is_dir() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": format!("folder not found: {}", workspace.display()) })),
        )
            .into_response();
    }

    let driver = match crate::aci::drivers::driver_for(&provider, &api_url, key, &model) {
        Ok(d) => d,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": e.to_string() })),
            )
                .into_response()
        }
    };
    let mut harness = match ACIHarness::new_with_dir(&workspace) {
        Ok(h) => h,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "error": e.to_string() })),
            )
                .into_response()
        }
    };

    let (out_tx, out_rx) = tokio::sync::mpsc::unbounded_channel::<serde_json::Value>();
    let (ev_tx, mut ev_rx) = tokio::sync::mpsc::unbounded_channel::<LoopEvent>();
    let _ = out_tx.send(serde_json::json!({
        "type": "start", "model": model, "api_url": api_url,
        "workspace": workspace.display().to_string(),
    }));

    // Translate loop events into UI events (and feed the Overview metrics).
    let fwd = out_tx.clone();
    let metrics = app.metrics.clone();
    tokio::spawn(async move {
        while let Some(ev) = ev_rx.recv().await {
            if let LoopEvent::ToolResult { trace, error, .. } = &ev {
                metrics.increment_steps(1);
                if matches!(trace.outcome, StepOutcome::Blocked) {
                    if trace.rule_id.as_deref().unwrap_or("").contains("OUROBOROS") {
                        metrics.record_wall_trip("ouroboros");
                    }
                    metrics.record_audit_event(AuditEvent {
                        id: uuid::Uuid::new_v4().to_string(),
                        timestamp: chrono::Utc::now().timestamp_millis() as f64 / 1000.0,
                        event_type: "POLICY_BLOCK".to_string(),
                        action: trace.tool.clone().unwrap_or_default(),
                        caller: "chat".to_string(),
                        details: serde_json::json!({ "rule_id": trace.rule_id, "arguments": trace.arguments, "reason": error }),
                    });
                }
            }
            let v = match ev {
                LoopEvent::Thinking { step } => serde_json::json!({ "type": "thinking", "step": step }),
                LoopEvent::ToolCall { step, name, arguments } => serde_json::json!({
                    "type": "tool_call", "step": step, "name": name, "arguments": arguments,
                }),
                LoopEvent::ToolResult { trace, output, error, diff } => serde_json::json!({
                    "type": "tool_result",
                    "step": trace.step,
                    "tool": trace.tool,
                    "arguments": trace.arguments,
                    "status": trace.status,
                    "blocked": matches!(trace.outcome, StepOutcome::Blocked),
                    "outcome": format!("{:?}", trace.outcome),
                    "rule_id": trace.rule_id,
                    "output": excerpt(&output, 1500),
                    "error": error,
                    "diff": diff.map(|d| serde_json::json!({ "path": d.path, "before": excerpt(&serde_json::Value::String(d.before), 4000), "after": excerpt(&serde_json::Value::String(d.after), 4000) })),
                }),
                LoopEvent::Finished { .. } => continue,
            };
            if fwd.send(v).is_err() {
                break;
            }
        }
    });

    let message = req.message.clone();
    let prior = req.history.clone();
    let max_steps = req.max_steps.unwrap_or(15).clamp(1, 40);
    let done_metrics = app.metrics.clone();
    tokio::spawn(async move {
        let cfg = LoopConfig {
            prior_history: prior,
            events: Some(ev_tx),
            ..Default::default()
        };
        let mut agent = AgentLoop::new(max_steps);
        let result = agent
            .run_configured(&mut harness, driver.as_ref(), &message, &cfg)
            .await;
        let stop = match &result.stop_reason {
            crate::aci::agent_loop::AgentStopReason::Error(e) => {
                let _ = out_tx.send(serde_json::json!({ "type": "error", "message": e }));
                "error".to_string()
            }
            other => format!("{:?}", other),
        };
        let blocked = result
            .trace
            .iter()
            .filter(|t| matches!(t.outcome, StepOutcome::Blocked))
            .count();
        let flags = result
            .history
            .iter()
            .filter(|m| m.role == crate::aci::agent_loop::AgentRole::Tool && (m.content.contains("PromptInjectScanner") || m.content.contains("SemanticGuard")))
            .count();
        for _ in 0..flags {
            done_metrics.record_wall_trip("promptinject");
        }
        let history: Vec<AgentMessage> = result
            .history
            .into_iter()
            .filter(|m| m.role != crate::aci::agent_loop::AgentRole::System)
            .collect();
        let _ = out_tx.send(serde_json::json!({
            "type": "done",
            "summary": result.final_summary,
            "stop_reason": stop,
            "steps": result.total_steps,
            "violations": result.taint_violations,
            "blocked": blocked,
            "history": history,
        }));
    });

    let stream = UnboundedReceiverStream::new(out_rx)
        .map(|v| Ok::<Event, Infallible>(Event::default().data(v.to_string())));
    Sse::new(stream).keep_alive(KeepAlive::default()).into_response()
}
