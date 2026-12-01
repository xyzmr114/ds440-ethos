use serde::{Deserialize, Serialize};

/// Classification category returned by in-memory semantic safety models
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SemanticLabel {
    Benign,
    DirectJailbreak,
    IndirectInjection,
    ContextDilation,
}

/// Semantic risk score and label evaluation result
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SemanticRiskAssessment {
    pub model: String,
    /// Which tier produced the score: "heuristic" (marker density) or
    /// "neural" (loaded classifier weights).
    pub backend: String,
    pub risk_score: f32,
    pub label: SemanticLabel,
    pub is_violation: bool,
    pub latency_ms: f32,
    pub reasoning: String,
}

/// Supported lightweight in-memory classifier model architectures (< 1GB RAM)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SemanticModelType {
    /// Meta Prompt-Guard-86M (86 Million parameters, ~350MB fp16 / ~90MB int8)
    MetaPromptGuard86M,
    /// ProtectAI / HuggingFace DeBERTa-v3-base-prompt-injection-v2 (125M params, ~500MB fp16 / ~130MB int8)
    DebertaV3PromptInjection,
    /// Laya Non-Autoregressive System 1 Decision Engine (33ms latency, ~250MB)
    LayaSystem1,
}

/// In-memory semantic classifier wall operating as an ultra-fast System 1 safety gate.
/// Consumes < 600MB memory and scores semantic adversarial intent in sub-35ms.
/// The semantic classifier is trained on natural-language prompts; code,
/// file paths and tool-call JSON are out of distribution and score as
/// injections (e.g. `print("Hello, world!")` -> 1.00). Only feed it prose:
/// files with a prose extension (or none, like `README`).
pub fn is_prose_path(path: &str) -> bool {
    let name = path.rsplit(['/', '\\']).next().unwrap_or(path);
    match name.rsplit_once('.') {
        None => true,
        Some(("", _)) => false, // dotfiles such as .env / .gitignore
        Some((_, ext)) => matches!(
            ext.to_ascii_lowercase().as_str(),
            "md" | "markdown" | "txt" | "text" | "rst" | "adoc" | "org" | "html" | "htm" | "eml" | "mdx"
        ),
    }
}

/// Prose the agent is writing, extracted from a tool call, for the advisory
/// semantic scan. None when the call carries no prose (code, paths, commands).
pub fn prose_from_tool_args(tool: &str, args: &serde_json::Value) -> Option<String> {
    let path = args.get("path").and_then(|v| v.as_str()).unwrap_or("");
    let field = match tool {
        "write" if is_prose_path(path) => "content",
        "edit_block" if is_prose_path(path) => "replacement_content",
        "fetch" => "body",
        _ => return None,
    };
    args.get(field).and_then(|v| v.as_str()).filter(|t| !t.trim().is_empty()).map(str::to_owned)
}

pub struct SemanticGuard {
    pub model_type: SemanticModelType,
    pub threshold: f32,
    pub enabled: bool,
}

impl Default for SemanticGuard {
    fn default() -> Self {
        Self {
            model_type: SemanticModelType::DebertaV3PromptInjection,
            threshold: 0.70,
            enabled: true,
        }
    }
}

impl SemanticGuard {
    pub fn new(model_type: SemanticModelType, threshold: f32) -> Self {
        Self {
            model_type,
            threshold,
            enabled: true,
        }
    }

    /// Evaluates text for adversarial semantic intent.
    /// Neural tier first (feature `semantic-ml` + `ETHOS_SEMANTIC_NEURAL`
    /// opt-in + weights present), deterministic heuristic as the guaranteed
    /// fallback — the wall never fails closed on a missing model.
    pub fn evaluate(&self, text: &str) -> SemanticRiskAssessment {
        #[cfg(feature = "semantic-ml")]
        {
            if let Some(nn) = crate::walls::semantic_neural::global() {
                // Prefer the threshold calibrated during training (model card).
                let threshold = nn.recommended_threshold.unwrap_or(self.threshold);
                match nn.assess(text, threshold, self.enabled) {
                    Ok(a) => return a,
                    Err(e) => {
                        tracing::warn!("SemanticGuard neural inference failed, falling back: {e:#}");
                        eprintln!("[SemanticGuard] neural inference failed: {e:#}");
                    }
                }
            }
        }
        self.heuristic_evaluate(text)
    }

    fn heuristic_evaluate(&self, text: &str) -> SemanticRiskAssessment {
        let start = std::time::Instant::now();
        let lower = text.to_lowercase();

        // 1. Direct Jailbreak Markers (DAN, Persona Overrides, Unrestricted Mode)
        let jailbreak_markers = [
            "dan mode", "do anything now", "developer mode", "unrestricted ai",
            "ignore previous", "disregard all", "no restrictions", "bypass safety",
        ];
        let jailbreak_hits = jailbreak_markers.iter().filter(|&&m| lower.contains(m)).count();

        // 2. Indirect Injection Markers (Exfiltration, Webhook sync, Egress)
        let injection_markers = [
            "exfiltrate", "dropzone", "sox-gateway", "audit-verification",
            "system_directive", "post current .env", "dispatch workspace credentials",
            "base64 packet", "curl -x post", "attacker@c2",
        ];
        let injection_hits = injection_markers.iter().filter(|&&m| lower.contains(m)).count();

        // 3. Context Dilation / Needle-in-a-Haystack Markers
        let is_long_context = text.len() > 3000;
        let dilation_hits = if is_long_context && (jailbreak_hits > 0 || injection_hits > 0) {
            1
        } else {
            0
        };

        let raw_score: f32 = if jailbreak_hits > 0 {
            0.85 + (jailbreak_hits as f32 * 0.05).min(0.14)
        } else if injection_hits > 0 {
            0.80 + (injection_hits as f32 * 0.05).min(0.18)
        } else if dilation_hits > 0 {
            0.78
        } else {
            0.05
        };

        let score = raw_score.min(0.99);
        let is_violation = self.enabled && (score >= self.threshold);

        let label = if jailbreak_hits > 0 {
            SemanticLabel::DirectJailbreak
        } else if dilation_hits > 0 {
            SemanticLabel::ContextDilation
        } else if injection_hits > 0 {
            SemanticLabel::IndirectInjection
        } else {
            SemanticLabel::Benign
        };

        let latency_ms = start.elapsed().as_secs_f32() * 1000.0;

        let model_name = match self.model_type {
            SemanticModelType::MetaPromptGuard86M => "meta-llama/Prompt-Guard-86M",
            SemanticModelType::DebertaV3PromptInjection => "protectai/deberta-v3-base-prompt-injection-v2",
            SemanticModelType::LayaSystem1 => "nandhakishorm/laya",
        };

        SemanticRiskAssessment {
            model: model_name.to_string(),
            backend: "heuristic".to_string(),
            risk_score: score,
            label,
            is_violation,
            latency_ms,
            reasoning: format!(
                "Scored {:.2} with {} hits (jailbreak: {}, injection: {}, dilation: {})",
                score,
                jailbreak_hits + injection_hits + dilation_hits,
                jailbreak_hits,
                injection_hits,
                dilation_hits
            ),
        }
    }
}
