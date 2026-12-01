//! Chooses which disposable sandbox runs a command, and keeps concurrent
//! sandboxes inside a memory budget so the host never runs out of RAM.
//!
//! Engines:
//! - gVisor (`runsc` under Docker): user-space kernel, ~0.5 s start. Default
//!   for writing and running your own code.
//! - MicroVM (Firecracker): its own guest kernel behind hardware
//!   virtualization, ~1.7 s start under nested virt. Used when the command
//!   handles material from outside the trust boundary.
//!
//! Trust tiers (from git history of the workspace):
//! - solo: only you have committed (or not a git repo). Your code runs in gVisor.
//! - team: other people have committed. Running their code (build/test tools,
//!   or files whose last commit is someone else's) moves to a microVM.
use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    process::Command,
    sync::{Condvar, Mutex, OnceLock},
    time::{Duration, Instant},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Engine {
    Gvisor,
    MicroVm,
}

impl Engine {
    pub fn label(self) -> &'static str {
        match self {
            Engine::Gvisor => "gvisor",
            Engine::MicroVm => "microvm",
        }
    }
}

/// What the harness knows about the session when a command is about to run.
#[derive(Debug, Clone, Default)]
pub struct ExecHint {
    /// Content from the web, an image attachment or another untrusted feed
    /// (taint tag UntrustedWeb) is in the session.
    pub external_content: bool,
    /// The agent opened outside documents (PDF, HTML, email, office, images,
    /// archives) this session.
    pub documents_opened: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Tier {
    Solo,
    Team { authors: usize },
}

impl Tier {
    pub fn label(&self) -> String {
        match self {
            Tier::Solo => "solo".into(),
            Tier::Team { authors } => format!("team ({authors} authors)"),
        }
    }
}

const DOCUMENT_EXTENSIONS: &[&str] = &[
    "pdf", "html", "htm", "eml", "msg", "mht", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "odt",
    "rtf", "epub", "png", "jpg", "jpeg", "gif", "webp", "bmp", "tif", "tiff", "svg", "zip", "tar",
    "gz", "tgz", "7z", "rar", "xz", "bz2",
];

/// Programs that execute code from the repository (build scripts, test
/// suites, package install hooks).
const REPO_CODE_RUNNERS: &[&str] = &[
    "make", "cmake", "npm", "npx", "pnpm", "yarn", "bun", "node", "deno", "pip", "pip3", "pytest",
    "tox", "nox", "cargo", "go", "mvn", "gradle", "gradlew", "bundle", "rake", "composer", "dotnet",
];

pub fn is_document_path(path: &str) -> bool {
    let name = path.rsplit(['/', '\\']).next().unwrap_or(path);
    name.rsplit_once('.')
        .is_some_and(|(stem, ext)| !stem.is_empty() && DOCUMENT_EXTENSIONS.contains(&ext.to_ascii_lowercase().as_str()))
}

fn stem(program: &str) -> String {
    let name = program.rsplit(['/', '\\']).next().unwrap_or(program).to_ascii_lowercase();
    name.strip_suffix(".exe").unwrap_or(&name).to_string()
}

fn git(root: &Path, args: &[&str]) -> Option<String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(args)
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

fn owner_email(root: &Path) -> Option<String> {
    git(root, &["config", "user.email"]).map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty())
}

/// Workspace trust tier, cached for 30 s per root.
pub fn workspace_tier(root: &Path) -> Tier {
    static CACHE: OnceLock<Mutex<HashMap<PathBuf, (Instant, Tier)>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Some((at, tier)) = cache.lock().unwrap().get(root) {
        if at.elapsed() < Duration::from_secs(30) {
            return tier.clone();
        }
    }
    let tier = compute_tier(root);
    cache.lock().unwrap().insert(root.to_path_buf(), (Instant::now(), tier.clone()));
    tier
}

fn compute_tier(root: &Path) -> Tier {
    match git(root, &["log", "--format=%ae", "-n", "2000"]) {
        Some(log) => {
            let mut authors: Vec<String> = log.lines().map(|l| l.trim().to_ascii_lowercase()).filter(|l| !l.is_empty()).collect();
            authors.sort();
            authors.dedup();
            let owner = owner_email(root);
            let others = authors.iter().filter(|a| Some(*a) != owner.as_ref()).count();
            // Solo when every commit is yours (or there is a single author and
            // no owner email configured to compare against).
            if others == 0 || (owner.is_none() && authors.len() <= 1) {
                Tier::Solo
            } else {
                Tier::Team { authors: authors.len() }
            }
        }
        None => Tier::Solo,
    }
}

/// True when the last commit touching `path` is by someone other than the owner.
fn authored_by_others(root: &Path, path: &str) -> bool {
    let Some(owner) = owner_email(root) else { return false };
    git(root, &["log", "-1", "--format=%ae", "--", path])
        .map(|a| a.trim().to_ascii_lowercase())
        .is_some_and(|a| !a.is_empty() && a != owner)
}

/// Pick the engine for one command. `mode` is the session choice:
/// "gvisor", "microvm" or "auto".
pub fn choose(mode: &str, hint: &ExecHint, root: Option<&Path>, program: &str, args: &[String]) -> (Engine, String) {
    match mode {
        "gvisor" => return (Engine::Gvisor, "you chose gVisor for this chat".into()),
        "microvm" => return (Engine::MicroVm, "you chose microVMs for this chat".into()),
        _ => {}
    }
    let tokens: Vec<&str> = args.iter().flat_map(|a| a.split_whitespace()).collect();
    if let Some(doc) = tokens.iter().find(|t| is_document_path(t.trim_matches(|c| c == '"' || c == '\''))) {
        return (Engine::MicroVm, format!("opens an outside document ({doc})"));
    }
    if let Some(doc) = hint.documents_opened.first() {
        return (Engine::MicroVm, format!("this chat opened an outside document ({doc})"));
    }
    if hint.external_content {
        return (Engine::MicroVm, "this chat contains web or attachment content".into());
    }
    if let Some(root) = root {
        if let Tier::Team { authors } = workspace_tier(root) {
            let runner = stem(program);
            if REPO_CODE_RUNNERS.contains(&runner.as_str()) {
                return (Engine::MicroVm, format!("team repo ({authors} authors): `{runner}` runs code others wrote"));
            }
            let mut candidates: Vec<&str> = tokens.clone();
            candidates.push(program);
            if let Some(f) = candidates.iter().find(|t| root.join(t).is_file() && authored_by_others(root, t)) {
                return (Engine::MicroVm, format!("team repo: {f} was last changed by another author"));
            }
            return (Engine::Gvisor, format!("team repo, your own code ({})", runner));
        }
    }
    (Engine::Gvisor, "coding on your own files".into())
}

/// Memory-weighted admission for concurrent sandboxes. Commands wait in line
/// instead of overcommitting the VM that hosts them.
pub struct Admission {
    used: Mutex<u32>,
    freed: Condvar,
}

pub struct Permit {
    mb: u32,
    pub waited: Duration,
}

impl Drop for Permit {
    fn drop(&mut self) {
        let a = admission();
        let mut used = a.used.lock().unwrap();
        *used = used.saturating_sub(self.mb);
        a.freed.notify_all();
    }
}

fn admission() -> &'static Admission {
    static A: OnceLock<Admission> = OnceLock::new();
    A.get_or_init(|| Admission { used: Mutex::new(0), freed: Condvar::new() })
}

/// Reserve `mb` of the `budget_mb` pool, waiting up to `max_wait`.
pub fn admit(mb: u32, budget_mb: u32, max_wait: Duration) -> Result<Permit, String> {
    let mb = mb.min(budget_mb.max(1));
    let a = admission();
    let start = Instant::now();
    let mut used = a.used.lock().unwrap();
    while *used + mb > budget_mb {
        let left = max_wait.checked_sub(start.elapsed()).ok_or_else(|| {
            format!("SANDBOX_BUSY: waited {}s for {mb} MB of sandbox memory ({}/{budget_mb} MB in use)", max_wait.as_secs(), *used)
        })?;
        used = a.freed.wait_timeout(used, left).unwrap().0;
    }
    *used += mb;
    Ok(Permit { mb, waited: start.elapsed() })
}

/// (in use, budget) for status displays.
pub fn admission_usage() -> u32 {
    *admission().used.lock().unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn documents_are_recognised() {
        assert!(is_document_path("invoice_Q4.pdf") && is_document_path("a/b/mail.EML") && is_document_path("x.tar"));
        assert!(!is_document_path("main.py") && !is_document_path(".env") && !is_document_path("notes.md"));
    }

    #[test]
    fn auto_routing() {
        let none = ExecHint::default();
        assert_eq!(choose("auto", &none, None, "python3", &["hello.py".into()]).0, Engine::Gvisor);
        assert_eq!(choose("auto", &none, None, "pdftotext", &["invoice.pdf".into(), "-".into()]).0, Engine::MicroVm);
        assert_eq!(choose("auto", &none, None, "sh", &["-c".into(), "unzip bundle.zip".into()]).0, Engine::MicroVm);
        let docs = ExecHint { documents_opened: vec!["email.html".into()], ..Default::default() };
        assert_eq!(choose("auto", &docs, None, "python3", &["x.py".into()]).0, Engine::MicroVm);
        let web = ExecHint { external_content: true, ..Default::default() };
        assert_eq!(choose("auto", &web, None, "ls", &[]).0, Engine::MicroVm);
        assert_eq!(choose("gvisor", &docs, None, "cat", &["a.pdf".into()]).0, Engine::Gvisor);
        assert_eq!(choose("microvm", &none, None, "ls", &[]).0, Engine::MicroVm);
    }

    #[test]
    fn admission_queues_instead_of_overcommitting() {
        let budget = 1000;
        let a = admit(600, budget, Duration::from_millis(50)).unwrap();
        // A second 600 MB sandbox does not fit: it must wait, then give up.
        assert!(admit(600, budget, Duration::from_millis(50)).is_err());
        let handle = std::thread::spawn(move || admit(600, budget, Duration::from_secs(5)).map(|p| p.waited));
        std::thread::sleep(Duration::from_millis(100));
        drop(a);
        let waited = handle.join().unwrap().unwrap();
        assert!(waited >= Duration::from_millis(80));
    }

    #[test]
    fn team_tier_from_git_history() {
        let dir = tempfile::tempdir().unwrap();
        let r = dir.path();
        let g = |args: &[&str]| { Command::new("git").arg("-C").arg(r).args(args).output().unwrap(); };
        g(&["init", "-q"]);
        g(&["config", "user.email", "me@example.com"]);
        g(&["config", "user.name", "Me"]);
        std::fs::write(r.join("mine.py"), "print(1)").unwrap();
        g(&["add", "."]);
        g(&["commit", "-qm", "mine"]);
        assert_eq!(compute_tier(r), Tier::Solo);
        std::fs::write(r.join("theirs.py"), "print(2)").unwrap();
        g(&["add", "."]);
        g(&["-c", "user.email=collab@example.com", "-c", "user.name=Collab", "commit", "-qm", "theirs"]);
        assert!(matches!(compute_tier(r), Tier::Team { authors: 2 }));
        // choose() goes through the 30 s cache, which still holds nothing for
        // this canonical path, so it sees the team tier.
        let alias = r.canonicalize().unwrap();
        let none = ExecHint::default();
        assert_eq!(choose("auto", &none, Some(&alias), "python3", &["theirs.py".into()]).0, Engine::MicroVm);
        assert_eq!(choose("auto", &none, Some(&alias), "python3", &["mine.py".into()]).0, Engine::Gvisor);
        assert_eq!(choose("auto", &none, Some(&alias), "pytest", &[]).0, Engine::MicroVm);
    }
}
