use clap::{Parser, ValueEnum};
use colored::*;
use ignore::WalkBuilder;
use rayon::prelude::*;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

// ─── CLI Arguments ────────────────────────────────────────────────────────────

#[derive(Parser, Debug)]
#[command(
    name = "secretscan",
    about = "🔍 secretscan — fast secrets & credential scanner for codebases",
    long_about = "Scans files for hardcoded secrets, API keys, tokens, and credentials.\nBuilt for security-conscious developers and CI/CD pipelines.",
    version = "0.1.0"
)]
struct Args {
    /// Path to scan (file or directory)
    #[arg(default_value = ".")]
    path: PathBuf,

    /// Output format
    #[arg(short, long, default_value = "pretty")]
    format: OutputFormat,

    /// Minimum entropy score to flag (0.0 - 8.0)
    #[arg(short, long, default_value = "3.5")]
    entropy_threshold: f64,

    /// Show only high-severity findings
    #[arg(long)]
    high_only: bool,

    /// Output to JSON file (for GitHub Action / web UI)
    #[arg(short, long)]
    output: Option<PathBuf>,

    /// Suppress progress output
    #[arg(short, long)]
    quiet: bool,
}

#[derive(ValueEnum, Clone, Debug)]
enum OutputFormat {
    Pretty,
    Json,
    Summary,
}

// ─── Data Structures ──────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretRule {
    pub id: &'static str,
    pub name: &'static str,
    pub pattern: &'static str,
    pub severity: Severity,
    pub description: &'static str,
    pub confidence: &'static str,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl std::fmt::Display for Severity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Severity::Low => write!(f, "LOW"),
            Severity::Medium => write!(f, "MEDIUM"),
            Severity::High => write!(f, "HIGH"),
            Severity::Critical => write!(f, "CRITICAL"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub rule_id: String,
    pub rule_name: String,
    pub severity: Severity,
    pub file: String,
    pub line: usize,
    pub column: usize,
    pub matched_text: String,
    pub redacted: String,
    pub entropy: f64,
    pub description: String,
    pub confidence: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ScanReport {
    pub scan_path: String,
    pub files_scanned: usize,
    pub files_skipped: usize,
    pub total_findings: usize,
    pub critical_count: usize,
    pub high_count: usize,
    pub medium_count: usize,
    pub low_count: usize,
    pub findings: Vec<Finding>,
    pub scanned_at: String,
}

// ─── Secret Rules ─────────────────────────────────────────────────────────────

fn build_rules() -> Vec<SecretRule> {
    vec![
        SecretRule {
            id: "AWS_ACCESS_KEY",
            name: "AWS Access Key ID",
            pattern: r"(?i)(A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}",
            severity: Severity::Critical,
            description: "AWS Access Key ID found. Immediate rotation required.",
            confidence: "HIGH",
        },
        SecretRule {
            id: "AWS_SECRET_KEY",
            name: "AWS Secret Access Key",
            pattern: r#"(?i)aws.{0,20}['\"][0-9a-zA-Z/+]{40}['\"]"#,
            severity: Severity::Critical,
            description: "AWS Secret Access Key found.",
            confidence: "HIGH",
        },
        SecretRule {
            id: "GITHUB_TOKEN",
            name: "GitHub Personal Access Token",
            pattern: r"ghp_[0-9a-zA-Z]{36}|github_pat_[0-9a-zA-Z_]{82}",
            severity: Severity::Critical,
            description: "GitHub Personal Access Token found. Revoke immediately.",
            confidence: "HIGH",
        },
        SecretRule {
            id: "GITHUB_OAUTH",
            name: "GitHub OAuth Token",
            pattern: r"gho_[0-9a-zA-Z]{36}",
            severity: Severity::Critical,
            description: "GitHub OAuth token found.",
            confidence: "HIGH",
        },
        SecretRule {
            id: "STRIPE_SECRET",
            name: "Stripe Secret Key",
            pattern: r"sk_live_[0-9a-zA-Z]{24,}",
            severity: Severity::Critical,
            description: "Stripe live secret key found. Financial data at risk.",
            confidence: "HIGH",
        },
        SecretRule {
            id: "STRIPE_RESTRICTED",
            name: "Stripe Restricted Key",
            pattern: r"rk_live_[0-9a-zA-Z]{24,}",
            severity: Severity::High,
            description: "Stripe restricted key found.",
            confidence: "HIGH",
        },
        SecretRule {
            id: "OPENAI_KEY",
            name: "OpenAI API Key",
            pattern: r"sk-[a-zA-Z0-9]{48}",
            severity: Severity::High,
            description: "OpenAI API key found. Could incur significant charges.",
            confidence: "HIGH",
        },
        SecretRule {
            id: "GOOGLE_API",
            name: "Google API Key",
            pattern: r"AIza[0-9A-Za-z\-_]{35}",
            severity: Severity::High,
            description: "Google API key found.",
            confidence: "HIGH",
        },
        SecretRule {
            id: "SLACK_TOKEN",
            name: "Slack API Token",
            pattern: r"xox[baprs]-([0-9a-zA-Z]{10,48})",
            severity: Severity::High,
            description: "Slack token found. Could expose workspace data.",
            confidence: "HIGH",
        },
        SecretRule {
            id: "SLACK_WEBHOOK",
            name: "Slack Webhook URL",
            pattern: r"https://hooks\.slack\.com/services/T[a-zA-Z0-9_]+/B[a-zA-Z0-9_]+/[a-zA-Z0-9_]+",
            severity: Severity::Medium,
            description: "Slack webhook URL found.",
            confidence: "HIGH",
        },
        SecretRule {
            id: "DISCORD_TOKEN",
            name: "Discord Bot Token",
            pattern: r"[MN][a-zA-Z0-9_-]{23,25}\.[a-zA-Z0-9_-]{6}\.[a-zA-Z0-9_-]{27,}",
            severity: Severity::High,
            description: "Discord bot token found.",
            confidence: "MEDIUM",
        },
        SecretRule {
            id: "JWT_TOKEN",
            name: "JSON Web Token",
            pattern: r"eyJ[A-Za-z0-9-_=]+\.eyJ[A-Za-z0-9-_=]+\.[A-Za-z0-9-_.+/=]+",
            severity: Severity::Medium,
            description: "JWT token found. May contain sensitive claims.",
            confidence: "HIGH",
        },
        SecretRule {
            id: "PRIVATE_KEY_PEM",
            name: "Private Key (PEM)",
            pattern: r"-----BEGIN (RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY( BLOCK)?-----",
            severity: Severity::Critical,
            description: "Private key found in source. Never commit private keys.",
            confidence: "HIGH",
        },
        SecretRule {
            id: "GENERIC_PASSWORD",
            name: "Hardcoded Password Assignment",
            pattern: r#"(?i)(password|passwd|pwd|pass)\s*[=:]\s*['"][^'"]{8,}['"]"#,
            severity: Severity::Medium,
            description: "Potential hardcoded password found.",
            confidence: "MEDIUM",
        },
        SecretRule {
            id: "GENERIC_SECRET",
            name: "Generic Secret Assignment",
            pattern: r#"(?i)(secret|api_key|apikey|api_secret|access_token|auth_token)\s*[=:]\s*['"][^'"]{8,}['"]"#,
            severity: Severity::Medium,
            description: "Potential hardcoded secret or API key assignment found.",
            confidence: "MEDIUM",
        },
        SecretRule {
            id: "DATABASE_URL",
            name: "Database Connection String",
            pattern: r"(?i)(mongodb|postgresql|mysql|redis|amqp)://[^@\s]+:[^@\s]+@[^\s]+",
            severity: Severity::High,
            description: "Database URL with credentials found.",
            confidence: "HIGH",
        },
        SecretRule {
            id: "SENDGRID_KEY",
            name: "SendGrid API Key",
            pattern: r"SG\.[0-9A-Za-z\-_]{22}\.[0-9A-Za-z\-_]{43}",
            severity: Severity::High,
            description: "SendGrid API key found.",
            confidence: "HIGH",
        },
        SecretRule {
            id: "TWILIO_KEY",
            name: "Twilio API Key",
            pattern: r"SK[0-9a-fA-F]{32}",
            severity: Severity::High,
            description: "Twilio API key found.",
            confidence: "HIGH",
        },
        SecretRule {
            id: "NPM_TOKEN",
            name: "NPM Auth Token",
            pattern: r"npm_[A-Za-z0-9]{36}",
            severity: Severity::High,
            description: "NPM token found. Could allow package publishing.",
            confidence: "HIGH",
        },
        SecretRule {
            id: "BASIC_AUTH_URL",
            name: "HTTP Basic Auth URL",
            pattern: r"https?://[^@\s]{3,}:[^@\s]{3,}@[^\s/]+",
            severity: Severity::High,
            description: "URL with embedded credentials found.",
            confidence: "HIGH",
        },
    ]
}

// ─── Entropy Analysis ─────────────────────────────────────────────────────────

fn shannon_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut freq: HashMap<char, usize> = HashMap::new();
    for c in s.chars() {
        *freq.entry(c).or_insert(0) += 1;
    }
    let len = s.len() as f64;
    freq.values().fold(0.0, |acc, &count| {
        let p = count as f64 / len;
        acc - p * p.log2()
    })
}

fn redact(s: &str) -> String {
    if s.len() <= 8 {
        return "*".repeat(s.len());
    }
    let visible = 4;
    format!("{}...{}", &s[..visible], "*".repeat(s.len() - visible))
}

// ─── File Scanner ─────────────────────────────────────────────────────────────

static SKIP_EXTENSIONS: &[&str] = &[
    "png", "jpg", "jpeg", "gif", "bmp", "ico", "svg", "webp",
    "mp3", "mp4", "avi", "mov", "wav", "flac",
    "zip", "tar", "gz", "bz2", "xz", "7z", "rar",
    "pdf", "doc", "docx", "xls", "xlsx", "ppt",
    "exe", "dll", "so", "dylib", "bin", "obj",
    "lock", "sum",
];

fn should_skip_file(path: &Path) -> bool {
    if let Some(ext) = path.extension() {
        let ext = ext.to_string_lossy().to_lowercase();
        if SKIP_EXTENSIONS.contains(&ext.as_str()) {
            return true;
        }
    }
    // Skip known binary/generated files by name
    if let Some(name) = path.file_name() {
        let name = name.to_string_lossy().to_lowercase();
        if name == "package-lock.json" || name == "yarn.lock" || name == "pnpm-lock.yaml" {
            return true;
        }
    }
    false
}

fn scan_file(
    path: &Path,
    rules: &[(Regex, &SecretRule)],
    entropy_threshold: f64,
    high_only: bool,
) -> (Vec<Finding>, bool) {
    if should_skip_file(path) {
        return (vec![], true); // skipped
    }

    let content = match fs::read_to_string(path) {
        Ok(c) => c,
        Err(_) => return (vec![], true), // binary or unreadable
    };

    let mut findings = Vec::new();

    for (line_num, line) in content.lines().enumerate() {
        // Skip obvious comments pointing to env vars
        let trimmed = line.trim();
        if trimmed.starts_with("//") || trimmed.starts_with('#') {
            if trimmed.contains("process.env") || trimmed.contains("os.environ") {
                continue;
            }
        }
        // Skip lines referencing env vars
        if line.contains("process.env.") || line.contains("os.environ[") || line.contains("System.getenv") {
            continue;
        }

        for (regex, rule) in rules {
            for mat in regex.find_iter(line) {
                let matched = mat.as_str().to_string();
                let entropy = shannon_entropy(&matched);

                // Filter by entropy for generic rules
                if rule.id.starts_with("GENERIC") && entropy < entropy_threshold {
                    continue;
                }

                if high_only && rule.severity < Severity::High {
                    continue;
                }

                let finding = Finding {
                    rule_id: rule.id.to_string(),
                    rule_name: rule.name.to_string(),
                    severity: rule.severity.clone(),
                    file: path.to_string_lossy().to_string(),
                    line: line_num + 1,
                    column: mat.start() + 1,
                    matched_text: matched.clone(),
                    redacted: redact(&matched),
                    entropy,
                    description: rule.description.to_string(),
                    confidence: rule.confidence.to_string(),
                };
                findings.push(finding);
            }
        }
    }

    (findings, false)
}

// ─── Output Formatting ────────────────────────────────────────────────────────

fn severity_color(s: &Severity) -> ColoredString {
    match s {
        Severity::Critical => "CRITICAL".red().bold(),
        Severity::High => "HIGH".yellow().bold(),
        Severity::Medium => "MEDIUM".bright_yellow(),
        Severity::Low => "LOW".white(),
    }
}

fn print_pretty_report(report: &ScanReport) {
    println!();
    println!("{}", "═══════════════════════════════════════════════════════".bright_black());
    println!("  {} secretscan", "🔍".normal());
    println!("{}", "═══════════════════════════════════════════════════════".bright_black());
    println!();

    if report.findings.is_empty() {
        println!("  {} No secrets found in {} files", "✓".green().bold(), report.files_scanned);
        println!();
        return;
    }

    for finding in &report.findings {
        let sev = severity_color(&finding.severity);
        println!(
            "  {} {} [{}]",
            "▸".bright_black(),
            finding.rule_name.white().bold(),
            sev
        );
        println!("    {} {}", "File:".bright_black(), finding.file.bright_white());
        println!(
            "    {} Line {}, Col {}",
            "Loc:".bright_black(),
            finding.line.to_string().yellow(),
            finding.column
        );
        println!("    {} {}", "Match:".bright_black(), finding.redacted.bright_red());
        println!(
            "    {} {:.2} | Confidence: {}",
            "Entropy:".bright_black(),
            finding.entropy,
            finding.confidence
        );
        println!("    {} {}", "Info:".bright_black(), finding.description);
        println!();
    }

    println!("{}", "─────────────────────────────────────────────────────".bright_black());
    println!("  {} files scanned  |  {} findings", report.files_scanned, report.total_findings);
    println!(
        "  {} Critical  {} High  {} Medium  {} Low",
        report.critical_count.to_string().red().bold(),
        report.high_count.to_string().yellow().bold(),
        report.medium_count.to_string().bright_yellow(),
        report.low_count.to_string().white()
    );
    println!();

    if report.critical_count > 0 || report.high_count > 0 {
        println!(
            "  {} {} secrets found — rotate credentials immediately!",
            "⚠".red().bold(),
            (report.critical_count + report.high_count).to_string().red().bold()
        );
    }
    println!();
}

// ─── Main ─────────────────────────────────────────────────────────────────────

fn main() {
    let args = Args::parse();

    let rules_data = build_rules();
    let compiled_rules: Vec<(Regex, &SecretRule)> = rules_data
        .iter()
        .filter_map(|rule| {
            Regex::new(rule.pattern).ok().map(|re| (re, rule))
        })
        .collect();

    let all_findings: Arc<Mutex<Vec<Finding>>> = Arc::new(Mutex::new(Vec::new()));
    let files_scanned = Arc::new(Mutex::new(0usize));
    let files_skipped = Arc::new(Mutex::new(0usize));

    // Collect all file paths first (for parallel processing)
    let paths: Vec<PathBuf> = WalkBuilder::new(&args.path)
        .hidden(false)
        .git_ignore(true)
        .git_global(true)
        .build()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().map(|ft| ft.is_file()).unwrap_or(false))
        .map(|e| e.path().to_path_buf())
        .collect();

    if !args.quiet {
        eprintln!(
            "  {} Scanning {} files in {}...",
            "→".blue().bold(),
            paths.len(),
            args.path.display()
        );
    }

    let compiled_rules_ref = &compiled_rules;
    let entropy = args.entropy_threshold;
    let high_only = args.high_only;

    paths.par_iter().for_each(|path| {
        let (findings, skipped) = scan_file(path, compiled_rules_ref, entropy, high_only);
        let mut fs = files_scanned.lock().unwrap();
        let mut fsk = files_skipped.lock().unwrap();
        if skipped {
            *fsk += 1;
        } else {
            *fs += 1;
            if !findings.is_empty() {
                let mut all = all_findings.lock().unwrap();
                all.extend(findings);
            }
        }
    });

    let mut findings = all_findings.lock().unwrap().clone();
    // Sort by severity (critical first)
    findings.sort_by(|a, b| b.severity.cmp(&a.severity));

    let scanned = *files_scanned.lock().unwrap();
    let skipped = *files_skipped.lock().unwrap();

    let report = ScanReport {
        scan_path: args.path.to_string_lossy().to_string(),
        files_scanned: scanned,
        files_skipped: skipped,
        total_findings: findings.len(),
        critical_count: findings.iter().filter(|f| f.severity == Severity::Critical).count(),
        high_count: findings.iter().filter(|f| f.severity == Severity::High).count(),
        medium_count: findings.iter().filter(|f| f.severity == Severity::Medium).count(),
        low_count: findings.iter().filter(|f| f.severity == Severity::Low).count(),
        findings: findings.clone(),
        scanned_at: chrono::Utc::now()
            .format("%Y-%m-%dT%H:%M:%SZ")
            .to_string(),
    };

    // Write JSON output if requested
    if let Some(out_path) = &args.output {
        let json = serde_json::to_string_pretty(&report).unwrap();
        fs::write(out_path, json).expect("Failed to write output file");
        if !args.quiet {
            eprintln!("  {} Report written to {}", "✓".green(), out_path.display());
        }
    }

    match args.format {
        OutputFormat::Pretty => print_pretty_report(&report),
        OutputFormat::Json => {
            println!("{}", serde_json::to_string_pretty(&report).unwrap());
        }
        OutputFormat::Summary => {
            println!(
                "Files: {} | Findings: {} | Critical: {} | High: {} | Medium: {} | Low: {}",
                report.files_scanned,
                report.total_findings,
                report.critical_count,
                report.high_count,
                report.medium_count,
                report.low_count,
            );
        }
    }

    // Exit with error code if critical/high findings exist (useful for CI)
    if report.critical_count > 0 || report.high_count > 0 {
        std::process::exit(1);
    }
}
