// ============================================================================
// MEGALODON DEEP SCAN — Post-Quantum Internet Scorecard
// Copyright (c) 2026 sectio-aurea-q | MEGALODON Research Program
// ============================================================================
//
// Scans the world's top websites and grades their post-quantum readiness.
// Like SSL Labs, but for the quantum era.
//
// Produces a public scorecard showing who is quantum-ready and who is not.
// The kind of report that gets cited by journalists, feared by CISOs,
// and shared on Hacker News.
//
// ============================================================================

use clap::{Parser, Subcommand};
use colored::*;
use serde::{Deserialize, Serialize};
use chrono::Utc;
use indicatif::{ProgressBar, ProgressStyle};
use std::process::Command;

#[derive(Parser)]
#[command(
    name = "megalodon-deepscan",
    version = "0.1.0",
    author = "sectio-aurea-q",
    about = "🦈 MEGALODON DEEP SCAN — Post-Quantum Internet Scorecard",
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,

    #[arg(short, long, global = true)]
    verbose: bool,
}

#[derive(Subcommand)]
enum Commands {
    /// 🌍 Scan top websites for post-quantum readiness
    Scan {
        /// Preset: top10, top50, top100, tech, banks, gov, or custom file path
        #[arg(short, long, default_value = "top50")]
        targets: String,

        /// Timeout per host in seconds
        #[arg(long, default_value = "10")]
        timeout: u64,
    },

    /// 🔍 Deep scan a single target with full analysis
    Deep {
        /// Target hostname
        #[arg(short, long)]
        target: String,
    },

    /// 📊 Generate scorecard report from scan results
    Report {
        /// Input JSON from previous scan
        #[arg(short, long)]
        input: String,

        /// Output format: text, json, html, markdown
        #[arg(short, long, default_value = "html")]
        format: String,
    },

    /// 📋 List available target presets
    List,
}

// ============================================================================
// Scoring & Grading
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ScanResult {
    pub host: String,
    pub ip: Option<String>,
    pub reachable: bool,
    pub tls_version: Option<String>,
    pub cipher_suite: Option<String>,
    pub key_exchange: Option<String>,
    pub cert_subject: Option<String>,
    pub cert_expiry: Option<String>,
    pub cert_sig_algo: Option<String>,
    pub cert_key_type: Option<String>,
    pub cert_key_bits: Option<u32>,
    pub has_post_quantum: bool,
    pub pq_algorithm: Option<String>,
    pub has_forward_secrecy: bool,
    pub has_aead: bool,
    pub grade: Grade,
    pub score: u32,
    pub issues: Vec<String>,
    pub scan_time_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
enum Grade {
    APlus,  // PQ + TLS 1.3 + AEAD + ECDSA + all green
    A,      // TLS 1.3 + AEAD + forward secrecy, no PQ yet
    B,      // TLS 1.2 + good ciphers
    C,      // TLS 1.2 + weak ciphers or RSA key exchange
    D,      // Old TLS or weak certs
    F,      // Critical issues
    X,      // Unreachable / error
}

impl Grade {
    fn label(&self) -> colored::ColoredString {
        match self {
            Grade::APlus => "A+".green().bold(),
            Grade::A => "A".green(),
            Grade::B => "B".yellow(),
            Grade::C => "C".yellow().bold(),
            Grade::D => "D".red(),
            Grade::F => "F".red().bold(),
            Grade::X => "X".dimmed(),
        }
    }

    fn description(&self) -> &str {
        match self {
            Grade::APlus => "QUANTUM READY — Post-quantum key exchange active",
            Grade::A => "EXCELLENT — Modern TLS, not yet quantum-ready",
            Grade::B => "GOOD — Acceptable security, room for improvement",
            Grade::C => "FAIR — Weak configurations detected",
            Grade::D => "POOR — Significant security issues",
            Grade::F => "FAIL — Critical vulnerabilities",
            Grade::X => "UNREACHABLE — Could not connect",
        }
    }
}

impl std::fmt::Display for Grade {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Grade::APlus => write!(f, "A+"),
            Grade::A => write!(f, "A"),
            Grade::B => write!(f, "B"),
            Grade::C => write!(f, "C"),
            Grade::D => write!(f, "D"),
            Grade::F => write!(f, "F"),
            Grade::X => write!(f, "X"),
        }
    }
}

// ============================================================================
// Target presets — the world's biggest websites
// ============================================================================

fn get_targets(preset: &str) -> Vec<String> {
    match preset {
        "top10" => vec![
            "google.com", "youtube.com", "facebook.com", "amazon.com", "microsoft.com",
            "apple.com", "twitter.com", "instagram.com", "linkedin.com", "github.com",
        ],
        "top50" => vec![
            "google.com", "youtube.com", "facebook.com", "amazon.com", "microsoft.com",
            "apple.com", "twitter.com", "instagram.com", "linkedin.com", "github.com",
            "netflix.com", "reddit.com", "whatsapp.com", "openai.com", "cloudflare.com",
            "wikipedia.org", "yahoo.com", "zoom.us", "live.com", "office.com",
            "tiktok.com", "bing.com", "adobe.com", "discord.com", "twitch.tv",
            "paypal.com", "spotify.com", "dropbox.com", "slack.com", "salesforce.com",
            "ebay.com", "wordpress.com", "stackoverflow.com", "docker.com", "gitlab.com",
            "aws.amazon.com", "cloud.google.com", "azure.microsoft.com", "oracle.com", "ibm.com",
            "nvidia.com", "intel.com", "amd.com", "samsung.com", "huawei.com",
            "signal.org", "proton.me", "brave.com", "mozilla.org", "torproject.org",
        ],
        "tech" => vec![
            "google.com", "github.com", "cloudflare.com", "openai.com", "anthropic.com",
            "microsoft.com", "apple.com", "meta.com", "amazon.com", "nvidia.com",
            "docker.com", "gitlab.com", "stackoverflow.com", "mozilla.org", "brave.com",
            "signal.org", "proton.me", "torproject.org", "wireguard.com", "letsencrypt.org",
        ],
        "banks" => vec![
            "chase.com", "bankofamerica.com", "wellsfargo.com", "citibank.com",
            "goldmansachs.com", "jpmorgan.com", "morganstanley.com", "hsbc.com",
            "barclays.com", "deutschebank.com", "ubs.com", "credit-suisse.com",
            "bnpparibas.com", "santander.com", "ing.com",
        ],
        "gov" => vec![
            "usa.gov", "whitehouse.gov", "cia.gov", "nsa.gov", "nist.gov",
            "fbi.gov", "state.gov", "defense.gov", "nasa.gov", "energy.gov",
            "gov.uk", "bundestag.de", "elysee.fr", "governo.it", "gobierno.es",
        ],
        _ => {
            // Try to read as file
            if let Ok(content) = std::fs::read_to_string(preset) {
                return content.lines()
                    .map(|l| l.trim().to_string())
                    .filter(|l| !l.is_empty() && !l.starts_with('#'))
                    .collect();
            } else {
                // Single host
                return vec![preset.to_string()];
            }
        }
    }.iter().map(|s| s.to_string()).collect()
}

// ============================================================================
// TLS Scanner using openssl s_client
// ============================================================================

fn scan_host(host: &str, timeout: u64, verbose: bool) -> ScanResult {
    let start = std::time::Instant::now();
    let addr = format!("{}:443", host);

    let mut result = ScanResult {
        host: host.to_string(),
        ip: None,
        reachable: false,
        tls_version: None,
        cipher_suite: None,
        key_exchange: None,
        cert_subject: None,
        cert_expiry: None,
        cert_sig_algo: None,
        cert_key_type: None,
        cert_key_bits: None,
        has_post_quantum: false,
        pq_algorithm: None,
        has_forward_secrecy: false,
        has_aead: false,
        grade: Grade::X,
        score: 0,
        issues: Vec::new(),
        scan_time_ms: 0,
    };

    // Run openssl s_client with brief output
    let output = Command::new("openssl")
        .args(["s_client", "-connect", &addr, "-servername", host, "-brief"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .output();

    let output = match output {
        Ok(o) => o,
        Err(e) => {
            result.issues.push(format!("Connection failed: {}", e));
            result.scan_time_ms = start.elapsed().as_millis() as u64;
            return result;
        }
    };

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let combined = format!("{}\n{}", stdout, stderr);

    if verbose {
        println!("    {}", combined.dimmed());
    }

    if !combined.contains("CONNECTION ESTABLISHED") && !combined.contains("Protocol version") {
        result.issues.push("TLS connection could not be established".to_string());
        result.scan_time_ms = start.elapsed().as_millis() as u64;
        return result;
    }

    result.reachable = true;

    // Parse IP
    for line in combined.lines() {
        if line.starts_with("Connecting to") {
            result.ip = line.split_whitespace().last().map(|s| s.to_string());
        }
    }

    // Parse TLS version
    if combined.contains("TLSv1.3") {
        result.tls_version = Some("TLS 1.3".to_string());
    } else if combined.contains("TLSv1.2") {
        result.tls_version = Some("TLS 1.2".to_string());
    } else if combined.contains("TLSv1.1") {
        result.tls_version = Some("TLS 1.1".to_string());
        result.issues.push("DEPRECATED: TLS 1.1 is insecure".to_string());
    } else if combined.contains("TLSv1.0") || combined.contains("SSLv3") {
        result.tls_version = Some("TLS 1.0/SSLv3".to_string());
        result.issues.push("CRITICAL: Ancient TLS version".to_string());
    }

    // Parse cipher suite
    for line in combined.lines() {
        if line.contains("Ciphersuite:") || line.contains("Cipher    :") {
            let cipher = line.split(':').last().unwrap_or("").trim().to_string();
            result.has_aead = cipher.contains("GCM") || cipher.contains("CHACHA20")
                || cipher.contains("CCM") || cipher.contains("POLY1305");
            result.cipher_suite = Some(cipher);
        }
    }

    // Parse key exchange — THE critical post-quantum check
    for line in combined.lines() {
        if line.contains("group:") || line.contains("Temp Key:") || line.contains("Server Temp Key:") {
            let kex = line.trim().to_string();
            result.has_forward_secrecy = kex.contains("X25519") || kex.contains("ECDHE")
                || kex.contains("DHE") || kex.contains("P-256") || kex.contains("P-384");

            // Post-quantum detection
            if kex.contains("MLKEM") || kex.contains("ML-KEM") || kex.contains("Kyber")
                || kex.contains("X25519MLKEM") || kex.contains("X25519Kyber")
                || kex.contains("SecP256r1MLKEM") {
                result.has_post_quantum = true;
                // Extract PQ algorithm name
                if kex.contains("X25519MLKEM768") {
                    result.pq_algorithm = Some("X25519+ML-KEM-768 (Hybrid)".to_string());
                } else if kex.contains("X25519Kyber768") {
                    result.pq_algorithm = Some("X25519+Kyber-768 (Hybrid)".to_string());
                } else if kex.contains("MLKEM") || kex.contains("Kyber") {
                    result.pq_algorithm = Some(kex.clone());
                }
            }

            result.key_exchange = Some(kex);
        }
    }

    // Parse certificate details
    for line in combined.lines() {
        if line.contains("Peer certificate:") || line.contains("subject=") {
            result.cert_subject = Some(line.split(':').last().unwrap_or("").trim().to_string());
        }
        if line.contains("Signature type:") || line.contains("Signature Algorithm:") {
            let sig = line.split(':').last().unwrap_or("").trim().to_string();
            result.cert_sig_algo = Some(sig.clone());

            if sig.contains("ecdsa") || sig.contains("ECDSA") {
                result.cert_key_type = Some("ECDSA".to_string());
            } else if sig.contains("rsa") || sig.contains("RSA") {
                result.cert_key_type = Some("RSA".to_string());
            }
        }
    }

    // Get certificate key size
    let cert_output = Command::new("sh")
        .args(["-c", &format!(
            "echo '' | timeout {} openssl s_client -connect {} -servername {} 2>/dev/null | openssl x509 -noout -text 2>/dev/null | grep -E 'Public-Key:|notAfter'",
            timeout, addr, host
        )])
        .output();

    if let Ok(cert_out) = cert_output {
        let cert_text = String::from_utf8_lossy(&cert_out.stdout);
        for line in cert_text.lines() {
            if line.contains("Public-Key:") {
                if let Some(bits_str) = line.split('(').nth(1) {
                    if let Some(bits) = bits_str.split(' ').next() {
                        result.cert_key_bits = bits.parse().ok();
                    }
                }
            }
            if line.contains("notAfter") {
                result.cert_expiry = Some(line.split('=').last().unwrap_or("").trim().to_string());
            }
        }
    }

    // Calculate grade
    result.grade = calculate_grade(&result);
    result.score = calculate_score(&result);
    result.scan_time_ms = start.elapsed().as_millis() as u64;

    result
}

fn calculate_grade(r: &ScanResult) -> Grade {
    if !r.reachable { return Grade::X; }

    let tls13 = r.tls_version.as_deref() == Some("TLS 1.3");
    let tls12 = r.tls_version.as_deref() == Some("TLS 1.2");

    // A+ requires: TLS 1.3 + AEAD + Forward Secrecy + Post-Quantum
    if tls13 && r.has_aead && r.has_forward_secrecy && r.has_post_quantum {
        return Grade::APlus;
    }

    // A requires: TLS 1.3 + AEAD + Forward Secrecy
    if tls13 && r.has_aead && r.has_forward_secrecy {
        return Grade::A;
    }

    // B: TLS 1.3 without all features, or TLS 1.2 with good config
    if tls13 || (tls12 && r.has_aead && r.has_forward_secrecy) {
        return Grade::B;
    }

    // C: TLS 1.2 without AEAD or forward secrecy
    if tls12 {
        return Grade::C;
    }

    // D: Old TLS
    if r.tls_version.is_some() {
        return Grade::D;
    }

    Grade::F
}

fn calculate_score(r: &ScanResult) -> u32 {
    if !r.reachable { return 0; }
    let mut score: u32 = 0;

    // TLS version (max 30)
    match r.tls_version.as_deref() {
        Some("TLS 1.3") => score += 30,
        Some("TLS 1.2") => score += 20,
        Some("TLS 1.1") => score += 5,
        _ => {}
    }

    // Cipher suite (max 20)
    if r.has_aead { score += 20; }
    else { score += 5; }

    // Forward secrecy (max 15)
    if r.has_forward_secrecy { score += 15; }

    // Post-quantum (max 25) — the big differentiator
    if r.has_post_quantum { score += 25; }

    // Certificate (max 10)
    match r.cert_key_type.as_deref() {
        Some("ECDSA") => score += 10,
        Some("RSA") => {
            match r.cert_key_bits {
                Some(b) if b >= 4096 => score += 8,
                Some(b) if b >= 2048 => score += 5,
                _ => score += 2,
            }
        }
        _ => {}
    }

    score.min(100)
}

// ============================================================================
// Banner & Display
// ============================================================================

fn print_banner() {
    let banner = r#"
    ╔══════════════════════════════════════════════════════════════╗
    ║                                                              ║
    ║   ██████╗ ███████╗███████╗██████╗                            ║
    ║   ██╔══██╗██╔════╝██╔════╝██╔══██╗                           ║
    ║   ██║  ██║█████╗  █████╗  ██████╔╝                           ║
    ║   ██║  ██║██╔══╝  ██╔══╝  ██╔═══╝                            ║
    ║   ██████╔╝███████╗███████╗██║                                ║
    ║   ╚═════╝ ╚══════╝╚══════╝╚═╝                                ║
    ║         ███████╗ ██████╗ █████╗ ███╗   ██╗                   ║
    ║         ██╔════╝██╔════╝██╔══██╗████╗  ██║                   ║
    ║         ███████╗██║     ███████║██╔██╗ ██║                   ║
    ║         ╚════██║██║     ██╔══██║██║╚██╗██║                   ║
    ║         ███████║╚██████╗██║  ██║██║ ╚████║                   ║
    ║         ╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═══╝                   ║
    ║                                                              ║
    ║   🦈 MEGALODON — Post-Quantum Internet Scorecard             ║
    ║      v0.1.0 | sectio-aurea-q                                ║
    ║      "Who is ready for the quantum era?"                    ║
    ║                                                              ║
    ╚══════════════════════════════════════════════════════════════╝
"#;
    println!("{}", banner.cyan());
}

fn print_scorecard(results: &[ScanResult]) {
    let mut sorted = results.to_vec();
    sorted.sort_by(|a, b| b.score.cmp(&a.score));

    // Header
    println!("\n  {}", "═".repeat(74).cyan());
    println!("  {}",
        format!("  {:<4} {:<30} {:<8} {:<7} {:<10} {:<8}",
            "RANK", "HOST", "GRADE", "SCORE", "TLS", "PQ"
        ).bold()
    );
    println!("  {}", "═".repeat(74).cyan());

    // Rows
    for (i, r) in sorted.iter().enumerate() {
        let rank = format!("#{:<3}", i + 1);
        let host = if r.host.len() > 28 {
            format!("{}...", &r.host[..25])
        } else {
            r.host.clone()
        };

        let tls = r.tls_version.as_deref().unwrap_or("—");
        let pq = if r.has_post_quantum {
            "✓ PQ".green().bold()
        } else if !r.reachable {
            "—".dimmed()
        } else {
            "✗".red()
        };

        let score_display = if r.reachable {
            format!("{}/100", r.score)
        } else {
            "—".to_string()
        };

        println!("  {} {:<30} {}   {:<7} {:<10} {}",
            rank.dimmed(),
            host,
            r.grade.label(),
            score_display,
            tls,
            pq,
        );
    }

    println!("  {}", "═".repeat(74).cyan());

    // Summary statistics
    let total = sorted.len();
    let reachable = sorted.iter().filter(|r| r.reachable).count();
    let pq_count = sorted.iter().filter(|r| r.has_post_quantum).count();
    let tls13_count = sorted.iter().filter(|r| r.tls_version.as_deref() == Some("TLS 1.3")).count();
    let aead_count = sorted.iter().filter(|r| r.has_aead).count();
    let fs_count = sorted.iter().filter(|r| r.has_forward_secrecy).count();
    let ecdsa_count = sorted.iter().filter(|r| r.cert_key_type.as_deref() == Some("ECDSA")).count();

    let avg_score: f64 = if reachable > 0 {
        sorted.iter().filter(|r| r.reachable).map(|r| r.score as f64).sum::<f64>() / reachable as f64
    } else { 0.0 };

    println!("\n  {} INTERNET POST-QUANTUM READINESS REPORT", "📊".to_string().as_str());
    println!("  {}", "─".repeat(50).dimmed());
    println!("  Scanned:         {} hosts ({} reachable)", total, reachable);
    println!("  Average score:   {:.0}/100", avg_score);
    println!();
    println!("  {} Post-Quantum:   {}/{} ({:.0}%)",
        if pq_count > 0 { "🟢" } else { "🔴" },
        pq_count, reachable,
        if reachable > 0 { pq_count as f64 / reachable as f64 * 100.0 } else { 0.0 }
    );
    println!("  {} TLS 1.3:        {}/{} ({:.0}%)",
        if tls13_count == reachable { "🟢" } else { "🟡" },
        tls13_count, reachable,
        if reachable > 0 { tls13_count as f64 / reachable as f64 * 100.0 } else { 0.0 }
    );
    println!("  {} AEAD Ciphers:   {}/{} ({:.0}%)",
        if aead_count == reachable { "🟢" } else { "🟡" },
        aead_count, reachable,
        if reachable > 0 { aead_count as f64 / reachable as f64 * 100.0 } else { 0.0 }
    );
    println!("  {} Forward Secr.:  {}/{} ({:.0}%)",
        if fs_count == reachable { "🟢" } else { "🟡" },
        fs_count, reachable,
        if reachable > 0 { fs_count as f64 / reachable as f64 * 100.0 } else { 0.0 }
    );
    println!("  {} ECDSA Certs:    {}/{} ({:.0}%)",
        if ecdsa_count > reachable / 2 { "🟢" } else { "🟡" },
        ecdsa_count, reachable,
        if reachable > 0 { ecdsa_count as f64 / reachable as f64 * 100.0 } else { 0.0 }
    );

    // Quantum readiness verdict
    println!("\n  {}", "─".repeat(50).dimmed());
    let pq_pct = if reachable > 0 { pq_count as f64 / reachable as f64 * 100.0 } else { 0.0 };
    if pq_pct >= 50.0 {
        println!("  {} The internet is getting quantum-ready.", "VERDICT:".green().bold());
    } else if pq_pct >= 10.0 {
        println!("  {} Post-quantum adoption has begun, but most sites are exposed.", "VERDICT:".yellow().bold());
    } else if pq_pct > 0.0 {
        println!("  {} Only early adopters have post-quantum protection. The vast", "VERDICT:".red().bold());
        println!("           majority of the internet is vulnerable to harvest-now-decrypt-later.");
    } else {
        println!("  {} Zero post-quantum adoption detected. Every scanned site is", "VERDICT:".red().bold());
        println!("           vulnerable to future quantum attacks. Migration is urgent.");
    }

    // Name the PQ leaders
    let pq_sites: Vec<_> = sorted.iter().filter(|r| r.has_post_quantum).collect();
    if !pq_sites.is_empty() {
        println!("\n  {} Post-Quantum Leaders:", "🏆".to_string().as_str());
        for site in &pq_sites {
            println!("    {} {} — {}",
                "★".green(),
                site.host.bold(),
                site.pq_algorithm.as_deref().unwrap_or("Unknown PQ algorithm")
            );
        }
    }

    // Name the laggards
    let laggards: Vec<_> = sorted.iter()
        .filter(|r| r.reachable && !r.has_post_quantum)
        .take(5)
        .collect();
    if !laggards.is_empty() && !pq_sites.is_empty() {
        println!("\n  {} Not Yet Quantum-Ready (sample):", "⚠".to_string().as_str());
        for site in &laggards {
            println!("    {} {} — {}, {}",
                "·".dimmed(),
                site.host,
                site.tls_version.as_deref().unwrap_or("?"),
                site.key_exchange.as_deref().unwrap_or("unknown key exchange")
            );
        }
    }
}

// ============================================================================
// HTML Report Generator
// ============================================================================

fn generate_html_report(results: &[ScanResult]) -> String {
    let mut sorted = results.to_vec();
    sorted.sort_by(|a, b| b.score.cmp(&a.score));

    let pq_count = sorted.iter().filter(|r| r.has_post_quantum).count();
    let reachable = sorted.iter().filter(|r| r.reachable).count();
    let avg_score: f64 = if reachable > 0 {
        sorted.iter().filter(|r| r.reachable).map(|r| r.score as f64).sum::<f64>() / reachable as f64
    } else { 0.0 };

    let rows: String = sorted.iter().enumerate().map(|(i, r)| {
        let grade_class = match r.grade {
            Grade::APlus => "grade-aplus",
            Grade::A => "grade-a",
            Grade::B => "grade-b",
            Grade::C => "grade-c",
            Grade::D | Grade::F => "grade-f",
            Grade::X => "grade-x",
        };
        let pq_cell = if r.has_post_quantum {
            format!("<span class='pq-yes'>{}</span>", r.pq_algorithm.as_deref().unwrap_or("Yes"))
        } else if !r.reachable {
            "—".to_string()
        } else {
            "<span class='pq-no'>Not Protected</span>".to_string()
        };
        format!(
            "<tr><td>{}</td><td class='host'>{}</td><td class='{}'>{}</td><td>{}/100</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            i + 1,
            r.host,
            grade_class,
            r.grade,
            r.score,
            r.tls_version.as_deref().unwrap_or("—"),
            r.cipher_suite.as_deref().unwrap_or("—"),
            pq_cell,
        )
    }).collect::<Vec<_>>().join("\n");

    format!(r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>MEGALODON DEEP SCAN — Post-Quantum Internet Scorecard</title>
<style>
* {{ margin: 0; padding: 0; box-sizing: border-box; }}
body {{ font-family: 'SF Mono', 'Fira Code', monospace; background: #0a0e1a; color: #c0c8d4; }}
.header {{ background: linear-gradient(135deg, #0a1628, #0d2137); padding: 50px 40px; border-bottom: 3px solid #00d4ff; text-align: center; }}
.header h1 {{ color: #00d4ff; font-size: 2.2em; letter-spacing: 2px; }}
.header .sub {{ color: #667788; margin-top: 10px; font-size: 1.1em; }}
.header .date {{ color: #445566; margin-top: 5px; }}
.stats {{ display: flex; gap: 20px; padding: 30px 40px; flex-wrap: wrap; justify-content: center; }}
.stat {{ background: #111827; border: 1px solid #1e3a5f; border-radius: 12px; padding: 24px; min-width: 180px; text-align: center; }}
.stat .value {{ font-size: 2.2em; font-weight: bold; }}
.stat .label {{ color: #667788; margin-top: 4px; font-size: 0.9em; }}
.pq-value {{ color: #00d4ff; }}
.score-value {{ color: #44ff88; }}
table {{ width: 100%; border-collapse: collapse; margin: 20px 0; }}
th {{ background: #1a2332; color: #00d4ff; padding: 14px; text-align: left; font-size: 0.9em; letter-spacing: 1px; }}
td {{ padding: 12px 14px; border-bottom: 1px solid #1a2332; }}
tr:hover {{ background: #111827; }}
.host {{ color: #e0e6ed; font-weight: bold; }}
.grade-aplus {{ color: #00ff88; font-weight: bold; font-size: 1.3em; }}
.grade-a {{ color: #44ff88; font-weight: bold; font-size: 1.2em; }}
.grade-b {{ color: #ffbb44; font-weight: bold; }}
.grade-c {{ color: #ff8844; }}
.grade-f {{ color: #ff4444; font-weight: bold; }}
.grade-x {{ color: #445566; }}
.pq-yes {{ color: #00d4ff; font-weight: bold; }}
.pq-no {{ color: #ff4444; }}
.content {{ padding: 20px 40px; }}
.footer {{ padding: 30px; text-align: center; color: #334455; border-top: 1px solid #1e3a5f; margin-top: 40px; }}
.verdict {{ background: #111827; border: 2px solid #00d4ff; border-radius: 12px; padding: 30px; margin: 30px 40px; text-align: center; }}
.verdict h2 {{ color: #00d4ff; margin-bottom: 10px; }}
</style>
</head>
<body>
<div class="header">
    <h1>🦈 MEGALODON DEEP SCAN</h1>
    <div class="sub">Post-Quantum Internet Scorecard</div>
    <div class="date">Generated {} | sectio-aurea-q | MEGALODON Research Program</div>
</div>
<div class="stats">
    <div class="stat"><div class="value">{}</div><div class="label">Sites Scanned</div></div>
    <div class="stat"><div class="value score-value">{:.0}</div><div class="label">Average Score</div></div>
    <div class="stat"><div class="value pq-value">{}</div><div class="label">Quantum-Ready</div></div>
    <div class="stat"><div class="value" style="color:#ff4444">{}</div><div class="label">Not Protected</div></div>
</div>
<div class="verdict">
    <h2>Post-Quantum Adoption: {:.0}%</h2>
    <p>{} of {} reachable sites have deployed post-quantum key exchange.</p>
</div>
<div class="content">
<table>
<thead><tr><th>#</th><th>HOST</th><th>GRADE</th><th>SCORE</th><th>TLS</th><th>CIPHER</th><th>POST-QUANTUM</th></tr></thead>
<tbody>
{}
</tbody>
</table>
</div>
<div class="footer">
    MEGALODON DEEP SCAN v0.1.0 | sectio-aurea-q | MEGALODON Research Program<br>
    This report was generated automatically. Scores are based on publicly observable TLS configurations.<br>
    Post-quantum readiness is determined by the presence of ML-KEM/Kyber key exchange in the TLS handshake.
</div>
</body>
</html>"#,
        Utc::now().format("%Y-%m-%d %H:%M UTC"),
        reachable,
        avg_score,
        pq_count,
        reachable - pq_count,
        if reachable > 0 { pq_count as f64 / reachable as f64 * 100.0 } else { 0.0 },
        pq_count, reachable,
        rows,
    )
}

// ============================================================================
// Main
// ============================================================================

fn main() {
    let cli = Cli::parse();
    print_banner();

    match cli.command {
        Commands::Scan { targets, timeout } => {
            let hosts = get_targets(&targets);
            println!("  {} Scanning {} hosts for post-quantum readiness...",
                "🌍".to_string().as_str(), hosts.len());
            println!("  {}", "─".repeat(50).dimmed());

            let pb = ProgressBar::new(hosts.len() as u64);
            pb.set_style(
                ProgressStyle::default_bar()
                    .template("  {spinner:.cyan} [{bar:40.cyan/dim}] {pos}/{len} {msg}")
                    .unwrap()
                    .progress_chars("█▓▒░")
            );

            let mut results: Vec<ScanResult> = Vec::new();

            for host in &hosts {
                pb.set_message(host.clone());
                let result = scan_host(host, timeout, cli.verbose);
                results.push(result);
                pb.inc(1);
            }

            pb.finish_with_message("Complete");

            // Print scorecard
            print_scorecard(&results);

            // Save JSON
            let json_path = format!("deepscan-{}.json", Utc::now().format("%Y%m%d-%H%M%S"));
            if let Ok(json) = serde_json::to_string_pretty(&results) {
                if std::fs::write(&json_path, &json).is_ok() {
                    println!("\n  {} Raw data saved: {}", "💾".to_string().as_str(), json_path.green());
                }
            }

            // Generate HTML report
            let html = generate_html_report(&results);
            let html_path = format!("deepscan-{}.html", Utc::now().format("%Y%m%d-%H%M%S"));
            if std::fs::write(&html_path, &html).is_ok() {
                println!("  {} HTML report saved: {}", "📊".to_string().as_str(), html_path.green());
                println!("  Open in browser: open {}", html_path);
            }
        }

        Commands::Deep { target } => {
            println!("  {} Deep scanning {}...\n", "🔍".to_string().as_str(), target.cyan());
            let result = scan_host(&target, 15, true);

            println!("\n  {}", "═".repeat(50).cyan());
            println!("  {} DEEP SCAN: {}", "🔍".to_string().as_str(), result.host.bold());
            println!("  {}", "═".repeat(50).cyan());
            println!("  Grade:          {}", result.grade.label());
            println!("  Score:          {}/100", result.score);
            println!("  IP:             {}", result.ip.as_deref().unwrap_or("unknown"));
            println!("  TLS Version:    {}", result.tls_version.as_deref().unwrap_or("—"));
            println!("  Cipher Suite:   {}", result.cipher_suite.as_deref().unwrap_or("—"));
            println!("  Key Exchange:   {}", result.key_exchange.as_deref().unwrap_or("—"));
            println!("  Certificate:    {} ({})",
                result.cert_subject.as_deref().unwrap_or("—"),
                result.cert_sig_algo.as_deref().unwrap_or("—")
            );
            if let Some(bits) = result.cert_key_bits {
                println!("  Key Size:       {} bits", bits);
            }
            println!("  Expiry:         {}", result.cert_expiry.as_deref().unwrap_or("—"));
            println!("  Forward Secr.:  {}", if result.has_forward_secrecy { "Yes".green() } else { "No".red() });
            println!("  AEAD Cipher:    {}", if result.has_aead { "Yes".green() } else { "No".red() });

            if result.has_post_quantum {
                println!("  Post-Quantum:   {} {}",
                    "ACTIVE".green().bold(),
                    result.pq_algorithm.as_deref().unwrap_or("")
                );
            } else {
                println!("  Post-Quantum:   {}", "NOT PROTECTED".red().bold());
                println!("                  This server is vulnerable to harvest-now-decrypt-later attacks.");
            }

            if !result.issues.is_empty() {
                println!("\n  Issues:");
                for issue in &result.issues {
                    println!("    {} {}", "⚠".yellow(), issue);
                }
            }

            println!("\n  {}", result.grade.description().dimmed());
        }

        Commands::Report { input, format } => {
            let content = match std::fs::read_to_string(&input) {
                Ok(c) => c,
                Err(e) => { eprintln!("  {} {}", "Error:".red(), e); return; }
            };
            let results: Vec<ScanResult> = match serde_json::from_str(&content) {
                Ok(r) => r,
                Err(e) => { eprintln!("  {} {}", "Parse error:".red(), e); return; }
            };

            match format.as_str() {
                "text" => print_scorecard(&results),
                "html" => {
                    let html = generate_html_report(&results);
                    let path = "deepscan-report.html";
                    std::fs::write(path, &html).ok();
                    println!("  {} Saved: {}", "✓".green(), path);
                }
                "json" => {
                    println!("{}", serde_json::to_string_pretty(&results).unwrap_or_default());
                }
                _ => eprintln!("  Unknown format: {}", format),
            }
        }

        Commands::List => {
            println!("  {}", "AVAILABLE PRESETS:".bold());
            println!("  {}", "─".repeat(50).dimmed());
            println!("  {}    Top 10 global websites", "top10".cyan());
            println!("  {}    Top 50 global websites", "top50".cyan());
            println!("  {}   Top 100 global websites", "top100".cyan());
            println!("  {}     Technology companies", "tech ".cyan());
            println!("  {}    Major banks & financial institutions", "banks".cyan());
            println!("  {}      Government websites", "gov  ".cyan());
            println!("\n  Or provide a file path with one hostname per line.");
            println!("  Or provide a single hostname directly.");
        }
    }
}
