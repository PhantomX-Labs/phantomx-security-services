use anyhow::Context;
use clap::{Parser, Subcommand};
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair, KeyUsagePurpose};
use serde::Serialize;
use std::{fs, path::PathBuf};

#[derive(Parser, Debug)]
#[command(name = "phantomx-pki-tools")]
struct Cli {
    #[command(subcommand)]
    cmd: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Create a self-managed CA certificate/key for internal admin/service mTLS.
    InitCa {
        #[arg(long)]
        out_dir: PathBuf,
        #[arg(long, default_value = "PhantomX Internal CA")]
        cn: String,
        #[arg(long, default_value_t = 3650)]
        days: i64,
    },
    /// Issue a client/server certificate signed by the local CA.
    /// NOTE: rcgen API varies by version; verify compile in your environment.
    IssueCert {
        #[arg(long)]
        ca_cert: PathBuf,
        #[arg(long)]
        ca_key: PathBuf,
        #[arg(long)]
        out_dir: PathBuf,
        #[arg(long)]
        cn: String,
        #[arg(long, default_value = "server")]
        profile: String, // server|client
        #[arg(long)]
        san: Vec<String>,
        #[arg(long, default_value_t = 365)]
        days: i64,
    },
}

#[derive(Serialize)]
struct Output {
    status: String,
    files: Vec<String>,
    note: String,
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    match cli.cmd {
        Command::InitCa { out_dir, cn, days } => init_ca(out_dir, cn, days),
        Command::IssueCert { ca_cert, ca_key, out_dir, cn, profile, san, days } => {
            issue_cert(ca_cert, ca_key, out_dir, cn, profile, san, days)
        }
    }
}

fn init_ca(out_dir: PathBuf, cn: String, days: i64) -> anyhow::Result<()> {
    fs::create_dir_all(&out_dir)?;
    let mut params = CertificateParams::new(vec![cn.clone()]).context("create CA params")?;
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.distinguished_name.push(DnType::CommonName, cn);
    params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    let now = time::OffsetDateTime::now_utc();
    params.not_before = now;
    params.not_after = now + time::Duration::days(days);
    let key = KeyPair::generate()?;
    let cert = params.self_signed(&key)?;
    let cert_path = out_dir.join("ca.crt.pem");
    let key_path = out_dir.join("ca.key.pem");
    fs::write(&cert_path, cert.pem())?;
    fs::write(&key_path, key.serialize_pem())?;
    println!("{}", serde_json::to_string_pretty(&Output {
        status: "ok".into(),
        files: vec![cert_path.display().to_string(), key_path.display().to_string()],
        note: "Store CA key securely. mTLS is not active in PhantomX until RPC transport integration is implemented and configured.".into(),
    })?);
    Ok(())
}

fn issue_cert(_ca_cert: PathBuf, _ca_key: PathBuf, out_dir: PathBuf, cn: String, profile: String, san: Vec<String>, days: i64) -> anyhow::Result<()> {
    // Conservative placeholder: generate a CSR-style self-signed cert profile artifact is unsafe.
    // For real issuance, use rcgen CA signing with the exact rcgen version API or OpenSSL.
    // We fail closed rather than generating an untrusted certificate claiming CA issuance.
    fs::create_dir_all(&out_dir)?;
    let _ = (profile, san, days);
    println!("{}", serde_json::to_string_pretty(&Output {
        status: "BLOCKED".into(),
        files: vec![],
        note: format!(
            "CA-signed issuance requires rcgen-version-specific CA signing API validation in this environment. \
             Use OpenSSL or implement rcgen {} signing after cargo build verification. \
             Do not claim mTLS active without real CA-signed cert chain and PhantomX transport integration. Requested CN={cn}.",
            "0.13"
        ),
    })?);
    Ok(())
}
