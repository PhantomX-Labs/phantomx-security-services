use anyhow::{ensure, Context};
use axum::Router;
use axum_server::tls_rustls::RustlsConfig;
use rustls::{
    pki_types::{CertificateDer, PrivateKeyDer},
    server::WebPkiClientVerifier,
    RootCertStore, ServerConfig,
};
use std::{fs::File, io::BufReader, net::SocketAddr, path::Path, sync::Arc};
use tokio::net::TcpListener;
use tracing::info;

pub async fn serve_http_or_mtls(
    app: Router,
    listen: &str,
    certificate_path: Option<&Path>,
    private_key_path: Option<&Path>,
    client_ca_path: Option<&Path>,
) -> anyhow::Result<()> {
    let address: SocketAddr = listen.parse().context("parse service listen address")?;
    let tls_enabled =
        validate_transport(address, certificate_path, private_key_path, client_ca_path)?;

    if !tls_enabled {
        info!(%address, "serving HTTP on loopback only");
        let listener = TcpListener::bind(address).await?;
        axum::serve(listener, app).await?;
        return Ok(());
    }

    let certificate_path = required_path(certificate_path, "TLS certificate")?;
    let private_key_path = required_path(private_key_path, "TLS private key")?;
    let client_ca_path = required_path(client_ca_path, "TLS client CA")?;
    let config = load_mtls_config(certificate_path, private_key_path, client_ca_path)?;
    let tls_config = RustlsConfig::from_config(Arc::new(config));

    info!(%address, "serving HTTPS with required client certificates");
    axum_server::bind_rustls(address, tls_config)
        .serve(app.into_make_service())
        .await?;
    Ok(())
}

fn required_path<'a>(path: Option<&'a Path>, label: &str) -> anyhow::Result<&'a Path> {
    path.with_context(|| format!("{label} path is required when TLS is enabled"))
}

fn load_mtls_config(
    certificate_path: &Path,
    private_key_path: &Path,
    client_ca_path: &Path,
) -> anyhow::Result<ServerConfig> {
    let certificates = read_certificates(certificate_path)
        .with_context(|| format!("read TLS certificate {}", certificate_path.display()))?;
    ensure!(
        !certificates.is_empty(),
        "TLS certificate file contains no certificates"
    );

    let private_key = read_private_key(private_key_path)
        .with_context(|| format!("read TLS private key {}", private_key_path.display()))?;
    let mut client_roots = RootCertStore::empty();
    let ca_certificates = read_certificates(client_ca_path)
        .with_context(|| format!("read TLS client CA {}", client_ca_path.display()))?;
    ensure!(
        !ca_certificates.is_empty(),
        "TLS client CA file contains no certificates"
    );
    for certificate in ca_certificates {
        client_roots
            .add(certificate)
            .context("add client CA certificate")?;
    }

    let client_verifier = WebPkiClientVerifier::builder(Arc::new(client_roots))
        .build()
        .context("build required TLS client certificate verifier")?;
    ServerConfig::builder()
        .with_client_cert_verifier(client_verifier)
        .with_single_cert(certificates, private_key)
        .context("build mTLS server configuration")
}

fn read_certificates(path: &Path) -> anyhow::Result<Vec<CertificateDer<'static>>> {
    let mut reader = BufReader::new(File::open(path)?);
    Ok(rustls_pemfile::certs(&mut reader).collect::<Result<Vec<_>, _>>()?)
}

fn read_private_key(path: &Path) -> anyhow::Result<PrivateKeyDer<'static>> {
    let mut reader = BufReader::new(File::open(path)?);
    rustls_pemfile::private_key(&mut reader)?.context("TLS private key PEM is empty")
}

fn validate_transport(
    address: SocketAddr,
    certificate_path: Option<&Path>,
    private_key_path: Option<&Path>,
    client_ca_path: Option<&Path>,
) -> anyhow::Result<bool> {
    let has_tls_material =
        certificate_path.is_some() || private_key_path.is_some() || client_ca_path.is_some();
    if !has_tls_material {
        ensure!(
            address.ip().is_loopback(),
            "plaintext is only allowed on loopback"
        );
        return Ok(false);
    }
    required_path(certificate_path, "TLS certificate")?;
    required_path(private_key_path, "TLS private key")?;
    required_path(client_ca_path, "TLS client CA")?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn plaintext_is_only_allowed_on_loopback() {
        let loopback: SocketAddr = "127.0.0.1:8787".parse().unwrap();
        assert!(!validate_transport(loopback, None, None, None).unwrap());

        let wireguard: SocketAddr = "10.66.0.10:8787".parse().unwrap();
        assert!(validate_transport(wireguard, None, None, None).is_err());
    }

    #[test]
    fn tls_requires_all_mtls_files() {
        let address: SocketAddr = "127.0.0.1:8787".parse().unwrap();
        let certificate = PathBuf::from("server.crt");
        let private_key = PathBuf::from("server.key");
        let client_ca = PathBuf::from("client-ca.crt");
        assert!(validate_transport(address, Some(&certificate), None, Some(&client_ca)).is_err());
        assert!(validate_transport(
            address,
            Some(&certificate),
            Some(&private_key),
            Some(&client_ca)
        )
        .unwrap());
    }
}
