//! `qdrant-sec-migrate`: migration tool of spec §21.
//!
//! ```text
//! qdrant-sec-migrate inventory --descriptor D (--scroll-file F... | --legacy-url U) [--out R]
//! qdrant-sec-migrate verify    --descriptor D SOURCE [--trust T] [--keyring K --worker-auth A]
//! qdrant-sec-migrate run       --descriptor D SOURCE --plan P --owner-keys O --certificate-out C
//!                              [--trust T] [--keyring K --worker-auth A] [--plaintext S]
//!                              [--ckks-worker W --ckks-key-dir DIR]
//! qdrant-sec-migrate check-certificate --certificate C --owner-key KEY.json
//!                              [--online] [--descriptor D SOURCE] [--plaintext S]
//! ```
//!
//! The destination service is reached with `SEC_URL`, `SEC_TOKEN`, `SEC_AUTHORITY_KEY` (see
//! `SecClientBuilder::from_env`). Key, keyring and plaintext files must be mode `0600` files
//! of the current user in a directory that group/other cannot write.
//!
//! client_ckks_storage uses the owner's own CKKS key directory (`openfhe-ckks-worker keygen`
//! on the owner's machine; only its public material is read), never a service context.
//! With `--legacy-url`, the source is read again after the validation and the certificate is
//! only written when it did not change.

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use clap::{Args, Parser, Subcommand};
use sec_client::{ClientCkksContext, LocalCkksEncryptor, OwnerKeys, SecClient, SecClientBuilder};
use sec_migrate::certificate::{
    MigrationCertificate, verify_certificate, verify_certificate_plaintext,
};
use sec_migrate::descriptor::LegacyCollectionDescriptor;
use sec_migrate::extract::ExtractInputs;
use sec_migrate::inventory::{InventoryReport, inventory};
use sec_migrate::keys::{
    LegacyKeyring, LegacyTrust, TrustedMigrationWorker, WorkerAuthorization, read_private_file,
};
use sec_migrate::owner::{CkksEncrypt, PlaintextSource};
use sec_migrate::plan::DestinationPlan;
use sec_migrate::run::{MigrationRequest, SourceRecheck, migrate, verify_source};
use sec_migrate::scroll::{
    DEFAULT_PAGE_SIZE, FileScrollSource, HttpScrollSource, LegacySnapshot, ScrollSource,
    read_snapshot,
};
use sec_protocol::manifest::SigningKeyRef;
use sec_protocol::{ErrorCode, SecError};

type Result<T> = std::result::Result<T, SecError>;

#[derive(Parser)]
#[command(
    name = "qdrant-sec-migrate",
    version,
    about = "qdrant-sec legacy -> v2 migration (spec §21)"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Inventory report and compatibility verdict of a legacy collection.
    Inventory {
        #[command(flatten)]
        src: SourceArgs,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Verify legacy envelopes and signatures.
    Verify {
        #[command(flatten)]
        src: SourceArgs,
        #[command(flatten)]
        legacy: LegacyArgs,
    },
    /// Migrate one collection and write the owner-signed certificate.
    Run {
        #[command(flatten)]
        src: SourceArgs,
        #[command(flatten)]
        legacy: LegacyArgs,
        /// Destination plan (JSON).
        #[arg(long)]
        plan: PathBuf,
        /// The owner's new v2 key file (mode 0600).
        #[arg(long)]
        owner_keys: PathBuf,
        #[arg(long)]
        certificate_out: PathBuf,
        /// OpenFHE worker (client_ckks_storage: local encryption under the owner's context).
        #[arg(long, env = "SEC_OPENFHE_WORKER")]
        ckks_worker: Option<PathBuf>,
        /// The owner's own CKKS key directory (client_ckks_storage; public material only is
        /// read; the service never holds its secret key).
        #[arg(long)]
        ckks_key_dir: Option<PathBuf>,
    },
    /// Verify a migration certificate.
    CheckCertificate {
        #[arg(long)]
        certificate: PathBuf,
        /// Pinned owner key (`SigningKeyRef` JSON).
        #[arg(long)]
        owner_key: PathBuf,
        /// Also compare with the destination's current verified state (SEC_URL...).
        #[arg(long)]
        online: bool,
        #[command(flatten)]
        src: OptSourceArgs,
        /// Owner-attested certificates: the plaintext export to compare with its digest.
        #[arg(long)]
        plaintext: Option<PathBuf>,
    },
}

#[derive(Args)]
struct SourceArgs {
    /// Legacy collection descriptor (JSON).
    #[arg(long)]
    descriptor: PathBuf,
    /// Scroll response files, in page order.
    #[arg(long = "scroll-file")]
    scroll_files: Vec<PathBuf>,
    /// Legacy qdrant-sec REST base URL (scrolls the public API).
    #[arg(long)]
    legacy_url: Option<String>,
    /// File holding the legacy API key (mode 0600).
    #[arg(long)]
    legacy_api_key_file: Option<PathBuf>,
    #[arg(long, default_value_t = DEFAULT_PAGE_SIZE)]
    page_size: u32,
    #[arg(long, default_value_t = 10_000_000)]
    max_points: usize,
}

#[derive(Args)]
struct OptSourceArgs {
    #[arg(long)]
    descriptor: Option<PathBuf>,
    #[arg(long = "scroll-file")]
    scroll_files: Vec<PathBuf>,
    #[arg(long)]
    legacy_url: Option<String>,
    #[arg(long)]
    legacy_api_key_file: Option<PathBuf>,
}

#[derive(Args)]
struct LegacyArgs {
    /// Legacy trust policy (signing keys and expected contexts).
    #[arg(long)]
    trust: Option<PathBuf>,
    /// Legacy managed keyring (trusted migration worker only; mode 0600).
    #[arg(long)]
    keyring: Option<PathBuf>,
    /// Explicit trusted-worker authorization for the source collection.
    #[arg(long)]
    worker_auth: Option<PathBuf>,
    /// The owner's plaintext export (mode 0600): legacy client data and private rebuilds.
    #[arg(long)]
    plaintext: Option<PathBuf>,
}

fn e(code: ErrorCode, msg: impl Into<String>) -> SecError {
    SecError::new(code, msg)
}

fn read_json<T: serde::de::DeserializeOwned>(path: &Path, what: &str) -> Result<T> {
    let bytes =
        fs_err::read(path).map_err(|_| e(ErrorCode::NotFound, format!("cannot read {what}")))?;
    serde_json::from_slice(&bytes)
        .map_err(|_| e(ErrorCode::InvalidArgument, format!("malformed {what}")))
}

fn write_out(path: &Path, bytes: &[u8]) -> Result<()> {
    fs_err::write(path, bytes).map_err(|_| e(ErrorCode::Internal, "cannot write the output file"))
}

fn print_json<T: serde::Serialize>(v: &T) -> Result<Vec<u8>> {
    serde_json::to_vec_pretty(v).map_err(|_| e(ErrorCode::Internal, "cannot encode the report"))
}

async fn snapshot(
    descriptor: &LegacyCollectionDescriptor,
    files: &[PathBuf],
    url: Option<&str>,
    key_file: Option<&Path>,
    page_size: u32,
    max_points: usize,
) -> Result<LegacySnapshot> {
    let mut src: Box<dyn ScrollSource> = match (files.is_empty(), url) {
        (false, None) => Box::new(FileScrollSource::new(
            format!("files:{}", descriptor.name),
            files.to_vec(),
        )?),
        (true, Some(u)) => {
            let key = match key_file {
                Some(p) => {
                    let raw = read_private_file(p, 64 * 1024)?;
                    let k = std::str::from_utf8(&raw).map_err(|_| {
                        e(
                            ErrorCode::InvalidArgument,
                            "the legacy API key is not UTF-8",
                        )
                    })?;
                    Some(k.trim().to_owned())
                }
                None => None,
            };
            Box::new(HttpScrollSource::with_transport(
                u,
                descriptor.name.clone(),
                key,
                page_size,
                &sec_migrate::scroll::ScrollTransport::from_env()?,
            )?)
        }
        _ => {
            return Err(e(
                ErrorCode::InvalidArgument,
                "give either --scroll-file (one or more) or --legacy-url",
            ));
        }
    };
    read_snapshot(&descriptor.name, src.as_mut(), max_points).await
}

async fn load_source(s: &SourceArgs) -> Result<(LegacyCollectionDescriptor, LegacySnapshot)> {
    let d = LegacyCollectionDescriptor::load(&s.descriptor)?;
    let snap = snapshot(
        &d,
        &s.scroll_files,
        s.legacy_url.as_deref(),
        s.legacy_api_key_file.as_deref(),
        s.page_size,
        s.max_points,
    )
    .await?;
    Ok((d, snap))
}

struct Legacy {
    trust: Option<LegacyTrust>,
    worker: Option<TrustedMigrationWorker>,
    plaintext: Option<PlaintextSource>,
}

impl Legacy {
    fn load(a: &LegacyArgs) -> Result<Legacy> {
        let trust = a.trust.as_deref().map(LegacyTrust::load).transpose()?;
        let worker = match (&a.keyring, &a.worker_auth) {
            (Some(k), Some(auth)) => {
                let auth: WorkerAuthorization = read_json(auth, "worker authorization")?;
                Some(TrustedMigrationWorker::authorize(
                    LegacyKeyring::load(k)?,
                    auth,
                )?)
            }
            (None, None) => None,
            _ => {
                return Err(e(
                    ErrorCode::InvalidArgument,
                    "--keyring and --worker-auth go together",
                ));
            }
        };
        let plaintext = a
            .plaintext
            .as_deref()
            .map(PlaintextSource::load)
            .transpose()?;
        Ok(Legacy {
            trust,
            worker,
            plaintext,
        })
    }

    fn inputs(&self) -> ExtractInputs<'_> {
        ExtractInputs {
            trust: self.trust.as_ref(),
            worker: self.worker.as_ref(),
            client_payload_opener: self.plaintext.as_ref().map(|p| p as _),
            ckks_decryptor: self.plaintext.as_ref().map(|p| p as _),
            plaintext: self.plaintext.as_ref(),
        }
    }
}

/// Reads a live legacy source again (`--legacy-url`).
struct LiveRecheck<'a> {
    src: &'a SourceArgs,
    descriptor: &'a LegacyCollectionDescriptor,
}

#[async_trait::async_trait]
impl SourceRecheck for LiveRecheck<'_> {
    async fn source_digest(&self) -> Result<sec_protocol::Digest32> {
        let s = snapshot(
            self.descriptor,
            &self.src.scroll_files,
            self.src.legacy_url.as_deref(),
            self.src.legacy_api_key_file.as_deref(),
            self.src.page_size,
            self.src.max_points,
        )
        .await?;
        Ok(s.source_digest())
    }
}

fn client() -> Result<SecClient> {
    SecClientBuilder::from_env()?.build()
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

async fn run(cli: Cli) -> Result<i32> {
    match cli.cmd {
        Cmd::Inventory { src, out } => {
            let (d, snap) = load_source(&src).await?;
            let report = InventoryReport::new(vec![inventory(&snap, &d)?]);
            let bytes = print_json(&report)?;
            match out {
                Some(p) => write_out(&p, &bytes)?,
                None => println!("{}", String::from_utf8_lossy(&bytes)),
            }
            Ok(0)
        }
        Cmd::Verify { src, legacy } => {
            let (d, snap) = load_source(&src).await?;
            let l = Legacy::load(&legacy)?;
            match verify_source(&snap, &d, &l.inputs()) {
                Ok(rep) => {
                    println!("{}", String::from_utf8_lossy(&print_json(&rep)?));
                    Ok(0)
                }
                Err(err) => {
                    eprintln!("verification failed: {} {}", err.code, err.message);
                    Ok(2)
                }
            }
        }
        Cmd::Run {
            src,
            legacy,
            plan,
            owner_keys,
            certificate_out,
            ckks_worker,
            ckks_key_dir,
        } => {
            let (d, snap) = load_source(&src).await?;
            let l = Legacy::load(&legacy)?;
            let plan: DestinationPlan = read_json(&plan, "destination plan")?;
            let owner = Arc::new(OwnerKeys::load(&owner_keys)?);
            let client = client()?;
            let mut encryptor: Option<LocalCkksEncryptor> = None;
            let mut client_ctx: Option<ClientCkksContext> = None;
            if let Some(dir) = &ckks_key_dir {
                let w = ckks_worker.as_ref().ok_or_else(|| {
                    e(
                        ErrorCode::InvalidArgument,
                        "--ckks-key-dir needs --ckks-worker",
                    )
                })?;
                let cc = ClientCkksContext::load(dir)?;
                let sha = sec_client::ckks::sha256_file(w)?;
                encryptor =
                    Some(LocalCkksEncryptor::start(w, sha, dir, Some(cc.context_digest())).await?);
                client_ctx = Some(cc);
            }
            let recheck = LiveRecheck {
                src: &src,
                descriptor: &d,
            };
            let out = migrate(MigrationRequest {
                snapshot: &snap,
                descriptor: &d,
                plan: &plan,
                legacy: l.inputs(),
                client: &client,
                owner,
                ckks_encryptor: encryptor.as_ref().map(|x| x as &dyn CkksEncrypt),
                client_ckks_context: client_ctx.as_ref(),
                source_recheck: src
                    .legacy_url
                    .is_some()
                    .then_some(&recheck as &dyn SourceRecheck),
                now_unix_ms: now_ms(),
            })
            .await;
            if let Some(enc) = &encryptor {
                enc.shutdown();
            }
            let out = out?;
            write_out(&certificate_out, &out.certificate.to_json()?)?;
            let summary = serde_json::json!({
                "collection": out.inventory.name,
                "destination_collection_id": out.imported.manifest.manifest.collection_id,
                "destination_incarnation_id": out.imported.manifest.manifest.incarnation_id,
                "profile": out.imported.manifest.manifest.profile,
                "trust_basis": out.certificate.body.source.trust_basis,
                "source_rechecked": out.certificate.body.source.source_rechecked,
                "verification": out.verification,
                "validation": out.validation,
            });
            println!("{}", String::from_utf8_lossy(&print_json(&summary)?));
            Ok(0)
        }
        Cmd::CheckCertificate {
            certificate,
            owner_key,
            online,
            src,
            plaintext,
        } => {
            let cert = MigrationCertificate::load(&certificate)?;
            let key: SigningKeyRef = read_json(&owner_key, "owner key")?;
            let view = if online {
                Some(
                    client()?
                        .get_collection(&cert.body.destination.collection_id)
                        .await?,
                )
            } else {
                None
            };
            let source = match &src.descriptor {
                Some(p) => {
                    let d = LegacyCollectionDescriptor::load(p)?;
                    let s = snapshot(
                        &d,
                        &src.scroll_files,
                        src.legacy_url.as_deref(),
                        src.legacy_api_key_file.as_deref(),
                        DEFAULT_PAGE_SIZE,
                        10_000_000,
                    )
                    .await?;
                    Some((d, s))
                }
                None => None,
            };
            let checked = verify_certificate(
                &cert,
                &key,
                view.as_ref(),
                source.as_ref().map(|(d, s)| (s, d)),
            )
            .and_then(|()| match &plaintext {
                Some(p) => verify_certificate_plaintext(&cert, &PlaintextSource::load(p)?),
                None => Ok(()),
            });
            match checked {
                Ok(()) => {
                    let s = &cert.body.source;
                    let basis = serde_json::to_value(s.trust_basis)
                        .ok()
                        .and_then(|v| v.as_str().map(str::to_owned))
                        .unwrap_or_default();
                    println!(
                        "certificate valid (trust basis: {basis}{}; source freeze: {})",
                        if plaintext.is_some() {
                            ", plaintext export matches"
                        } else {
                            ""
                        },
                        if s.source_rechecked {
                            "rechecked unchanged"
                        } else {
                            "operator-asserted"
                        }
                    );
                    Ok(0)
                }
                Err(err) => {
                    eprintln!("certificate invalid: {} {}", err.code, err.message);
                    Ok(2)
                }
            }
        }
    }
}

fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_writer(std::io::stderr)
        .init();
    let cli = Cli::parse();
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(_) => {
            eprintln!("error: cannot start the runtime");
            return ExitCode::from(1);
        }
    };
    match rt.block_on(run(cli)) {
        Ok(0) => ExitCode::SUCCESS,
        Ok(c) => ExitCode::from(u8::try_from(c).unwrap_or(1)),
        Err(err) => {
            eprintln!("error: {} {}", err.code, err.message);
            ExitCode::from(1)
        }
    }
}
