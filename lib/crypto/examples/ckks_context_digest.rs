use std::env;
use std::error::Error;
use std::ffi::{OsStr, OsString};
use std::io::{self, Read};
use std::process::ExitCode;

use qdrant_sec::{
    CKKS_PUBLIC_MATERIAL_MAX_CRYPTO_CONTEXT_BYTES, CKKS_PUBLIC_MATERIAL_MAX_PUBLIC_KEY_BYTES,
    CkksParameters, CkksPublicMaterial,
};

const USAGE: &str = "Usage: ckks_context_digest <context-file> <public-key-file> [--batch-size N]";

fn read_material(path: &OsStr, limit: usize) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    // Read one extra byte so the shared material validator can detect oversized inputs.
    fs_err::File::open(std::path::Path::new(path))?
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)?;
    Ok(bytes)
}

fn context_digest(args: &[OsString]) -> Result<String, Box<dyn Error>> {
    let (context_path, key_path, batch_size) = match args {
        [context, key] => (context, key, None),
        [context, key, flag, size] if flag == "--batch-size" => (context, key, Some(size)),
        _ => return Err(USAGE.into()),
    };
    let mut parameters = CkksParameters::openfhe_default_128_bit();
    if let Some(size) = batch_size {
        parameters.batch_size = size
            .to_str()
            .and_then(|value| value.parse().ok())
            .ok_or("--batch-size needs an unsigned integer")?;
    }
    parameters.validate()?;
    let context = read_material(context_path, CKKS_PUBLIC_MATERIAL_MAX_CRYPTO_CONTEXT_BYTES)?;
    let key = read_material(key_path, CKKS_PUBLIC_MATERIAL_MAX_PUBLIC_KEY_BYTES)?;
    Ok(CkksPublicMaterial::new(context, key)?.digest_for(&parameters))
}

fn main() -> ExitCode {
    let args: Vec<_> = env::args_os().skip(1).collect();
    if matches!(args.as_slice(), [arg] if arg == "--help" || arg == "-h") {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    match context_digest(&args) {
        Ok(digest) => {
            println!("{digest}");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digest_uses_raw_material_and_configured_batch_size() {
        let dir = tempfile::tempdir().unwrap();
        let context = dir.path().join("context.bin");
        let key = dir.path().join("key.bin");
        std::fs::write(&context, b"context").unwrap();
        std::fs::write(&key, b"key").unwrap();
        let mut args = vec![context.into_os_string(), key.into_os_string()];
        assert_eq!(
            context_digest(&args).unwrap(),
            "eZOOuQluUCNxgbGZ1r4HTl_ktgYl8Md0k2WXvR1kbJo"
        );
        args.extend(["--batch-size".into(), "32".into()]);
        assert_eq!(
            context_digest(&args).unwrap(),
            "79e3FLIWJB5sn7hDL_QyAPPUR8RPKzgBMsbfRi9wfHE"
        );
        args[3] = "0".into();
        assert!(context_digest(&args).is_err());
    }
}
