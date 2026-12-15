//! The vendor's tool for gate0 Enterprise licenses: it creates the SLH-DSA-SHA2-256s signing key, issues license
//! files and reads them back. The signing key stays with the vendor. A customer only ever receives a
//! license file.

use gate0_core::slhdsa::{KEY_TYPE_SLH_DSA_256S, generate_slh_dsa_key, read_slh_dsa_secret};
use gate0_core::util::{generate_random_hex, read_unix_seconds};
use gate0_ee::license::{
    LicenseTerms, TRUSTED_LICENSE_PUBLIC_KEYS, license_kid, sign_license, verify_license_file,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;

const SECONDS_PER_DAY: i64 = 86_400;
const SECRET_KEY_FILE_MODE: u32 = 0o600;

const USAGE: &str = "gate0-license — issues gate0 Enterprise license files

usage:
  gate0-license keygen --secret-key-file <new file>
  gate0-license issue --secret-key-file <file> --customer <name> --features <a,b,c | *> --days <n> --output <new file>
  gate0-license show --file <license file>

keygen never overwrites a file. It prints the kid and public key to paste into TRUSTED_LICENSE_PUBLIC_KEYS
in ee/src/license.rs; keep the secret key file offline.";

// The key file holds both halves of the identity: the stored SLH-DSA-SHA2-256s secret ("slh-dsa-sha2-256s:<base64url>"),
// the public key, and the kid that names them. Only this file and the trusted list need the public half.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SigningKeyFile {
    secret: String,
    public: String,
    kid: String,
}

fn read_flags(arguments: &[String]) -> Result<HashMap<String, String>, String> {
    let mut flags = HashMap::new();
    for pair in arguments.chunks(2) {
        let (Some(flag_name), Some(value)) = (pair[0].strip_prefix("--"), pair.get(1)) else {
            return Err(format!("{} needs a --name and a value", pair[0]));
        };
        flags.insert(flag_name.to_string(), value.clone());
    }
    Ok(flags)
}

fn read_required_flag<'flags>(
    flags: &'flags HashMap<String, String>,
    name: &str,
) -> Result<&'flags String, String> {
    flags
        .get(name)
        .ok_or_else(|| format!("--{name} is required\n\n{USAGE}"))
}

// *SECURITY*  -  The file is created new and readable by its owner only, so a key is never overwritten or left world-readable.
fn write_new_file(path: &str, mode: u32, content: &str) -> Result<(), String> {
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)
        .map_err(|error| format!("cannot create {path}: {error}"))?;
    file.write_all(content.as_bytes())
        .map_err(|error| format!("cannot write {path}: {error}"))
}

fn read_signing_key(path: &str) -> Result<SigningKeyFile, String> {
    let text =
        std::fs::read_to_string(path).map_err(|error| format!("cannot read {path}: {error}"))?;
    let key: SigningKeyFile = serde_json::from_str(&text)
        .map_err(|_| format!("{path} is not a key file keygen wrote"))?;
    let (key_type, public_key) =
        read_slh_dsa_secret(&key.secret).map_err(|error| format!("{path}: {error}"))?;
    if key_type != KEY_TYPE_SLH_DSA_256S || public_key != key.public {
        return Err(format!(
            "{path} does not hold the {KEY_TYPE_SLH_DSA_256S} secret of its public key"
        ));
    }
    Ok(key)
}

fn run_command(command: &str, flags: &HashMap<String, String>) -> Result<(), String> {
    match command {
        "keygen" => {
            let generated = generate_slh_dsa_key(KEY_TYPE_SLH_DSA_256S)?;
            let public = generated.public_key.clone();
            let key = SigningKeyFile {
                secret: generated.stored_secret,
                public: public.clone(),
                kid: license_kid(&public),
            };
            write_new_file(
                read_required_flag(flags, "secret-key-file")?,
                SECRET_KEY_FILE_MODE,
                &serde_json::to_string_pretty(&key).expect("a key file always serializes"),
            )?;
            println!("kid:        {}", key.kid);
            println!("public key: {public}");
            println!(
                "paste (\"{}\", \"{public}\") into TRUSTED_LICENSE_PUBLIC_KEYS in ee/src/license.rs; keep the secret key file offline",
                key.kid
            );
            Ok(())
        }
        "issue" => {
            let key = read_signing_key(read_required_flag(flags, "secret-key-file")?)?;
            let days: i64 = read_required_flag(flags, "days")?
                .parse()
                .ok()
                .filter(|days| *days > 0)
                .ok_or_else(|| "--days must be a whole number above 0".to_string())?;
            let features: Vec<String> = read_required_flag(flags, "features")?
                .split(',')
                .map(|feature| feature.trim().to_string())
                .filter(|feature| !feature.is_empty())
                .collect();
            if features.is_empty() {
                return Err("--features must name at least one feature, or * for all".to_string());
            }

            let issued_at = read_unix_seconds();
            let terms = LicenseTerms {
                license_id: format!("lic-{}", generate_random_hex::<8>()),
                kid: key.kid.clone(),
                customer: read_required_flag(flags, "customer")?.clone(),
                features,
                issued_at,
                expires_at: issued_at + days * SECONDS_PER_DAY,
            };
            let output_path = read_required_flag(flags, "output")?;
            write_new_file(output_path, 0o644, &sign_license(&key.secret, &terms)?)?;

            let is_trusted_by_this_build = TRUSTED_LICENSE_PUBLIC_KEYS
                .iter()
                .any(|(kid, public)| kid == &key.kid && public == &key.public);
            println!(
                "wrote {output_path}: {} for {}, until unix time {}",
                terms.license_id, terms.customer, terms.expires_at
            );
            if !is_trusted_by_this_build {
                eprintln!(
                    "gate0-license: WARNING this build does not trust that signing key, so it will refuse the license"
                );
            }
            Ok(())
        }
        "show" => {
            let path = read_required_flag(flags, "file")?;
            let file_text = std::fs::read_to_string(path)
                .map_err(|error| format!("cannot read {path}: {error}"))?;
            let terms = verify_license_file(&file_text, TRUSTED_LICENSE_PUBLIC_KEYS)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&terms).expect("license terms always serialize")
            );
            Ok(())
        }
        _ => Err(USAGE.to_string()),
    }
}

fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let Some((command, rest)) = arguments.split_first() else {
        eprintln!("{USAGE}");
        std::process::exit(2);
    };

    let outcome = read_flags(rest).and_then(|flags| run_command(command, &flags));
    if let Err(error) = outcome {
        eprintln!("gate0-license: {error}");
        std::process::exit(1);
    }
}
