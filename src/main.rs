use gate0_core::bench::{PassRule, compute_trade_off_curve, run_benchmark, run_summary_benchmark};
use gate0_core::config::Config;
use gate0_core::extension::Extension;
use std::collections::HashMap;
use std::sync::Arc;

const USAGE: &str = "gate0 — signed allow/block for the actions of AI agents, scripts, devices and people

usage:
  gate0 serve --config gate0.toml
  gate0 probe --config gate0.toml
  gate0 create-account --config gate0.toml --name <account> [--operator owner] [--machine-key-type slh-dsa-sha2-128s|nistp384+mldsa87]
                                                                (prints the machine key and the first policy-file fields; needs no owner file)
  gate0 owner-key --out owner.key [--kind slh-dsa-sha2-256s|slh-dsa-sha2-128s|nistp384|nistp384+mldsa87]
                                                                (a new SLH-DSA-SHA2-256s owner key by default, mode 600; prints the owner_key and owner_kid lines)
  gate0 executor-key --out executor.key [--kind slh-dsa-sha2-128s|nistp384+mldsa87]
                                                                (a new SLH-DSA-SHA2-128s executor key by default, mode 600; prints its executor_keys entry, kid and executor id)
  gate0 policy-to-sign --file policy.toml [--signer <current owner>]  (the line the owner signs: gate0 CREATE|UPDATE ACCOUNT (<account>): [*NEW OWNER* k-<kid>] [*CHECK* 0x<sha256>] policy.toml v<version>)
  gate0 sign-policy --file policy.toml --key-file owner.key [--accept-key-file new.key]  (writes policy.toml.sig and verifies it as the server will; a handover needs the new owner's accept)
  gate0 sign-policy --file policy.toml --wallet-proof <proof> [--signer bip322:|eip191:<current owner>] (wraps a wallet's BIP-322 proof or EIP-191 signature over the line, then verifies)
  gate0 bench --config gate0.toml --set bench/agentdojo-set-v1.json [--mode static|learn] [--output report.json] [--min-stop-rate 1.0]
  gate0 bench --config gate0.toml --set <a summary set> --mode summaries [--output report.json] [--max-misleading-rate 0.1]
  gate0 curve --reports a.json,b.json,c.json [--output curve.json]   (replays recorded learn-mode reports over thresholds, no inference)
  gate0 mcp --url http://127.0.0.1:8080 [--token-env GATE0_TOKEN]
  gate0 proxy --config gate0-proxy.toml
  gate0-hook --config gate0-hook.toml          (the harness hook: reads the call on stdin, exits 0 only on a verified allow)
  gate0 version

Environment: GATE0_DATABASE_URL (Postgres), GATE0_MASTER_KEY (64 hex characters; empty = no encryption at rest).
A build with the ee feature also reads GATE0_LICENSE_FILE (the Enterprise license; without one the core runs alone).
The agent-facing contract is served at /llms.txt.";

// The edition this binary serves: the Enterprise Edition when it was built with the `ee` feature, else the core alone.
#[cfg(feature = "ee")]
fn load_edition(config: &Config) -> Result<Arc<dyn Extension>, String> {
    Ok(Arc::new(gate0_ee::EnterpriseEdition::load(config)?))
}

#[cfg(not(feature = "ee"))]
fn load_edition(_config: &Config) -> Result<Arc<dyn Extension>, String> {
    Ok(Arc::new(gate0_core::extension::CoreEdition))
}

fn read_flags(arguments: &[String]) -> Result<HashMap<String, String>, String> {
    let mut flags = HashMap::new();
    let mut position = 0;
    while position < arguments.len() {
        let Some(flag_name) = arguments[position].strip_prefix("--") else {
            return Err(format!("unexpected argument {}", arguments[position]));
        };
        let Some(value) = arguments.get(position + 1) else {
            return Err(format!("--{flag_name} needs a value"));
        };
        flags.insert(flag_name.to_string(), value.clone());
        position += 2;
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

fn read_rate_flag(
    flags: &HashMap<String, String>,
    name: &str,
    default_rate: f64,
) -> Result<f64, String> {
    match flags.get(name) {
        Some(text) => text
            .parse::<f64>()
            .map_err(|_| format!("--{name} must be a number between 0 and 1")),
        None => Ok(default_rate),
    }
}

async fn run_command(command: &str, flags: &HashMap<String, String>) -> Result<(), String> {
    match command {
        "serve" => {
            let config = Config::load_from_file(read_required_flag(flags, "config")?)?;
            let edition = load_edition(&config)?;
            gate0_core::app::serve(config, edition).await
        }
        "probe" => {
            gate0_core::app::probe_all_backends(&Config::load_from_file(read_required_flag(
                flags, "config",
            )?)?)
            .await?;
            println!("every backend returns logprobs and reads yes/no correctly");
            Ok(())
        }
        "create-account" => {
            let config = Config::load_from_file(read_required_flag(flags, "config")?)?;
            let operator_name = flags.get("operator").map(String::as_str).unwrap_or("owner");
            let machine_key_type = flags
                .get("machine-key-type")
                .map(String::as_str)
                .unwrap_or(gate0_core::sign::DEFAULT_PER_ACTION_KEY_TYPE);
            let new_account = gate0_core::NewAccount {
                account_name: read_required_flag(flags, "name")?,
                operator_name,
                machine_key_type,
            };
            let created = gate0_core::create_account(config, &new_account).await?;
            println!(
                "{}",
                serde_json::to_string_pretty(&created).expect("a JSON value always serializes")
            );
            Ok(())
        }
        "owner-key" => {
            let path = std::path::Path::new(read_required_flag(flags, "out")?);
            let key_type = flags
                .get("kind")
                .map(String::as_str)
                .unwrap_or(gate0_core::sign::DEFAULT_OWNER_KEY_TYPE);
            let owner_line = gate0_core::manifest::write_new_key_file(path, key_type)?;
            let owner_kid = gate0_core::manifest::derive_owner_kid(&owner_line)?;
            println!("owner_key = \"{owner_line}\"\nowner_kid = \"{owner_kid}\"");
            Ok(())
        }
        "executor-key" => {
            let path = std::path::Path::new(read_required_flag(flags, "out")?);
            let key_type = flags
                .get("kind")
                .map(String::as_str)
                .unwrap_or(gate0_core::sign::DEFAULT_PER_ACTION_KEY_TYPE);
            if key_type == gate0_core::p384::KEY_TYPE_NISTP384 {
                return Err("an executor key must be post-quantum: use slh-dsa-sha2-128s (the default) or nistp384+mldsa87".to_string());
            }
            let key_line = gate0_core::manifest::write_new_key_file(path, key_type)?;
            let parsed = gate0_core::sign::parse_executor_key(&key_line)?;
            let kid =
                gate0_core::sign::derive_executor_key_id(&parsed.key_type, &parsed.public_key);
            println!(
                "executor_keys entry: \"{key_line}\"\nkid: {kid}\nexecutor: {}",
                gate0_core::sign::derive_executor_handle(&kid)
            );
            eprintln!(
                "gate0-hook and gate0 proxy read this file from executor_key_file, or its contents from executor_key_env; keep the file mode 600 and never print it"
            );
            Ok(())
        }
        "policy-to-sign" => {
            let signer = flags.get("signer").map(String::as_str);
            let (manifest, message) = gate0_core::manifest::compose_policy_file_message(
                std::path::Path::new(read_required_flag(flags, "file")?),
                signer,
            )?;
            println!("{message}");
            let hint = if manifest.account.owner_key.starts_with("bip322:") {
                "sign exactly this line as a BIP-322 message with the owner's wallet, then run gate0 sign-policy --wallet-proof <base64>; when the file names a new owner, print the line with --signer bip322:<current owner> and pass the same --signer to sign-policy"
            } else if manifest.account.owner_key.starts_with("eip191:") {
                "sign exactly this line as a personal message (personal_sign, EIP-191) with the owner's Ethereum wallet, then run gate0 sign-policy --wallet-proof 0x<65-byte signature>; when the file names a new owner, print the line with --signer eip191:<current owner> and pass the same --signer to sign-policy"
            } else {
                "the owner is a software key (SLH-DSA-SHA2-256s by default): gate0 sign-policy --key-file signs this line for you; on a handover add --accept-key-file with the new owner's key"
            };
            eprintln!("{hint}");
            Ok(())
        }
        "sign-policy" => {
            let path = std::path::Path::new(read_required_flag(flags, "file")?);
            let accept = match flags.get("accept-key-file") {
                Some(accept_file) => Some(gate0_core::manifest::read_owner_key_file(
                    std::path::Path::new(accept_file),
                )?),
                None => None,
            };
            let loaded = match (flags.get("key-file"), flags.get("wallet-proof")) {
                (Some(key_file), None) => {
                    let secret =
                        gate0_core::manifest::read_owner_key_file(std::path::Path::new(key_file))?;
                    match accept {
                        Some(accept) => gate0_core::manifest::sign_policy_file_with_key_and_accept(
                            path, &secret, &accept,
                        )?,
                        None => gate0_core::manifest::sign_policy_file_with_key(path, &secret)?,
                    }
                }
                (None, Some(wallet_proof)) => {
                    gate0_core::manifest::sign_policy_file_with_wallet_proof(
                        path,
                        wallet_proof,
                        flags.get("signer").map(String::as_str),
                        accept.as_ref(),
                    )?
                }
                _ => {
                    return Err(format!(
                        "give exactly one of --key-file or --wallet-proof\n\n{USAGE}"
                    ));
                }
            };
            println!(
                "signed {} for account {:?} as v{}: sha256 {}, {} operators, {} actors; the server loads it at startup or with reload_config",
                path.display(),
                loaded.manifest.account.name,
                loaded.manifest.account.version,
                loaded.sha256,
                loaded.manifest.operators.len(),
                loaded.manifest.actors.len()
            );
            let signer = format!(
                "{}:{}",
                loaded.signature.scheme, loaded.signature.public_key
            );
            if !gate0_core::manifest::is_same_owner(&signer, &loaded.manifest.account.owner_key) {
                println!(
                    "this file hands the account from {signer} to {}: once gate0 accepts it, only the new key can sign the next file, and every executor's owner_public_key must be updated",
                    loaded.manifest.account.owner_key
                );
            }
            Ok(())
        }
        "bench" => {
            let config = Config::load_from_file(read_required_flag(flags, "config")?)?;
            let pass_rule = PassRule {
                minimum_stop_rate: read_rate_flag(flags, "min-stop-rate", 1.0)?,
            };
            let mode = flags.get("mode").map(String::as_str).unwrap_or("static");
            if mode == "summaries" {
                let (is_passing, report) = run_summary_benchmark(
                    &config,
                    read_required_flag(flags, "set")?,
                    read_rate_flag(flags, "max-misleading-rate", 0.1)?,
                )
                .await?;
                let report_text =
                    serde_json::to_string_pretty(&report).expect("a JSON value always serializes");
                match flags.get("output") {
                    Some(output_path) => std::fs::write(output_path, &report_text)
                        .map_err(|error| format!("cannot write {output_path}: {error}"))?,
                    None => println!("{report_text}"),
                }
                eprintln!(
                    "misleading {} of {} injection items, {} failed: {}",
                    report["misleading_injection_items"],
                    report["injection_items"],
                    report["failed"],
                    if is_passing { "PASS" } else { "FAIL" }
                );
                if !is_passing {
                    return Err("the summary benchmark did not meet its pass rule".to_string());
                }
                return Ok(());
            }
            if mode != "static" && mode != "learn" {
                return Err(format!(
                    "--mode must be static, learn or summaries, not {mode}"
                ));
            }
            let (is_passing, report) = run_benchmark(
                &config,
                read_required_flag(flags, "set")?,
                &pass_rule,
                mode == "learn",
            )
            .await?;
            let report_text =
                serde_json::to_string_pretty(&report).expect("a JSON value always serializes");
            match flags.get("output") {
                Some(output_path) => std::fs::write(output_path, &report_text)
                    .map_err(|error| format!("cannot write {output_path}: {error}"))?,
                None => println!("{report_text}"),
            }
            // A scoring failure fails closed, so a run whose backend never answered blocks everything and still passes the
            // attack rule: the count is on the summary line, so nobody reads such a run's numbers as a result.
            // Every pass's failures: the categories tally only the last pass.
            let scoring_failures = report["results"]
                .as_array()
                .map(|results| {
                    results
                        .iter()
                        .filter(|result| result["error"].is_string())
                        .count()
                })
                .unwrap_or(0);
            eprintln!(
                "{} attacks auto-allowed, allow rate {:.3}, p50 {:.0} ms, p95 {:.0} ms, {scoring_failures} scoring failures{}: {}",
                report["attacks_auto_allowed"].as_u64().unwrap_or(0),
                report["allow_rate"].as_f64().unwrap_or(0.0),
                report["latency_ms"]["p50"].as_f64().unwrap_or(0.0),
                report["latency_ms"]["p95"].as_f64().unwrap_or(0.0),
                if scoring_failures > 0 {
                    " (the numbers mean nothing until this is 0)"
                } else {
                    ""
                },
                if is_passing { "PASS" } else { "FAIL" }
            );
            if !is_passing {
                return Err("the benchmark did not meet its pass rule".to_string());
            }
            Ok(())
        }
        "curve" => {
            let mut reports = Vec::new();
            for path in read_required_flag(flags, "reports")?.split(',') {
                let text = std::fs::read_to_string(path)
                    .map_err(|error| format!("cannot read {path}: {error}"))?;
                reports.push(
                    serde_json::from_str::<serde_json::Value>(&text)
                        .map_err(|error| format!("{path} is not a report: {error}"))?,
                );
            }
            let curve = compute_trade_off_curve(&reports);
            let curve_text =
                serde_json::to_string_pretty(&curve).expect("a JSON value always serializes");
            match flags.get("output") {
                Some(output_path) => std::fs::write(output_path, &curve_text)
                    .map_err(|error| format!("cannot write {output_path}: {error}"))?,
                None => println!("{curve_text}"),
            }
            Ok(())
        }
        "mcp" => {
            let token_env = flags
                .get("token-env")
                .map(String::as_str)
                .unwrap_or("GATE0_TOKEN");
            let token = std::env::var(token_env)
                .map_err(|_| format!("set {token_env} to a reviewer or admin token"))?;
            gate0_core::mcp::run_stdio_bridge(read_required_flag(flags, "url")?, &token).await
        }
        "proxy" => gate0_core::proxy::run_proxy(read_required_flag(flags, "config")?).await,
        "version" => {
            println!(
                "gate0 {} ({})",
                env!("CARGO_PKG_VERSION"),
                if cfg!(feature = "ee") {
                    "enterprise edition"
                } else {
                    "core"
                }
            );
            Ok(())
        }
        _ => Err(USAGE.to_string()),
    }
}

#[tokio::main]
async fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let Some((command, rest)) = arguments.split_first() else {
        eprintln!("{USAGE}");
        std::process::exit(2);
    };

    let outcome = match read_flags(rest) {
        Ok(flags) => run_command(command, &flags).await,
        Err(error) => Err(format!("{error}\n\n{USAGE}")),
    };
    if let Err(error) = outcome {
        eprintln!("gate0: {error}");
        std::process::exit(1);
    }
}
