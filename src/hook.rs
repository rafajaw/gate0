// gate0-hook: a harness runs this program before a tool runs, gives it the proposed call as JSON on stdin, and obeys its
// answer. It is a whole executor on its own: it signs the action with the executor key, asks gate0, verifies the signed
// allow against the owner-signed policy file, and lets the tool run only then. It runs once per call and opens no port.
//
// Harnesses differ and change: where the tool and its arguments are in the input, and how a denial is signalled, come
// from the config, which the installing agent writes from the harness's current documentation and then proves with
// experiments (llms.txt section 6). Any error denies.

use gate0_core::executor::{
    BLOCKED_BY_GATE0, DEFAULT_EXECUTOR_KEY_ENV, DelayedCall, DelayedCallTake, DelayedOutcome,
    ExecutorIdentity, ExecutorNames, ExecutorStateFile, FileOwner, PolicyTrust, SentCall,
    ask_about_delayed_call, compute_call_identity, convert_and_pin_tool_name,
    describe_delayed_call, read_executor_key_text, request_decision, take_due_delayed_call,
    take_released_delayed_call,
};
use gate0_core::util::read_unix_seconds;
use serde::Deserialize;
use serde_json::Value;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

const USAGE: &str = "gate0-hook — ask gate0 before a harness runs a tool

usage:
  <harness> | gate0-hook --config gate0-hook.toml

stdin:  the harness's own description of the proposed call, as JSON
stdout: allow_output on an allow and deny_output on a denial, when the config sets them
exit:   0 only when gate0's signed allow verifies; deny_exit_code otherwise (2 until the config is read, and for this help)
time:   it denies pending_timeout_seconds + 5 s after it starts, whatever it is doing; set the harness's timeout above that";

// The exit code that blocks a tool in Claude Code, Cursor and others; used until the config, and its own code, are read.
const EXIT_CODE_BEFORE_CONFIG: i32 = 2;
// Room beyond the wait for a person: starting, reading the input and the state, signing, verifying and answering.
const WATCHDOG_MARGIN_SECONDS: u64 = 5;
const MAXIMUM_INPUT_BYTES: u64 = 1024 * 1024;
const REASON_PLACEHOLDER: &str = "{reason}";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HookConfig {
    gate0_url: String,
    account_name: String,
    actor: String,
    executor: String,
    // The executor's key: a file only the config's owner can read, or else this environment variable.
    #[serde(default)]
    executor_key_file: Option<PathBuf>,
    #[serde(default = "default_executor_key_env")]
    executor_key_env: String,
    owner_public_key: String,
    policy_file: PathBuf,
    // Where the hook keeps the policy version and owner it accepted, the calls gate0 delayed and the second of its latest
    // call; <config>.state by default. It and its folder must be the config owner's alone.
    #[serde(default)]
    state_file: Option<PathBuf>,
    // How long to wait for a person; keep it below the harness's own timeout for this hook.
    pending_timeout_seconds: u64,
    // JSON pointers (RFC 6901) into the harness's input: the tool's name, its arguments, and optionally the reason.
    tool_name_at: String,
    arguments_at: String,
    #[serde(default)]
    context_at: Option<String>,
    // How this harness learns that a tool must not run: an exit code, and optionally text printed on stdout, in which
    // {reason} becomes the reason as a JSON string. allow_output is printed when the tool may run.
    deny_exit_code: i32,
    #[serde(default)]
    deny_output: Option<String>,
    #[serde(default)]
    allow_output: Option<String>,
}

fn default_executor_key_env() -> String {
    DEFAULT_EXECUTOR_KEY_ENV.to_string()
}

// How this harness is told no.
struct DenialChannel {
    exit_code: i32,
    output: Option<String>,
}

// The denial a panic falls back to: exit code 2 until the config is read, then the config's own.
static DENIAL_ON_PANIC: OnceLock<DenialChannel> = OnceLock::new();

fn main() {
    // *SECURITY*  -  A panic must deny like every other error. Rust's default exit after a panic is 101, which a harness
    // that blocks only on its deny code (Claude Code blocks on 2 alone) reads as "run the tool". This hook is installed
    // before anything else runs, on every thread. It is a backup: the harness must still block when this program cannot
    // start, is killed, or runs past the harness's own timeout (llms.txt section 6).
    std::panic::set_hook(Box::new(|_| {
        deny(
            DENIAL_ON_PANIC.get().unwrap_or(&BEFORE_CONFIG),
            "gate0-hook stopped on an internal error",
        );
    }));
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => deny(
            &BEFORE_CONFIG,
            &format!("cannot start the async runtime: {error}"),
        ),
    };
    runtime.block_on(run());
}

static BEFORE_CONFIG: DenialChannel = DenialChannel {
    exit_code: EXIT_CODE_BEFORE_CONFIG,
    output: None,
};

async fn run() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    // *SECURITY*  -  The hook exits 0 only on a verified allow, so a harness that runs it with the wrong arguments never reads
    // the help as an allow. println! panics on a closed or full stdout, which the tests use to check the panic hook.
    if arguments
        .iter()
        .any(|argument| argument == "--help" || argument == "-h")
    {
        println!("{USAGE}");
        std::process::exit(EXIT_CODE_BEFORE_CONFIG);
    }
    let config_path = match read_config_path(&arguments) {
        Ok(path) => path,
        Err(error) => deny(&BEFORE_CONFIG, &format!("{error}\n\n{USAGE}")),
    };
    let config = match load_config(&config_path) {
        Ok(config) => config,
        Err(error) => deny(&BEFORE_CONFIG, &error),
    };
    let denial = DENIAL_ON_PANIC.get_or_init(|| DenialChannel {
        exit_code: config.deny_exit_code,
        output: config.deny_output.clone(),
    });
    // *SECURITY*  -  One deadline for the whole call: whatever the hook is doing, reading stdin, waiting on the state file's
    // lock, or waiting for gate0, it denies at pending_timeout_seconds plus a margin, so it ends before the harness's own
    // timeout (set above that) and the harness never has to decide what an unfinished hook means.
    let watchdog_seconds = config.pending_timeout_seconds + WATCHDOG_MARGIN_SECONDS;
    std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_secs(watchdog_seconds));
        deny(
            denial,
            &format!("gate0-hook ran out of its {watchdog_seconds} s"),
        );
    });
    match decide_call(&config, &config_path).await {
        Ok(()) => {
            let Some(output) = &config.allow_output else {
                return;
            };
            let mut stdout = std::io::stdout().lock();
            if writeln!(stdout, "{output}")
                .and_then(|()| stdout.flush())
                .is_err()
            {
                deny(denial, "cannot write the allow for the harness");
            }
        }
        Err(reason) => deny(denial, &reason),
    }
}

fn read_config_path(arguments: &[String]) -> Result<PathBuf, String> {
    match arguments {
        [flag, path] if flag == "--config" => Ok(PathBuf::from(path)),
        _ => Err("gate0-hook takes exactly --config <file>".to_string()),
    }
}

// *SECURITY*  -  A denial must never read as an allow. An exit code outside 0 to 255 is cut by the operating system (256
// becomes 0), so it is refused; a denial that exits 0 must print a non-blank deny_output, and that text must differ from
// allow_output.
fn load_config(path: &Path) -> Result<HookConfig, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|error| format!("cannot read the hook config {}: {error}", path.display()))?;
    let config: HookConfig = toml::from_str(&text)
        .map_err(|error| format!("the hook config {} is invalid: {error}", path.display()))?;
    if !(0..=255).contains(&config.deny_exit_code) {
        return Err(format!(
            "the hook config {} sets deny_exit_code {}, which the operating system cuts to another code; use the code this harness blocks on, between 1 and 255",
            path.display(),
            config.deny_exit_code
        ));
    }
    let has_deny_text = config
        .deny_output
        .as_deref()
        .is_some_and(|output| !output.trim().is_empty());
    if config.deny_exit_code == 0 && !has_deny_text {
        return Err(format!(
            "the hook config {} denies with exit code 0 and no deny_output, which a harness would read as an allow; set deny_exit_code to the code this harness blocks on, or deny_output to its denial",
            path.display()
        ));
    }
    if config.deny_output.is_some() && config.deny_output == config.allow_output {
        return Err(format!(
            "the hook config {} prints the same text to allow and to deny; set deny_output to this harness's denial",
            path.display()
        ));
    }
    Ok(config)
}

// *SECURITY*  -  Every write here is best effort: println! and eprintln! panic when a stream is closed or full, and a
// panic while denying must not turn into another exit code. The exit code is the denial; the text only explains it.
fn deny(denial: &DenialChannel, reason: &str) -> ! {
    let _best_effort = writeln!(
        std::io::stderr(),
        "gate0-hook: {reason}; the tool must not run"
    );
    if let Some(output) = &denial.output {
        let reason_text = serde_json::to_string(&format!("gate0: {reason}"))
            .unwrap_or_else(|_| "\"gate0: denied\"".to_string());
        let mut stdout = std::io::stdout();
        let _best_effort = writeln!(
            stdout,
            "{}",
            output.replace(REASON_PLACEHOLDER, &reason_text)
        )
        .and_then(|()| stdout.flush());
    }
    std::process::exit(denial.exit_code)
}

fn read_input() -> Result<Value, String> {
    let mut input = String::new();
    std::io::stdin()
        .take(MAXIMUM_INPUT_BYTES)
        .read_to_string(&mut input)
        .map_err(|error| format!("cannot read the proposed call from stdin: {error}"))?;
    let value: Value =
        serde_json::from_str(&input).map_err(|error| format!("stdin is not JSON: {error}"))?;
    if !value.is_object() {
        return Err("stdin is not a JSON object".to_string());
    }
    Ok(value)
}

// Ok means gate0's signed allow for exactly this call verified; every other outcome is the reason the tool must not run.
async fn decide_call(config: &HookConfig, config_path: &Path) -> Result<(), String> {
    let input = read_input()?;
    let harness_tool_name = input
        .pointer(&config.tool_name_at)
        .and_then(Value::as_str)
        .ok_or_else(|| {
            format!(
                "the input has no tool name at {}; set tool_name_at to where this harness puts it",
                config.tool_name_at
            )
        })?;
    let arguments = input.pointer(&config.arguments_at).cloned().ok_or_else(|| format!("the input has no arguments at {}; set arguments_at to where this harness puts them", config.arguments_at))?;
    let context = config
        .context_at
        .as_deref()
        .and_then(|at| input.pointer(at))
        .cloned();

    let config_owner = FileOwner::of(config_path)?;
    let (key_text, key_source) = read_executor_key_text(
        config.executor_key_file.as_deref(),
        &config.executor_key_env,
        &config_owner,
    )?;
    let names = ExecutorNames {
        gate0_url: &config.gate0_url,
        account_name: &config.account_name,
        actor: &config.actor,
        executor: &config.executor,
    };
    let identity = ExecutorIdentity::load(&names, &key_text, &key_source)?;
    let state_path = config
        .state_file
        .clone()
        .unwrap_or_else(|| gate0_core::executor::compose_default_state_path(config_path));
    let trust = PolicyTrust::new(
        config.policy_file.clone(),
        &config.owner_public_key,
        ExecutorStateFile::new(state_path, config_owner),
    );

    // *SECURITY*  -  The hook lives for one call, so what must outlast it, the delayed calls and the original tool names, is
    // kept in the state file under its lock: of two hooks resuming one delayed call only one takes it.
    let account_name = identity.account_name.clone();
    let tool_name = convert_and_pin_tool_name(&trust.state_file, &account_name, harness_tool_name)?;
    let call_identity = compute_call_identity(&tool_name, &arguments);
    let taken = trust.state_file.update(&account_name, |state| {
        Ok(take_due_delayed_call(
            &mut state.delayed_calls,
            &call_identity,
            read_unix_seconds(),
        ))
    })?;
    match taken {
        DelayedCallTake::NotDue(delayed_until) => return Err(describe_delayed_call(delayed_until)),
        DelayedCallTake::CheckEarly(delayed) => {
            return check_early_release(
                &identity,
                &trust,
                &call_identity,
                delayed,
                config.pending_timeout_seconds,
            )
            .await;
        }
        DelayedCallTake::Taken(delayed) => {
            return resume_delayed_call(
                &identity,
                &trust,
                &call_identity,
                delayed,
                config.pending_timeout_seconds,
            )
            .await;
        }
        DelayedCallTake::NotWaiting => {}
    }

    let call = SentCall::compose(
        &tool_name,
        &arguments,
        context.as_ref(),
        &[],
        read_unix_seconds(),
    );
    let decision =
        request_decision(&identity, &trust, &call, config.pending_timeout_seconds).await?;
    if let Some(delayed_until) = decision["delayed_until"].as_i64() {
        let checked_at = call.timestamp;
        keep_delayed_call(
            &trust,
            &account_name,
            &call_identity,
            DelayedCall {
                call,
                delayed_until,
                checked_at,
            },
        )?;
        return Err(describe_delayed_call(delayed_until));
    }
    if decision["allow"] != serde_json::json!(true) {
        return Err(BLOCKED_BY_GATE0.to_string());
    }
    Ok(())
}

fn keep_delayed_call(
    trust: &PolicyTrust,
    account_name: &str,
    call_identity: &str,
    delayed: DelayedCall,
) -> Result<(), String> {
    trust.state_file.update(account_name, |state| {
        state
            .delayed_calls
            .insert(call_identity.to_string(), delayed);
        Ok(())
    })
}

// Before a delayed call's time: run it only if people released it early and gate0's allow verifies; otherwise it keeps
// waiting, unless gate0's answer is final.
async fn check_early_release(
    identity: &ExecutorIdentity,
    trust: &PolicyTrust,
    call_identity: &str,
    delayed: DelayedCall,
    wait_seconds: u64,
) -> Result<(), String> {
    let sha256 = delayed.call.sha256.clone();
    let take_it = || {
        trust.state_file.update(&identity.account_name, |state| {
            Ok(take_released_delayed_call(
                &mut state.delayed_calls,
                call_identity,
                &sha256,
            ))
        })
    };
    match ask_about_delayed_call(identity, trust, delayed, wait_seconds).await {
        DelayedOutcome::Allowed => {
            if take_it()? {
                Ok(())
            } else {
                Err("another run of this hook already took this released call".to_string())
            }
        }
        DelayedOutcome::StillDelayed(delayed) => Err(describe_delayed_call(delayed.delayed_until)),
        DelayedOutcome::Unanswered(_, error) => Err(error),
        DelayedOutcome::Refused(reason) => {
            take_it()?;
            Err(reason)
        }
    }
}

async fn resume_delayed_call(
    identity: &ExecutorIdentity,
    trust: &PolicyTrust,
    call_identity: &str,
    delayed: DelayedCall,
    wait_seconds: u64,
) -> Result<(), String> {
    match ask_about_delayed_call(identity, trust, delayed, wait_seconds).await {
        DelayedOutcome::Allowed => Ok(()),
        DelayedOutcome::StillDelayed(delayed) => {
            let delayed_until = delayed.delayed_until;
            keep_delayed_call(trust, &identity.account_name, call_identity, delayed)?;
            Err(describe_delayed_call(delayed_until))
        }
        DelayedOutcome::Unanswered(delayed, error) => {
            keep_delayed_call(trust, &identity.account_name, call_identity, delayed)?;
            Err(error)
        }
        DelayedOutcome::Refused(reason) => Err(reason),
    }
}
