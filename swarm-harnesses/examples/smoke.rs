use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Stdio;

use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;

use swarm_core::config::effective::{ApiKeySource, ResolvedUpstream};
use swarm_core::config::host::HostSecrets;
use swarm_core::config::primitives::{AgentRole, FsAccessMode, HarnessKind, ModelId};
use swarm_harnesses::{HarnessEvent, HarnessRunRequest, OutputAccumulator, adapter_for};
use swarm_sandbox::start_sandbox_proxy;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Usage:
    //   cargo run -p swarm-harnesses --example smoke -- \
    //     <claude|codex|pi> <path-to-bin> <model-name> <llama-base-url>
    let mut args = std::env::args().skip(1);
    let kind_str = args.next().expect("arg 1: claude | codex | pi");
    let bin = PathBuf::from(args.next().expect("arg 2: path to harness binary"));
    let model = ModelId(args.next().expect("arg 3: model name"));
    let base_url = args.next().expect("arg 4: llama-server base_url");

    let kind = match kind_str.as_str() {
        "claude" => HarnessKind::Claude,
        "codex" => HarnessKind::Codex,
        "pi" => HarnessKind::Pi,
        other => panic!("unknown harness '{other}'"),
    };

    // 1. Start the real ephemeral IPv4 TLS proxy pointing at local llama-server
    let upstream = ResolvedUpstream {
        base_url,
        tls_server_name: None,
        require_mtls: false,
        identity: None,
        api_key_source: ApiKeySource::None,
    };
    let (binding, _proxy) =
        start_sandbox_proxy(&model, &upstream, &[], &HostSecrets::default(), None).await?;
    println!("[proxy] listening at {}", binding.base_url());

    // 2. Stage synthetic HOME + ephemeral CA PEM into a temp directory
    let run_dir = std::env::temp_dir().join(format!("swarm-smoke-{kind_str}"));
    let _ = tokio::fs::remove_dir_all(&run_dir).await;
    let home_dir = run_dir.join("home");
    let ca_file = run_dir.join("ca.pem");
    tokio::fs::create_dir_all(&home_dir).await?;
    tokio::fs::write(&ca_file, binding.ca_cert_pem.as_bytes()).await?;

    // 3. Build harness args, env, and staged config files via HarnessAdapter
    let adapter = adapter_for(kind);
    let prepared = adapter.prepare(&HarnessRunRequest {
        role: AgentRole::Worker,
        model: &model,
        fs_access: FsAccessMode::ReadOnly,
        max_context_size: 128_000,
        output_schema: None,
        planner_capabilities: None,
        additional_mounts: &[],
        mcps: &[],
        proxy: &binding,
        system_prompt: None,
        prompt: "List the files in the current directory using a read-only tool, then reply in one sentence.",
        extra_path_dirs: &[],
        extra_lib_dirs: &[],
        sandbox_home: &home_dir,
        session_id: None,
        resume_session: false,
    })?;

    for (rel, content) in &prepared.staged_home_files {
        let dest = home_dir.join(rel);
        if let Some(parent) = dest.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        tokio::fs::write(&dest, content.as_bytes()).await?;
    }

    // 4. Spawn harness with clean env (mirrors cmd.rs allowlist + ephemeral CA roots)
    let mut env = BTreeMap::new();
    env.insert("PATH".into(), std::env::var("PATH").unwrap_or_default());
    env.insert("HOME".into(), home_dir.to_string_lossy().into_owned());
    env.insert("TMPDIR".into(), run_dir.to_string_lossy().into_owned());
    for var in [
        "SSL_CERT_FILE",
        "NODE_EXTRA_CA_CERTS",
        "REQUESTS_CA_BUNDLE",
        "CURL_CA_BUNDLE",
    ] {
        env.insert(var.into(), ca_file.to_string_lossy().into_owned());
    }
    env.extend(prepared.env);

    println!("[spawn] {} {:?}", bin.display(), prepared.args);
    let mut child = Command::new(&bin)
        .args(&prepared.args)
        .env_clear()
        .envs(&env)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    let stdout = child.stdout.take().unwrap();
    let stderr = child.stderr.take().unwrap();
    let mut stdin = child.stdin.take().unwrap();
    tokio::spawn(async move {
        use tokio::io::AsyncWriteExt;
        stdin
            .write_all(prepared.stdin_payload.unwrap().as_bytes())
            .await
            .unwrap();
        let _ = stdin.shutdown().await;
    });

    let stderr_task = tokio::spawn(async move {
        let mut lines = BufReader::new(stderr).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            eprintln!("[stderr] {line}");
        }
    });

    let mut lines = BufReader::new(stdout).lines();
    let mut saw_tool_call = false;
    let mut saw_final = false;
    let mut acc = OutputAccumulator::default();

    while let Some(line) = lines.next_line().await? {
        let events = adapter.parse_stdout_line(&line);
        if events.is_empty() {
            println!("[unparsed] {line}");
            continue;
        }
        for ev in events {
            acc.push(&ev);
            match &ev {
                HarnessEvent::ToolCall(tc) => {
                    saw_tool_call = true;
                    println!(
                        "[EVENT ToolCall] name={} class={:?} summary={}",
                        tc.raw_tool_name, tc.classification, tc.summary
                    );
                }
                HarnessEvent::FinalOutput {
                    text,
                    structured,
                    is_error,
                } => {
                    saw_final = true;
                    println!(
                        "[EVENT FinalOutput] is_error={is_error} structured={} text={text}",
                        structured.is_some()
                    );
                }
                HarnessEvent::AssistantText(t) => println!("[EVENT Text] {t}"),
                HarnessEvent::StepUsage { usage, .. } | HarnessEvent::TotalUsage(usage) => {
                    println!(
                        "[EVENT Usage] in={} out={}",
                        usage.input_tokens, usage.output_tokens
                    );
                }
                HarnessEvent::Ignored => {}
                HarnessEvent::TurnComplete => println!("[EVENT TurnComplete]"),
                HarnessEvent::Diagnostic { severity, message } => {
                    println!("[EVENT Diagnostic:{severity:?}] {message}");
                },
            }
        }
    }

    let status = child.wait().await?;
    let _ = stderr_task.await;
    println!("[acc] result={:?}", acc.finish());
    println!("[done] exit={status} saw_tool_call={saw_tool_call} saw_final={saw_final}");

    let _ = tokio::fs::remove_dir_all(&run_dir).await;
    Ok(())
}
