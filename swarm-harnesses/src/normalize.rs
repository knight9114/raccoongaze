use serde_json::Value;

use swarm_core::config::primitives::ToolCategory;

use crate::types::ToolClassification;

const MAX_SUMMARY_CHARS: usize = 512;

pub fn classify_tool_name(raw_name: &str, input: &Value) -> ToolClassification {
    let lower = raw_name.to_ascii_lowercase();

    // 1. MCP tools across Claude (`mcp__server__tool`), Codex (`mcp_tool_call`), and Pi (`mcp_*`)
    if lower.starts_with("mcp_") {
        return ToolClassification::Category(ToolCategory::McpTool);
    }

    // 2. Explicitly safe read-only inspection tools
    if matches!(
        lower.as_str(),
        "read"
            | "read_file"
            | "grep"
            | "glob"
            | "ls"
            | "find"
            | "list_dir"
            | "todowrite"
            | "todoread"
    ) {
        return ToolClassification::ReadOnlySafe;
    }

    // 3. Shell / command execution
    if matches!(
        lower.as_str(),
        "bash" | "shell" | "exec" | "command_execution" | "run_command"
    ) {
        return ToolClassification::Category(ToolCategory::ShellExec);
    }

    // 4. File write vs. file delete (inspect Codex `file_change` payload for deletes)
    if matches!(
        lower.as_str(),
        "edit" | "write" | "multiedit" | "notebookedit" | "apply_patch" | "file_change"
    ) {
        if is_file_delete_payload(input) {
            return ToolClassification::Category(ToolCategory::FileDelete);
        }
        return ToolClassification::Category(ToolCategory::FileWrite);
    }

    if matches!(lower.as_str(), "delete" | "delete_file" | "remove_file") {
        return ToolClassification::Category(ToolCategory::FileDelete);
    }

    // 5. Network / web tools
    if matches!(
        lower.as_str(),
        "webfetch" | "websearch" | "web_search" | "fetch_url"
    ) {
        return ToolClassification::Category(ToolCategory::Network);
    }

    // 6. Subagent spawning
    if matches!(
        lower.as_str(),
        "task" | "agent" | "subagent" | "dispatch_agent"
    ) {
        return ToolClassification::Category(ToolCategory::Subagent);
    }

    // 7. Fail-closed on any newly introduced or unrecognized harness tool
    ToolClassification::UnknownFailClosed
}

fn is_file_delete_payload(input: &Value) -> bool {
    if let Some(changes) = input.get("changes").and_then(Value::as_array) {
        return changes
            .iter()
            .any(|c| c.get("kind").and_then(Value::as_str) == Some("delete"));
    }
    if input.get("kind").and_then(Value::as_str) == Some("delete") {
        return true;
    }
    if input
        .as_str()
        .is_some_and(|text| text.contains("*** Delete File:"))
    {
        return true;
    }
    // Catch text-based `apply_patch` deletions (`*** Delete File: ...`)
    for key in ["patch", "input", "diff", "content", "raw"] {
        if let Some(text) = input.get(key).and_then(Value::as_str)
            && text.contains("*** Delete File:")
        {
            return true;
        }
    }
    false
}

/// Helper for `swarm-agent`: decides whether a normalized tool call requires Auditor review.
pub fn requires_runtime_audit(
    classification: ToolClassification,
    reviewed_tools: &std::collections::BTreeSet<ToolCategory>,
) -> bool {
    match classification {
        ToolClassification::ReadOnlySafe => false,
        ToolClassification::Category(cat) => reviewed_tools.contains(&cat),
        ToolClassification::UnknownFailClosed => true,
    }
}

pub fn summarize_tool_input(name: &str, input: &Value) -> String {
    let raw = if let Some(cmd) = input.get("command").and_then(Value::as_str) {
        format!("{name}: {cmd}")
    } else if let Some(path) = input
        .get("file_path")
        .or_else(|| input.get("path"))
        .and_then(Value::as_str)
    {
        format!("{name}: {path}")
    } else if let Some(pattern) = input.get("pattern").and_then(Value::as_str) {
        format!("{name}: {pattern}")
    } else {
        return name.to_string();
    };

    if raw.chars().count() <= MAX_SUMMARY_CHARS {
        raw
    } else {
        let truncated: String = raw.chars().take(MAX_SUMMARY_CHARS).collect();
        format!("{truncated}…")
    }
}
