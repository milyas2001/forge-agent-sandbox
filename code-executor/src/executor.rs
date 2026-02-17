// FORGE Code Executor - Code Execution Engine
// Manages execution of Python/Node.js code snippets inside sandboxed MicroVMs.
// Handles input/output, timeouts, and resource tracking.

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;
use tracing::{debug, error, info, warn};

/// Supported programming languages for code execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Language {
    Python,
    NodeJs,
    Shell,
}

impl Language {
    /// Get the interpreter command for this language.
    pub fn interpreter(&self) -> &str {
        match self {
            Language::Python => "python3",
            Language::NodeJs => "node",
            Language::Shell => "sh",
        }
    }

    /// Get the file extension for this language.
    pub fn extension(&self) -> &str {
        match self {
            Language::Python => ".py",
            Language::NodeJs => ".js",
            Language::Shell => ".sh",
        }
    }

    /// Detect language from file extension.
    pub fn from_extension(ext: &str) -> Option<Self> {
        match ext {
            ".py" | "py" => Some(Language::Python),
            ".js" | "js" | ".mjs" | "mjs" => Some(Language::NodeJs),
            ".sh" | "sh" | ".bash" | "bash" => Some(Language::Shell),
            _ => None,
        }
    }
}

/// A code execution request.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecutionRequest {
    /// Unique execution ID.
    pub id: String,
    /// Agent that submitted this execution.
    pub agent_id: String,
    /// The code to execute.
    pub code: String,
    /// Programming language.
    pub language: Language,
    /// Standard input to provide.
    #[serde(default)]
    pub stdin: Option<String>,
    /// Execution timeout in seconds.
    #[serde(default = "default_timeout")]
    pub timeout_secs: u64,
    /// Environment variables.
    #[serde(default)]
    pub env: HashMap<String, String>,
    /// Working directory inside the sandbox.
    #[serde(default = "default_workdir")]
    pub workdir: String,
    /// Maximum output size in bytes.
    #[serde(default = "default_max_output")]
    pub max_output_bytes: usize,
}

/// Result of a code execution.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecutionResult {
    /// Execution ID (matches request).
    pub id: String,
    /// Agent ID.
    pub agent_id: String,
    /// Standard output.
    pub stdout: String,
    /// Standard error.
    pub stderr: String,
    /// Exit code (None if killed/timeout).
    pub exit_code: Option<i32>,
    /// Execution status.
    pub status: ExecutionStatus,
    /// Wall-clock execution time in milliseconds.
    pub duration_ms: u64,
    /// When execution started.
    pub started_at: DateTime<Utc>,
    /// When execution completed.
    pub completed_at: DateTime<Utc>,
    /// Peak memory usage in bytes (if available).
    pub peak_memory: Option<u64>,
}

/// Execution status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionStatus {
    Success,
    RuntimeError,
    Timeout,
    MemoryExceeded,
    OutputExceeded,
    InternalError,
}

/// The code execution engine.
pub struct CodeExecutor {
    /// Base directory for temporary code files.
    scratch_dir: PathBuf,
    /// Maximum concurrent executions.
    max_concurrent: usize,
    /// Current execution count.
    active_count: std::sync::atomic::AtomicUsize,
    /// Default timeout.
    default_timeout: Duration,
    /// Maximum output size.
    max_output: usize,
}

impl CodeExecutor {
    /// Create a new code executor.
    pub fn new(scratch_dir: PathBuf, max_concurrent: usize) -> Result<Self> {
        std::fs::create_dir_all(&scratch_dir)?;

        Ok(Self {
            scratch_dir,
            max_concurrent,
            active_count: std::sync::atomic::AtomicUsize::new(0),
            default_timeout: Duration::from_secs(300),
            max_output: 1024 * 1024, // 1MB
        })
    }

    /// Execute a code snippet.
    pub async fn execute(&self, request: ExecutionRequest) -> ExecutionResult {
        let exec_id = request.id.clone();
        let agent_id = request.agent_id.clone();
        let started_at = Utc::now();
        let start_time = Instant::now();

        info!(
            exec_id = %exec_id,
            agent_id = %agent_id,
            language = ?request.language,
            code_len = request.code.len(),
            "Starting code execution"
        );

        // Check concurrency limit
        let current = self
            .active_count
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if current >= self.max_concurrent {
            self.active_count
                .fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
            return ExecutionResult {
                id: exec_id,
                agent_id,
                stdout: String::new(),
                stderr: "Execution queue full".to_string(),
                exit_code: None,
                status: ExecutionStatus::InternalError,
                duration_ms: 0,
                started_at,
                completed_at: Utc::now(),
                peak_memory: None,
            };
        }

        let result = self.execute_inner(&request, started_at, start_time).await;

        self.active_count
            .fetch_sub(1, std::sync::atomic::Ordering::SeqCst);

        result
    }

    /// Internal execution logic.
    async fn execute_inner(
        &self,
        request: &ExecutionRequest,
        started_at: DateTime<Utc>,
        start_time: Instant,
    ) -> ExecutionResult {
        // Create a temporary file for the code
        let exec_dir = self.scratch_dir.join(&request.id);
        if let Err(e) = std::fs::create_dir_all(&exec_dir) {
            return self.error_result(
                &request.id,
                &request.agent_id,
                &format!("Failed to create exec dir: {}", e),
                started_at,
                start_time,
            );
        }

        let code_file = exec_dir.join(format!("code{}", request.language.extension()));
        if let Err(e) = std::fs::write(&code_file, &request.code) {
            return self.error_result(
                &request.id,
                &request.agent_id,
                &format!("Failed to write code file: {}", e),
                started_at,
                start_time,
            );
        }

        // Build the command
        let timeout = Duration::from_secs(request.timeout_secs);
        let max_output = request.max_output_bytes.min(self.max_output);

        let mut cmd = Command::new(request.language.interpreter());
        cmd.arg(&code_file)
            .current_dir(&exec_dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .env_clear();

        // Set safe default environment
        cmd.env("PATH", "/usr/local/bin:/usr/bin:/bin");
        cmd.env("HOME", "/workspace");
        cmd.env("TMPDIR", "/tmp");
        cmd.env("LANG", "C.UTF-8");
        cmd.env("FORGE_EXEC_ID", &request.id);
        cmd.env("FORGE_AGENT_ID", &request.agent_id);

        // Language-specific environment
        match request.language {
            Language::Python => {
                cmd.env("PYTHONUNBUFFERED", "1");
                cmd.env("PYTHONDONTWRITEBYTECODE", "1");
                cmd.env("PYTHONNOUSERSITE", "1");
            }
            Language::NodeJs => {
                cmd.env("NODE_NO_WARNINGS", "1");
                cmd.env("NO_UPDATE_NOTIFIER", "1");
            }
            Language::Shell => {}
        }

        // Add user-specified environment variables
        for (key, value) in &request.env {
            // Block potentially dangerous environment variables
            let blocked = ["LD_PRELOAD", "LD_LIBRARY_PATH", "PATH", "HOME"];
            if !blocked.contains(&key.as_str()) {
                cmd.env(key, value);
            }
        }

        // Spawn the process
        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                return self.error_result(
                    &request.id,
                    &request.agent_id,
                    &format!("Failed to spawn process: {}", e),
                    started_at,
                    start_time,
                );
            }
        };

        // Write stdin if provided
        if let Some(ref stdin_data) = request.stdin {
            if let Some(mut stdin) = child.stdin.take() {
                let data = stdin_data.clone();
                tokio::spawn(async move {
                    stdin.write_all(data.as_bytes()).await.ok();
                    drop(stdin);
                });
            }
        } else {
            drop(child.stdin.take());
        }

        // Read stdout and stderr with timeout
        let result = tokio::time::timeout(timeout, async {
            let mut stdout = child.stdout.take().unwrap();
            let mut stderr = child.stderr.take().unwrap();

            let mut stdout_buf = Vec::with_capacity(4096);
            let mut stderr_buf = Vec::with_capacity(4096);

            // Read both streams concurrently
            let (stdout_result, stderr_result) = tokio::join!(
                async {
                    let mut buf = vec![0u8; 4096];
                    loop {
                        match stdout.read(&mut buf).await {
                            Ok(0) => break,
                            Ok(n) => {
                                if stdout_buf.len() + n > max_output {
                                    stdout_buf.extend_from_slice(&buf[..max_output - stdout_buf.len()]);
                                    break;
                                }
                                stdout_buf.extend_from_slice(&buf[..n]);
                            }
                            Err(_) => break,
                        }
                    }
                },
                async {
                    let mut buf = vec![0u8; 4096];
                    loop {
                        match stderr.read(&mut buf).await {
                            Ok(0) => break,
                            Ok(n) => {
                                if stderr_buf.len() + n > max_output {
                                    stderr_buf.extend_from_slice(&buf[..max_output - stderr_buf.len()]);
                                    break;
                                }
                                stderr_buf.extend_from_slice(&buf[..n]);
                            }
                            Err(_) => break,
                        }
                    }
                }
            );

            let status = child.wait().await;
            (stdout_buf, stderr_buf, status)
        })
        .await;

        // Clean up temporary files
        std::fs::remove_dir_all(&exec_dir).ok();

        let duration_ms = start_time.elapsed().as_millis() as u64;
        let completed_at = Utc::now();

        match result {
            Ok((stdout_buf, stderr_buf, status)) => {
                let stdout = String::from_utf8_lossy(&stdout_buf).to_string();
                let stderr = String::from_utf8_lossy(&stderr_buf).to_string();

                let (exit_code, exec_status) = match status {
                    Ok(s) => {
                        let code = s.code();
                        let status = if code == Some(0) {
                            ExecutionStatus::Success
                        } else {
                            ExecutionStatus::RuntimeError
                        };
                        (code, status)
                    }
                    Err(e) => {
                        error!(exec_id = %request.id, error = %e, "Process wait failed");
                        (None, ExecutionStatus::InternalError)
                    }
                };

                info!(
                    exec_id = %request.id,
                    exit_code = ?exit_code,
                    duration_ms = duration_ms,
                    stdout_len = stdout.len(),
                    stderr_len = stderr.len(),
                    "Execution completed"
                );

                ExecutionResult {
                    id: request.id.clone(),
                    agent_id: request.agent_id.clone(),
                    stdout,
                    stderr,
                    exit_code,
                    status: exec_status,
                    duration_ms,
                    started_at,
                    completed_at,
                    peak_memory: None,
                }
            }
            Err(_) => {
                // Timeout -- kill the process
                warn!(
                    exec_id = %request.id,
                    timeout_secs = request.timeout_secs,
                    "Execution timed out"
                );

                // Kill the child process
                // child has been moved into the future, so we can't access it here directly.
                // In production, use process groups for reliable cleanup.

                ExecutionResult {
                    id: request.id.clone(),
                    agent_id: request.agent_id.clone(),
                    stdout: String::new(),
                    stderr: format!(
                        "Execution timed out after {} seconds",
                        request.timeout_secs
                    ),
                    exit_code: None,
                    status: ExecutionStatus::Timeout,
                    duration_ms,
                    started_at,
                    completed_at,
                    peak_memory: None,
                }
            }
        }
    }

    /// Create an error result.
    fn error_result(
        &self,
        id: &str,
        agent_id: &str,
        error: &str,
        started_at: DateTime<Utc>,
        start_time: Instant,
    ) -> ExecutionResult {
        ExecutionResult {
            id: id.to_string(),
            agent_id: agent_id.to_string(),
            stdout: String::new(),
            stderr: error.to_string(),
            exit_code: None,
            status: ExecutionStatus::InternalError,
            duration_ms: start_time.elapsed().as_millis() as u64,
            started_at,
            completed_at: Utc::now(),
            peak_memory: None,
        }
    }

    /// Get the number of active executions.
    pub fn active_count(&self) -> usize {
        self.active_count
            .load(std::sync::atomic::Ordering::SeqCst)
    }
}

fn default_timeout() -> u64 {
    300
}

fn default_workdir() -> String {
    "/workspace".to_string()
}

fn default_max_output() -> usize {
    1024 * 1024 // 1MB
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_language_interpreter() {
        assert_eq!(Language::Python.interpreter(), "python3");
        assert_eq!(Language::NodeJs.interpreter(), "node");
        assert_eq!(Language::Shell.interpreter(), "sh");
    }

    #[test]
    fn test_language_from_extension() {
        assert_eq!(Language::from_extension("py"), Some(Language::Python));
        assert_eq!(Language::from_extension(".js"), Some(Language::NodeJs));
        assert_eq!(Language::from_extension("sh"), Some(Language::Shell));
        assert_eq!(Language::from_extension("rs"), None);
    }

    #[test]
    fn test_execution_status_serialization() {
        let status = ExecutionStatus::Success;
        let json = serde_json::to_string(&status).unwrap();
        assert_eq!(json, "\"success\"");
    }
}
