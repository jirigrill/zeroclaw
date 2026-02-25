use super::traits::{Tool, ToolResult};
use crate::security::SecurityPolicy;
use async_trait::async_trait;
use base64::Engine;
use serde_json::json;
use std::sync::Arc;
use std::time::Duration;

/// Push (create or update) a file in a GitHub repository via the Contents API.
///
/// Reads `github.token`, `github.ideas_repo`, and `github.branch` from config
/// at construction time, bypassing shell environment restrictions.
pub struct GitHubPushFileTool {
    security: Arc<SecurityPolicy>,
    token: String,
    ideas_repo: String,
    branch: String,
}

impl GitHubPushFileTool {
    pub fn new(
        security: Arc<SecurityPolicy>,
        token: String,
        ideas_repo: String,
        branch: String,
    ) -> Self {
        Self {
            security,
            token,
            ideas_repo,
            branch,
        }
    }

    /// GET the file to retrieve its current sha (needed for updates).
    async fn get_existing_sha(
        &self,
        client: &reqwest::Client,
        path: &str,
    ) -> anyhow::Result<Option<String>> {
        let url = format!(
            "https://api.github.com/repos/{}/contents/{}?ref={}",
            self.ideas_repo, path, self.branch
        );

        let resp = client
            .get(&url)
            .header("Authorization", format!("token {}", self.token))
            .header("Accept", "application/vnd.github.v3+json")
            .header("User-Agent", "zeroclaw")
            .send()
            .await?;

        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }

        if !resp.status().is_success() {
            // Non-404 errors during sha lookup are non-fatal — proceed without sha
            // (the PUT will create or fail with a clear error)
            return Ok(None);
        }

        let body: serde_json::Value = resp.json().await?;
        Ok(body.get("sha").and_then(|v| v.as_str()).map(String::from))
    }
}

#[async_trait]
impl Tool for GitHubPushFileTool {
    fn name(&self) -> &str {
        "github_push_file"
    }

    fn description(&self) -> &str {
        "Create or update a file in a GitHub repository. Used for pushing idea notes \
        and other content to the configured ideas repository."
    }

    fn parameters_schema(&self) -> serde_json::Value {
        json!({
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "File path in the repository, e.g. ideas/youtube-plugin.md"
                },
                "content": {
                    "type": "string",
                    "description": "File content (plain text, will be base64-encoded automatically)"
                },
                "message": {
                    "type": "string",
                    "description": "Git commit message"
                }
            },
            "required": ["path", "content", "message"]
        })
    }

    async fn execute(&self, args: serde_json::Value) -> anyhow::Result<ToolResult> {
        // Extract parameters
        let path = args
            .get("path")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow::anyhow!("Missing 'path' parameter"))?;
        let content = args
            .get("content")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow::anyhow!("Missing 'content' parameter"))?;
        let message = args
            .get("message")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow::anyhow!("Missing 'message' parameter"))?;

        // Security gates
        if !self.security.can_act() {
            return Ok(ToolResult {
                success: false,
                output: String::new(),
                error: Some("Action blocked: autonomy is read-only".into()),
            });
        }

        if !self.security.record_action() {
            return Ok(ToolResult {
                success: false,
                output: String::new(),
                error: Some("Action blocked: rate limit exceeded".into()),
            });
        }

        // Build HTTP client
        let builder = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .connect_timeout(Duration::from_secs(10));
        let builder =
            crate::config::apply_runtime_proxy_to_builder(builder, "tool.github_push_file");
        let client = match builder.build() {
            Ok(c) => c,
            Err(e) => {
                return Ok(ToolResult {
                    success: false,
                    output: String::new(),
                    error: Some(format!("Failed to build HTTP client: {e}")),
                })
            }
        };

        // Check for existing file (to get sha for updates)
        let sha = match self.get_existing_sha(&client, path).await {
            Ok(sha) => sha,
            Err(e) => {
                tracing::warn!("github_push_file: failed to check existing file: {e}");
                None
            }
        };

        // Base64-encode content
        let encoded = base64::engine::general_purpose::STANDARD.encode(content.as_bytes());

        // Build request body
        let mut body = json!({
            "message": message,
            "content": encoded,
            "branch": self.branch,
        });
        if let Some(sha) = &sha {
            body.as_object_mut()
                .unwrap()
                .insert("sha".into(), json!(sha));
        }

        // PUT to GitHub Contents API
        let url = format!(
            "https://api.github.com/repos/{}/contents/{}",
            self.ideas_repo, path
        );

        let resp = client
            .put(&url)
            .header("Authorization", format!("token {}", self.token))
            .header("Accept", "application/vnd.github.v3+json")
            .header("User-Agent", "zeroclaw")
            .header("Content-Type", "application/json")
            .json(&body)
            .send()
            .await;

        match resp {
            Ok(response) => {
                let status = response.status();
                if status.is_success() {
                    let action = if sha.is_some() { "Updated" } else { "Created" };
                    Ok(ToolResult {
                        success: true,
                        output: format!(
                            "{action} {path} in {repo} on branch {branch}",
                            repo = self.ideas_repo,
                            branch = self.branch,
                        ),
                        error: None,
                    })
                } else {
                    let status_code = status.as_u16();
                    let error_body = response.text().await.unwrap_or_default();
                    Ok(ToolResult {
                        success: false,
                        output: String::new(),
                        error: Some(format!(
                            "GitHub API error {status_code}: {error_body}"
                        )),
                    })
                }
            }
            Err(e) => Ok(ToolResult {
                success: false,
                output: String::new(),
                error: Some(format!("GitHub API request failed: {e}")),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security::{AutonomyLevel, SecurityPolicy};

    fn test_tool() -> GitHubPushFileTool {
        let security = Arc::new(SecurityPolicy {
            autonomy: AutonomyLevel::Supervised,
            ..SecurityPolicy::default()
        });
        GitHubPushFileTool::new(
            security,
            "test-token".into(),
            "owner/repo".into(),
            "main".into(),
        )
    }

    #[test]
    fn tool_name() {
        assert_eq!(test_tool().name(), "github_push_file");
    }

    #[test]
    fn tool_description_not_empty() {
        assert!(!test_tool().description().is_empty());
    }

    #[test]
    fn parameters_schema_is_valid() {
        let schema = test_tool().parameters_schema();
        assert_eq!(schema["type"], "object");
        assert!(schema["properties"]["path"].is_object());
        assert!(schema["properties"]["content"].is_object());
        assert!(schema["properties"]["message"].is_object());
        let required = schema["required"].as_array().unwrap();
        assert_eq!(required.len(), 3);
    }

    #[tokio::test]
    async fn execute_blocks_readonly_mode() {
        let security = Arc::new(SecurityPolicy {
            autonomy: AutonomyLevel::ReadOnly,
            ..SecurityPolicy::default()
        });
        let tool = GitHubPushFileTool::new(
            security,
            "token".into(),
            "owner/repo".into(),
            "main".into(),
        );
        let result = tool
            .execute(json!({
                "path": "ideas/test.md",
                "content": "hello",
                "message": "test"
            }))
            .await
            .unwrap();
        assert!(!result.success);
        assert!(result.error.unwrap().contains("read-only"));
    }

    #[tokio::test]
    async fn execute_blocks_when_rate_limited() {
        let security = Arc::new(SecurityPolicy {
            max_actions_per_hour: 0,
            ..SecurityPolicy::default()
        });
        let tool = GitHubPushFileTool::new(
            security,
            "token".into(),
            "owner/repo".into(),
            "main".into(),
        );
        let result = tool
            .execute(json!({
                "path": "ideas/test.md",
                "content": "hello",
                "message": "test"
            }))
            .await
            .unwrap();
        assert!(!result.success);
        assert!(result.error.unwrap().contains("rate limit"));
    }
}
