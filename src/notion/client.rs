use anyhow::{Context, Result, anyhow, bail};
use reqwest::{Method, StatusCode, blocking::Client};
use serde_json::{Value, json};
use std::time::Duration;
use zeroize::Zeroize;

use crate::config::Settings;
use crate::secrets::Database;

const NOTION_API_BASE: &str = "https://api.notion.com/v1";
const NOTION_API_VERSION: &str = "2025-09-03";
const RATE_LIMIT_ATTEMPTS: u32 = 3;
const MAX_RETRY_WAIT: Duration = Duration::from_secs(15);

pub struct NotionClient {
    client: Client,
    token: String,
    data_source_id: String,
}

impl Drop for NotionClient {
    fn drop(&mut self) {
        self.token.zeroize();
    }
}

impl NotionClient {
    pub fn new(database: &Database) -> Result<Self> {
        let settings = Settings::load()?;

        let token = database
            .get_notion_api_key()
            .context("Failed to retrieve Notion API key from SQLite database")?
            .ok_or_else(|| {
                anyhow!("Notion API key not found in database. Run the app to store it first.")
            })?;

        let client = Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(20))
            .build()
            .context("Failed to initialize HTTP client")?;

        Ok(Self {
            client,
            token,
            data_source_id: settings.notion_data_source_id,
        })
    }

    fn send_json(&self, method: Method, url: &str, payload: &Value) -> Result<Value> {
        // Rate-limited requests are retried honoring Retry-After; everything
        // else surfaces the HTTP status and the API's error body verbatim.
        for attempt in 1..=RATE_LIMIT_ATTEMPTS {
            let response = self
                .client
                .request(method.clone(), url)
                .bearer_auth(&self.token)
                .header("Notion-Version", NOTION_API_VERSION)
                .json(payload)
                .send()
                .context("Failed to send request to Notion")?;

            let status = response.status();

            if is_retryable_status(status) && attempt < RATE_LIMIT_ATTEMPTS {
                let wait =
                    retry_after(&response).unwrap_or_else(|| Duration::from_secs(attempt as u64));
                std::thread::sleep(wait.min(MAX_RETRY_WAIT));
                continue;
            }

            let body_text = response
                .text()
                .context("Failed to read the Notion API response")?;

            let body: Value = serde_json::from_str(&body_text).with_context(|| {
                format!(
                    "Notion API returned a non-JSON response (HTTP {}): {}",
                    status.as_u16(),
                    truncate_body(&body_text)
                )
            })?;

            if !status.is_success() {
                let code = body
                    .get("code")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown");

                let message = body
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("No error details provided");

                bail!("Notion API error ({code}): {message}");
            }

            return Ok(body);
        }

        unreachable!("the retry loop always returns or retries")
    }

    fn post_json(&self, url: &str, payload: &Value) -> Result<Value> {
        self.send_json(Method::POST, url, payload)
    }

    pub fn query_data_source(&self, start_cursor: Option<&str>) -> Result<Value> {
        let url = format!(
            "{}/data_sources/{}/query",
            NOTION_API_BASE, self.data_source_id
        );

        let mut payload = serde_json::json!({
            "page_size": 100
        });

        if let Some(cursor) = start_cursor {
            payload["start_cursor"] = serde_json::json!(cursor);
        }

        self.post_json(&url, &payload)
    }

    pub fn create_page(&self, properties: &Value) -> Result<Value> {
        let url = format!("{}/pages", NOTION_API_BASE);
        let payload = self.page_payload(properties);
        self.post_json(&url, &payload)
    }

    pub fn update_page(&self, page_id: &str, properties: &Value) -> Result<Value> {
        let url = format!("{}/pages/{}", NOTION_API_BASE, page_id);
        self.send_json(Method::PATCH, &url, &update_payload(properties))
    }

    pub fn archive_page(&self, page_id: &str) -> Result<Value> {
        let url = format!("{}/pages/{}", NOTION_API_BASE, page_id);
        self.send_json(Method::PATCH, &url, &archive_payload())
    }

    fn page_payload(&self, properties: &Value) -> Value {
        serde_json::json!({
            "parent": {
                "type": "data_source_id",
                "data_source_id": self.data_source_id
            },
            "properties": properties
        })
    }
}

fn update_payload(properties: &Value) -> Value {
    json!({ "properties": properties })
}

fn archive_payload() -> Value {
    json!({ "archived": true })
}

fn is_retryable_status(status: StatusCode) -> bool {
    matches!(
        status,
        StatusCode::TOO_MANY_REQUESTS
            | StatusCode::BAD_GATEWAY
            | StatusCode::SERVICE_UNAVAILABLE
            | StatusCode::GATEWAY_TIMEOUT
    )
}

fn retry_after(response: &reqwest::blocking::Response) -> Option<Duration> {
    let header = response.headers().get(reqwest::header::RETRY_AFTER)?;
    let seconds = header.to_str().ok()?.trim().parse::<u64>().ok()?;
    Some(Duration::from_secs(seconds.max(1)))
}

fn truncate_body(body: &str) -> String {
    let body = body.trim();
    if body.chars().count() <= 200 {
        body.to_string()
    } else {
        let truncated: String = body.chars().take(200).collect();
        format!("{truncated}…")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DATA_SOURCE_ID: &str = "data-source-123";

    fn client() -> NotionClient {
        NotionClient {
            client: Client::new(),
            token: "test-token".to_string(),
            data_source_id: DATA_SOURCE_ID.to_string(),
        }
    }

    fn properties() -> Value {
        serde_json::json!({
            "Name": {
                "title": [{ "type": "text", "text": { "content": "Test Credential" } }]
            },
            "Credential Reference": {
                "rich_text": [{
                    "type": "text",
                    "text": { "content": "op://Developer Credentials/item/credential" }
                }]
            }
        })
    }

    #[test]
    fn page_payload_uses_the_data_source_parent_without_secrets() {
        let secret = "sk-test-value-that-must-only-live-in-1password";
        let properties = properties();
        let payload = client().page_payload(&properties);
        let serialized = payload.to_string();

        assert_eq!(
            payload["parent"],
            serde_json::json!({
                "type": "data_source_id",
                "data_source_id": DATA_SOURCE_ID
            })
        );
        assert!(payload["parent"].get("database_id").is_none());
        assert!(payload.get("database_id").is_none());
        assert!(!serialized.contains("database_id"));
        assert!(!serialized.contains(secret));
        assert_eq!(payload.as_object().map(|object| object.len()), Some(2));
        assert_eq!(payload["properties"], properties);
    }

    #[test]
    fn update_payload_sends_only_properties() {
        let properties = properties();
        let payload = update_payload(&properties);

        assert_eq!(payload, serde_json::json!({ "properties": properties }));
        assert!(payload.get("archived").is_none());
        assert_eq!(payload.as_object().map(|object| object.len()), Some(1));
    }

    #[test]
    fn archive_payload_trashes_the_page() {
        assert_eq!(archive_payload(), serde_json::json!({ "archived": true }));
    }
}
