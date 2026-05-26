// SPDX-License-Identifier: Apache-2.0
/*
Copyright (C) 2025 The Falco Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

        http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/
use std::ffi::{CStr, CString};
use std::time::{Duration, Instant};

use falco_plugin::{
    FailureReason,
    anyhow::{self, Error},
    base::{Json, Plugin},
    event::events::types::EventType,
    extract::{EventInput, ExtractFieldInfo, ExtractPlugin, ExtractRequest, field},
    extract_plugin, plugin,
    schemars::JsonSchema,
    serde::Deserialize,
    source::{EventBatch, PluginEvent, SourcePlugin, SourcePluginInstance},
    source_plugin,
    tables::TablesInput,
};
use falco_plugin::serde::Serialize;
use serde_json::Value;

/// Plugin configuration provided via `init_config`
#[derive(JsonSchema, Deserialize)]
#[schemars(crate = "falco_plugin::schemars")]
#[serde(rename_all = "camelCase", crate = "falco_plugin::serde")]
pub struct Config {
    /// # Anthropic Admin API key
    ///
    /// An admin-level API key for accessing the Compliance API.
    /// Generate from Claude Console > Organization Settings > API Keys.
    #[serde(default)]
    api_key: String,

    /// # API base URL
    ///
    /// Base URL for the Anthropic API.
    #[serde(default = "default_api_url")]
    api_url: String,

    /// # Polling interval in seconds
    ///
    /// Minimum delay between consecutive API requests.
    #[serde(default = "default_poll_interval")]
    poll_interval_secs: u64,

    /// # Maximum events per request
    ///
    /// Limit parameter sent to the API per poll.
    #[serde(default = "default_batch_limit")]
    batch_limit: u64,
}

fn default_api_url() -> String {
    "https://api.anthropic.com".to_string()
}

fn default_poll_interval() -> u64 {
    30
}

fn default_batch_limit() -> u64 {
    100
}

/// Represents a single Anthropic Compliance API activity.
///
/// Schema based on https://anthropic.com/compliance-api v2026-03-29
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(crate = "falco_plugin::serde")]
struct AuditEvent {
    #[serde(default)]
    id: String,
    #[serde(default)]
    created_at: String,
    /// Activity type (e.g. "api_key_created", "sso_login_succeeded")
    #[serde(default, rename = "type")]
    activity_type: String,
    /// Actor who performed the action
    #[serde(default)]
    actor: Option<Value>,
    /// All flat activity-specific fields (e.g. api_key_id, filename, claude_project_id)
    #[serde(flatten)]
    extra: serde_json::Map<String, Value>,
}

/// Response envelope from the Anthropic audit logs API.
#[derive(Debug, Deserialize)]
#[serde(crate = "falco_plugin::serde")]
struct AuditLogResponse {
    #[serde(default)]
    data: Vec<Value>,
    #[serde(default)]
    has_more: bool,
    #[serde(default)]
    last_id: Option<String>,
}

/// Plugin state
pub struct AnthropicAuditPlugin {
    config: Config,
    /// Cached parsed event for extraction (avoids re-parsing per field)
    last_event: AuditEvent,
    last_event_num: usize,
}

impl Plugin for AnthropicAuditPlugin {
    const NAME: &'static CStr = c"anthropic_audit";
    const PLUGIN_VERSION: &'static CStr = c"0.1.0";
    const DESCRIPTION: &'static CStr =
        c"Reads Anthropic platform audit logs from the Anthropic Compliance API";
    const CONTACT: &'static CStr = c"github.com/falcosecurity/plugins";
    type ConfigType = Json<Config>;

    fn new(_input: Option<&TablesInput>, Json(config): Self::ConfigType) -> Result<Self, Error> {
        if config.api_key.is_empty() {
            anyhow::bail!("anthropic_audit plugin: apiKey is required in init_config");
        }
        Ok(Self {
            config,
            last_event: AuditEvent::default(),
            last_event_num: 0,
        })
    }
}

/// Open parameters (passed via Falco config `open_params`)
#[derive(JsonSchema, Deserialize)]
#[schemars(crate = "falco_plugin::schemars")]
#[serde(rename_all = "camelCase", crate = "falco_plugin::serde")]
pub struct OpenParams {
    /// Optional organization ID filter
    #[serde(default)]
    organization_id: Option<String>,
}

/// Per-instance (open stream) state
pub struct AnthropicAuditPluginInstance {
    agent: ureq::Agent,
    api_url: String,
    api_key: String,
    poll_interval: Duration,
    batch_limit: u64,
    last_request_time: Instant,
    /// Cursor for pagination (last_id from previous response)
    cursor: Option<String>,
    /// Timestamp bookmark: fetch events created after this time
    after_timestamp: String,
    organization_id: Option<String>,
}

impl SourcePluginInstance for AnthropicAuditPluginInstance {
    type Plugin = AnthropicAuditPlugin;

    fn next_batch(
        &mut self,
        _plugin: &mut Self::Plugin,
        batch: &mut EventBatch,
    ) -> Result<(), Error> {
        // Rate-limit: enforce minimum polling interval
        let elapsed = self.last_request_time.elapsed();
        if elapsed < self.poll_interval {
            std::thread::sleep(self.poll_interval - elapsed);
        }
        self.last_request_time = Instant::now();

        // Build the request URL
        let mut url = format!("{}/v1/compliance/activities", self.api_url);
        let mut params: Vec<(&str, &str)> = Vec::new();
        let limit_str = self.batch_limit.to_string();
        params.push(("limit", &limit_str));

        if let Some(ref cursor) = self.cursor {
            params.push(("after_id", cursor));
        } else if !self.after_timestamp.is_empty() {
            params.push(("created_after", &self.after_timestamp));
        }

        let org_id_clone = self.organization_id.clone();
        if let Some(ref org_id) = org_id_clone {
            params.push(("organization_ids[]", org_id));
        }

        // Append query params
        if !params.is_empty() {
            url.push('?');
            let qs: Vec<String> = params
                .iter()
                .map(|(k, v)| format!("{}={}", k, urlencoded(v)))
                .collect();
            url.push_str(&qs.join("&"));
        }

        // Execute request
        let resp = self
            .agent
            .get(&url)
            .header("x-api-key", &self.api_key)
            .header("accept", "application/json")
            .call();

        let resp = match resp {
            Ok(r) => r,
            Err(_) => {
                // Transient error; tell framework to retry later
                return Err(FailureReason::Timeout.into());
            }
        };

        if resp.status().as_u16() != 200 {
            return Err(FailureReason::Timeout.into());
        }

        let mut body_reader = resp.into_body();
        let body: AuditLogResponse = body_reader.read_json()?;

        if body.data.is_empty() {
            return Err(FailureReason::Timeout.into());
        }

        for event_value in &body.data {
            let raw = serde_json::to_vec(event_value)?;

            // Extract timestamp for the event
            let ts_ns = if let Some(ts_str) = event_value.get("created_at").and_then(|v| v.as_str())
            {
                parse_rfc3339_to_nanos(ts_str).unwrap_or(0)
            } else {
                0
            };

            let mut event = Self::plugin_event(&raw);
            event.metadata.ts = ts_ns;
            batch.add(event)?;

            // Update bookmark: keep the latest created_at we've seen
            if let Some(ts_str) = event_value.get("created_at").and_then(|v| v.as_str()) {
                if ts_str > self.after_timestamp.as_str() {
                    self.after_timestamp = ts_str.to_string();
                }
            }
        }

        // Update pagination cursor
        if body.has_more {
            self.cursor = body.last_id;
        } else {
            self.cursor = None;
        }

        Ok(())
    }
}

impl SourcePlugin for AnthropicAuditPlugin {
    type Instance = AnthropicAuditPluginInstance;
    const EVENT_SOURCE: &'static CStr = c"anthropic_audit";
    const PLUGIN_ID: u32 = 28;

    fn open(&mut self, params: Option<&str>) -> Result<Self::Instance, Error> {
        let org_id = if let Some(json_str) = params {
            let p: OpenParams = serde_json::from_str(json_str).unwrap_or(OpenParams {
                organization_id: None,
            });
            p.organization_id
        } else {
            None
        };

        // Start polling from "now" so we only get new events going forward
        let now = chrono_now_rfc3339();

        Ok(AnthropicAuditPluginInstance {
            agent: ureq::Agent::new_with_defaults(),
            api_url: self.config.api_url.clone(),
            api_key: self.config.api_key.clone(),
            poll_interval: Duration::from_secs(self.config.poll_interval_secs),
            batch_limit: self.config.batch_limit,
            last_request_time: Instant::now() - Duration::from_secs(self.config.poll_interval_secs),
            cursor: None,
            after_timestamp: now,
            organization_id: org_id,
        })
    }

    fn event_to_string(&mut self, event: &EventInput) -> Result<CString, Error> {
        let event = event.event()?;
        let event = event.load::<PluginEvent>()?;
        match event.params.event_data {
            Some(payload) => {
                let s = String::from_utf8_lossy(payload);
                Ok(CString::new(s.as_ref())?)
            }
            None => Ok(CString::new("no event data")?),
        }
    }
}

// ---------------------------------------------------------------------------
// Field extraction
// ---------------------------------------------------------------------------

impl AnthropicAuditPlugin {
    /// Parse the raw JSON payload from an event, caching by event number.
    fn parse_event(&mut self, req: &ExtractRequest<Self>) -> Result<AuditEvent, Error> {
        let event = req.event.event()?;
        let event = event.load::<PluginEvent>()?;
        match event.params.event_data {
            Some(payload) => {
                let evt: AuditEvent = serde_json::from_slice(payload)?;
                Ok(evt)
            }
            None => Ok(AuditEvent::default()),
        }
    }

    fn get_event(&mut self, req: &ExtractRequest<Self>, event_num: usize) -> AuditEvent {
        if self.last_event_num == event_num {
            return self.last_event.clone();
        }
        match self.parse_event(req) {
            Ok(evt) => {
                self.last_event = evt.clone();
                self.last_event_num = event_num;
                evt
            }
            Err(_) => AuditEvent::default(),
        }
    }

    // --- Top-level fields ---

    fn extract_event_type(&mut self, req: ExtractRequest<Self>) -> Result<CString, Error> {
        let num = req.event.event_number();
        let evt = self.get_event(&req, num);
        Ok(CString::new(evt.activity_type)?)
    }

    fn extract_timestamp(&mut self, req: ExtractRequest<Self>) -> Result<CString, Error> {
        let num = req.event.event_number();
        let evt = self.get_event(&req, num);
        Ok(CString::new(evt.created_at)?)
    }

    fn extract_ip_address(&mut self, req: ExtractRequest<Self>) -> Result<CString, Error> {
        let num = req.event.event_number();
        let evt = self.get_event(&req, num);
        // ip_address lives inside the actor object in the Compliance API
        let val = evt.actor
            .as_ref()
            .and_then(|a| a.get("ip_address"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        Ok(CString::new(val)?)
    }

    fn extract_device_id(&mut self, req: ExtractRequest<Self>) -> Result<CString, Error> {
        let num = req.event.event_number();
        let evt = self.get_event(&req, num);
        let val = if let Some(v) = evt.extra.get("device_id").and_then(|v| v.as_str()) {
            v.to_string()
        } else {
            evt.actor.as_ref()
                .and_then(|a| a.get("device_id"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string()
        };
        Ok(CString::new(val)?)
    }

    fn extract_user_agent(&mut self, req: ExtractRequest<Self>) -> Result<CString, Error> {
        let num = req.event.event_number();
        let evt = self.get_event(&req, num);
        // user_agent lives inside the actor object in the Compliance API
        let val = evt.actor
            .as_ref()
            .and_then(|a| a.get("user_agent"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        Ok(CString::new(val)?)
    }

    fn extract_client_platform(&mut self, req: ExtractRequest<Self>) -> Result<CString, Error> {
        let num = req.event.event_number();
        let evt = self.get_event(&req, num);
        let val = if let Some(v) = evt.extra.get("client_platform").and_then(|v| v.as_str()) {
            v.to_string()
        } else {
            evt.actor.as_ref()
                .and_then(|a| a.get("client_platform"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string()
        };
        Ok(CString::new(val)?)
    }

    // --- Actor fields ---

    fn extract_actor_email(&mut self, req: ExtractRequest<Self>) -> Result<CString, Error> {
        let num = req.event.event_number();
        let evt = self.get_event(&req, num);
        // unauthenticated actors use "unauthenticated_email_address"
        let val = evt.actor.as_ref()
            .and_then(|a| {
                a.get("email_address")
                    .or_else(|| a.get("unauthenticated_email_address"))
            })
            .and_then(|v| v.as_str())
            .unwrap_or("");
        Ok(CString::new(val)?)
    }

    fn extract_actor_id(&mut self, req: ExtractRequest<Self>) -> Result<CString, Error> {
        let num = req.event.event_number();
        let evt = self.get_event(&req, num);
        // Real API uses "user_id" for user actors, "api_key_id" for api actors
        let val = evt.actor.as_ref()
            .and_then(|a| {
                a.get("user_id")
                    .or_else(|| a.get("api_key_id"))
                    .or_else(|| a.get("id"))
            })
            .and_then(|v| v.as_str())
            .unwrap_or("");
        Ok(CString::new(val)?)
    }

    fn extract_actor_type(&mut self, req: ExtractRequest<Self>) -> Result<CString, Error> {
        let num = req.event.event_number();
        let evt = self.get_event(&req, num);
        let val = evt.actor.as_ref()
            .and_then(|a| a.get("type"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        Ok(CString::new(val)?)
    }

    fn extract_actor_name(&mut self, req: ExtractRequest<Self>) -> Result<CString, Error> {
        let num = req.event.event_number();
        let evt = self.get_event(&req, num);
        let val = evt.actor.as_ref()
            .and_then(|a| a.get("name").or_else(|| a.get("display_name")))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        Ok(CString::new(val)?)
    }

    // --- Entity fields ---
    // In the Compliance API, entity data is flat at the activity top level.
    // We try common field names used by different activity types.

    fn extract_entity_type(&mut self, req: ExtractRequest<Self>) -> Result<CString, Error> {
        let num = req.event.event_number();
        let evt = self.get_event(&req, num);
        let val = evt.extra.get("entity_type")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        Ok(CString::new(val)?)
    }

    fn extract_entity_id(&mut self, req: ExtractRequest<Self>) -> Result<CString, Error> {
        let num = req.event.event_number();
        let evt = self.get_event(&req, num);
        // Try the most common entity ID fields across activity types
        let val = evt.extra.get("claude_file_id")
            .or_else(|| evt.extra.get("claude_chat_id"))
            .or_else(|| evt.extra.get("claude_project_id"))
            .or_else(|| evt.extra.get("api_key_id"))
            .or_else(|| evt.extra.get("admin_api_key_id"))
            .or_else(|| evt.extra.get("deleted_user_id"))
            .or_else(|| evt.extra.get("id"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        Ok(CString::new(val)?)
    }

    fn extract_entity_name(&mut self, req: ExtractRequest<Self>) -> Result<CString, Error> {
        let num = req.event.event_number();
        let evt = self.get_event(&req, num);
        // "filename" for file events; "name"/"title" for others
        let val = evt.extra.get("filename")
            .or_else(|| evt.extra.get("name"))
            .or_else(|| evt.extra.get("title"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        Ok(CString::new(val)?)
    }

    fn extract_entity_visibility(&mut self, req: ExtractRequest<Self>) -> Result<CString, Error> {
        let num = req.event.event_number();
        let evt = self.get_event(&req, num);
        let val = evt.extra.get("visibility")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        Ok(CString::new(val)?)
    }

    fn extract_entity_role(&mut self, req: ExtractRequest<Self>) -> Result<CString, Error> {
        let num = req.event.event_number();
        let evt = self.get_event(&req, num);
        let val = evt.extra.get("role")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        Ok(CString::new(val)?)
    }

    fn extract_entity_project_uuid(&mut self, req: ExtractRequest<Self>) -> Result<CString, Error> {
        let num = req.event.event_number();
        let evt = self.get_event(&req, num);
        let val = evt.extra.get("claude_project_id")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        Ok(CString::new(val)?)
    }

    // --- Event info fields ---

    fn extract_event_info_raw(&mut self, req: ExtractRequest<Self>) -> Result<CString, Error> {
        let num = req.event.event_number();
        let evt = self.get_event(&req, num);
        let val = if evt.extra.is_empty() {
            String::new()
        } else {
            serde_json::to_string(&evt.extra).unwrap_or_default()
        };
        Ok(CString::new(val)?)
    }

    // --- SSO fields (flat on the activity in the Compliance API) ---

    fn extract_sso_connection_type(&mut self, req: ExtractRequest<Self>) -> Result<CString, Error> {
        let num = req.event.event_number();
        let evt = self.get_event(&req, num);
        let val = evt.extra.get("connection_type")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        Ok(CString::new(val)?)
    }

    fn extract_sso_domain(&mut self, req: ExtractRequest<Self>) -> Result<CString, Error> {
        let num = req.event.event_number();
        let evt = self.get_event(&req, num);
        let val = evt.extra.get("domains")
            .map(|v| v.to_string())
            .unwrap_or_default();
        Ok(CString::new(val)?)
    }
}

impl ExtractPlugin for AnthropicAuditPlugin {
    const EVENT_TYPES: &'static [EventType] = &[];
    const EVENT_SOURCES: &'static [&'static str] = &["anthropic_audit"];
    type ExtractContext = ();
    const EXTRACT_FIELDS: &'static [ExtractFieldInfo<Self>] = &[
        // Top-level event fields
        field("anthropic.event", &Self::extract_event_type)
            .with_description("Audit event type (e.g. user_signed_in_sso, project_created)"),
        field("anthropic.time", &Self::extract_timestamp)
            .with_description("Timestamp when the audit event was created"),
        field("anthropic.ip", &Self::extract_ip_address)
            .with_description("IP address associated with the event"),
        field("anthropic.device_id", &Self::extract_device_id)
            .with_description("Device identifier if available"),
        field("anthropic.useragent", &Self::extract_user_agent)
            .with_description("Browser or client user agent string"),
        field("anthropic.platform", &Self::extract_client_platform)
            .with_description("Client platform (e.g. iOS, Android)"),
        // Actor fields
        field("anthropic.actor.email", &Self::extract_actor_email)
            .with_description("Email address of the user who performed the action"),
        field("anthropic.actor.id", &Self::extract_actor_id)
            .with_description("Unique identifier of the actor"),
        field("anthropic.actor.type", &Self::extract_actor_type)
            .with_description("Type of actor (e.g. user, api_key)"),
        field("anthropic.actor.name", &Self::extract_actor_name)
            .with_description("Display name of the actor"),
        // Entity fields
        field("anthropic.entity.type", &Self::extract_entity_type)
            .with_description("Entity type (account, invite, chat_project, chat_conversation, file, sso_connection)"),
        field("anthropic.entity.id", &Self::extract_entity_id)
            .with_description("Unique identifier of the affected entity"),
        field("anthropic.entity.name", &Self::extract_entity_name)
            .with_description("Name or title of the affected entity"),
        field("anthropic.entity.visibility", &Self::extract_entity_visibility)
            .with_description("Visibility status of a project entity"),
        field("anthropic.entity.role", &Self::extract_entity_role)
            .with_description("Role assigned in an invite entity"),
        field("anthropic.entity.project_uuid", &Self::extract_entity_project_uuid)
            .with_description("Parent project UUID for documents and conversations"),
        // Event info
        field("anthropic.event_info", &Self::extract_event_info_raw)
            .with_description("Raw JSON of event-specific information"),
        // SSO fields
        field("anthropic.sso.connection_type", &Self::extract_sso_connection_type)
            .with_description("SSO connection type (e.g. SAML, OIDC)"),
        field("anthropic.sso.domains", &Self::extract_sso_domain)
            .with_description("Domains associated with the SSO connection"),
    ];
}

plugin!(AnthropicAuditPlugin);
source_plugin!(AnthropicAuditPlugin);
extract_plugin!(AnthropicAuditPlugin);

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Minimal URL encoding for query parameter values.
fn urlencoded(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            ' ' => out.push_str("%20"),
            '&' => out.push_str("%26"),
            '=' => out.push_str("%3D"),
            '+' => out.push_str("%2B"),
            ':' => out.push_str("%3A"),
            _ => out.push(c),
        }
    }
    out
}

/// Parse an RFC 3339 timestamp string to nanoseconds since the Unix epoch.
fn parse_rfc3339_to_nanos(s: &str) -> Option<u64> {
    // Expect format: 2024-01-15T10:30:00Z or 2024-01-15T10:30:00.123Z
    // Simple parser that avoids pulling in chrono as a dependency.
    let s = s.trim();
    if s.len() < 19 {
        return None;
    }

    let year: i64 = s[0..4].parse().ok()?;
    let month: i64 = s[5..7].parse().ok()?;
    let day: i64 = s[8..10].parse().ok()?;
    let hour: i64 = s[11..13].parse().ok()?;
    let min: i64 = s[14..16].parse().ok()?;
    let sec: i64 = s[17..19].parse().ok()?;

    // Parse optional fractional seconds
    let mut nanos_frac: u64 = 0;
    if s.len() > 19 && s.as_bytes()[19] == b'.' {
        let frac_end = s[20..].find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len() - 20);
        let frac_str = &s[20..20 + frac_end];
        if !frac_str.is_empty() {
            let padded = format!("{:0<9}", frac_str);
            nanos_frac = padded[..9].parse().unwrap_or(0);
        }
    }

    // Days from year (simplified, no leap second handling)
    let days = days_from_civil(year, month, day)?;
    let total_secs = days * 86400 + hour * 3600 + min * 60 + sec;
    if total_secs < 0 {
        return None;
    }

    Some(total_secs as u64 * 1_000_000_000 + nanos_frac)
}

/// Convert a civil date to days since Unix epoch.
fn days_from_civil(year: i64, month: i64, day: i64) -> Option<i64> {
    let y = if month <= 2 { year - 1 } else { year };
    let m = if month <= 2 { month + 9 } else { month - 3 };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * m + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    Some(days)
}

/// Return the current UTC time as an RFC 3339 string (without external crate).
fn chrono_now_rfc3339() -> String {
    // Use UNIX_EPOCH + SystemTime to build a basic ISO timestamp
    let dur = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let secs = dur.as_secs();

    // Convert seconds to civil datetime
    let days = (secs / 86400) as i64;
    let day_secs = secs % 86400;
    let h = day_secs / 3600;
    let m = (day_secs % 3600) / 60;
    let s = day_secs % 60;

    // Civil date from days since epoch (inverse of days_from_civil)
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let yr = if mo <= 2 { y + 1 } else { y };

    format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z", yr, mo, d, h, m, s)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(json: &str) -> AuditEvent {
        serde_json::from_str(json).expect("invalid test JSON")
    }

    fn extract_field(evt: &AuditEvent, field: &str) -> String {
        match field {
            "anthropic.event"   => evt.activity_type.clone(),
            "anthropic.time"    => evt.created_at.clone(),
            "anthropic.ip"      => evt.actor.as_ref()
                .and_then(|a| a.get("ip_address"))
                .and_then(|v| v.as_str())
                .unwrap_or("").to_string(),
            "anthropic.device_id" => evt.extra.get("device_id")
                .and_then(|v| v.as_str())
                .unwrap_or("").to_string(),
            "anthropic.useragent" => evt.actor.as_ref()
                .and_then(|a| a.get("user_agent"))
                .and_then(|v| v.as_str())
                .unwrap_or("").to_string(),
            "anthropic.platform" => evt.extra.get("client_platform")
                .and_then(|v| v.as_str())
                .unwrap_or("").to_string(),
            "anthropic.actor.email" => evt.actor.as_ref()
                .and_then(|a| a.get("email_address")
                    .or_else(|| a.get("unauthenticated_email_address")))
                .and_then(|v| v.as_str())
                .unwrap_or("").to_string(),
            "anthropic.actor.id" => evt.actor.as_ref()
                .and_then(|a| a.get("user_id")
                    .or_else(|| a.get("api_key_id"))
                    .or_else(|| a.get("id")))
                .and_then(|v| v.as_str())
                .unwrap_or("").to_string(),
            "anthropic.actor.type" => evt.actor.as_ref()
                .and_then(|a| a.get("type"))
                .and_then(|v| v.as_str())
                .unwrap_or("").to_string(),
            "anthropic.actor.name" => evt.actor.as_ref()
                .and_then(|a| a.get("name").or_else(|| a.get("display_name")))
                .and_then(|v| v.as_str())
                .unwrap_or("").to_string(),
            "anthropic.entity.type" => evt.extra.get("entity_type")
                .and_then(|v| v.as_str())
                .unwrap_or("").to_string(),
            "anthropic.entity.id" => evt.extra.get("claude_file_id")
                .or_else(|| evt.extra.get("claude_chat_id"))
                .or_else(|| evt.extra.get("claude_project_id"))
                .or_else(|| evt.extra.get("api_key_id"))
                .or_else(|| evt.extra.get("deleted_user_id"))
                .or_else(|| evt.extra.get("id"))
                .and_then(|v| v.as_str())
                .unwrap_or("").to_string(),
            "anthropic.entity.name" => evt.extra.get("filename")
                .or_else(|| evt.extra.get("name"))
                .or_else(|| evt.extra.get("title"))
                .and_then(|v| v.as_str())
                .unwrap_or("").to_string(),
            "anthropic.entity.visibility" => evt.extra.get("visibility")
                .and_then(|v| v.as_str())
                .unwrap_or("").to_string(),
            "anthropic.entity.role" => evt.extra.get("role")
                .and_then(|v| v.as_str())
                .unwrap_or("").to_string(),
            "anthropic.entity.project_uuid" => evt.extra.get("claude_project_id")
                .and_then(|v| v.as_str())
                .unwrap_or("").to_string(),
            "anthropic.sso.connection_type" => evt.extra.get("connection_type")
                .and_then(|v| v.as_str())
                .unwrap_or("").to_string(),
            _ => String::new(),
        }
    }

    // -----------------------------------------------------------------------
    // Authentication events
    // -----------------------------------------------------------------------

    #[test]
    fn test_sso_login() {
        let evt = parse(r#"{
            "id": "activity_001",
            "created_at": "2026-03-30T14:22:10Z",
            "type": "sso_login_succeeded",
            "actor": {
                "type": "user_actor",
                "email_address": "alice@acme.com",
                "user_id": "user_xyz456",
                "ip_address": "203.0.113.42",
                "user_agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)"
            }
        }"#);
        assert_eq!(extract_field(&evt, "anthropic.event"), "sso_login_succeeded");
        assert_eq!(extract_field(&evt, "anthropic.ip"), "203.0.113.42");
        assert_eq!(extract_field(&evt, "anthropic.actor.email"), "alice@acme.com");
        assert_eq!(extract_field(&evt, "anthropic.actor.id"), "user_xyz456");
        assert_eq!(extract_field(&evt, "anthropic.actor.type"), "user_actor");
        assert_eq!(extract_field(&evt, "anthropic.useragent"), "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)");
        assert_eq!(extract_field(&evt, "anthropic.time"), "2026-03-30T14:22:10Z");
    }

    #[test]
    fn test_sso_login_failed() {
        let evt = parse(r#"{
            "id": "activity_002",
            "created_at": "2026-03-30T09:05:00Z",
            "type": "sso_login_failed",
            "actor": {
                "type": "unauthenticated_user_actor",
                "unauthenticated_email_address": "bob@acme.com",
                "ip_address": "198.51.100.7",
                "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"
            }
        }"#);
        assert_eq!(extract_field(&evt, "anthropic.event"), "sso_login_failed");
        assert_eq!(extract_field(&evt, "anthropic.actor.email"), "bob@acme.com");
        assert_eq!(extract_field(&evt, "anthropic.actor.type"), "unauthenticated_user_actor");
    }

    // -----------------------------------------------------------------------
    // API key events
    // -----------------------------------------------------------------------

    #[test]
    fn test_api_key_created() {
        let evt = parse(r#"{
            "id": "activity_003",
            "created_at": "2026-03-30T16:45:00Z",
            "type": "api_key_created",
            "actor": {
                "type": "user_actor",
                "email_address": "admin@acme.com",
                "user_id": "user_admin01",
                "ip_address": "10.0.0.5",
                "user_agent": "python-requests/2.31.0"
            },
            "api_key_id": "apikey_01XYZ",
            "scopes": ["read", "write"]
        }"#);
        assert_eq!(extract_field(&evt, "anthropic.event"), "api_key_created");
        assert_eq!(extract_field(&evt, "anthropic.actor.email"), "admin@acme.com");
        assert_eq!(extract_field(&evt, "anthropic.actor.id"), "user_admin01");
        assert_eq!(extract_field(&evt, "anthropic.ip"), "10.0.0.5");
        assert_eq!(extract_field(&evt, "anthropic.entity.id"), "apikey_01XYZ");
    }

    #[test]
    fn test_admin_api_key_created() {
        let evt = parse(r#"{
            "id": "activity_004",
            "created_at": "2026-03-30T16:50:00Z",
            "type": "admin_api_key_created",
            "actor": {
                "type": "user_actor",
                "email_address": "admin@acme.com",
                "user_id": "user_admin01",
                "ip_address": "10.0.0.5",
                "user_agent": "python-requests/2.31.0"
            },
            "admin_api_key_id": "adminkey_01ABC"
        }"#);
        assert_eq!(extract_field(&evt, "anthropic.event"), "admin_api_key_created");
        assert_eq!(extract_field(&evt, "anthropic.entity.id"), "adminkey_01ABC");
    }

    // -----------------------------------------------------------------------
    // Workspace membership
    // -----------------------------------------------------------------------

    #[test]
    fn test_invite_sent() {
        let evt = parse(r#"{
            "id": "activity_005",
            "created_at": "2026-03-30T10:00:00Z",
            "type": "org_user_invite_sent",
            "actor": {
                "type": "user_actor",
                "email_address": "admin@acme.com",
                "user_id": "user_admin01",
                "ip_address": "10.0.0.1",
                "user_agent": "Mozilla/5.0"
            },
            "role": "member"
        }"#);
        assert_eq!(extract_field(&evt, "anthropic.event"), "org_user_invite_sent");
        assert_eq!(extract_field(&evt, "anthropic.entity.role"), "member");
    }

    #[test]
    fn test_invite_accepted() {
        let evt = parse(r#"{
            "id": "activity_006",
            "created_at": "2026-03-30T10:15:00Z",
            "type": "org_user_invite_accepted",
            "actor": {
                "type": "user_actor",
                "email_address": "newuser@acme.com",
                "user_id": "user_new01",
                "ip_address": "172.16.0.9",
                "user_agent": "Mozilla/5.0"
            },
            "role": "member"
        }"#);
        assert_eq!(extract_field(&evt, "anthropic.event"), "org_user_invite_accepted");
        assert_eq!(extract_field(&evt, "anthropic.actor.email"), "newuser@acme.com");
        assert_eq!(extract_field(&evt, "anthropic.entity.role"), "member");
    }

    // -----------------------------------------------------------------------
    // File events
    // -----------------------------------------------------------------------

    #[test]
    fn test_file_viewed() {
        let evt = parse(r#"{
            "id": "activity_007",
            "created_at": "2026-03-30T17:30:00Z",
            "type": "claude_file_viewed",
            "actor": {
                "type": "user_actor",
                "email_address": "dave@acme.com",
                "user_id": "user_dave01",
                "ip_address": "198.51.100.22",
                "user_agent": "Mozilla/5.0 (Windows NT 10.0)"
            },
            "claude_file_id": "claude_file_01QQQ",
            "filename": "q4-financial-report.pdf",
            "claude_project_id": "claude_proj_01RRR"
        }"#);
        assert_eq!(extract_field(&evt, "anthropic.event"), "claude_file_viewed");
        assert_eq!(extract_field(&evt, "anthropic.entity.id"), "claude_file_01QQQ");
        assert_eq!(extract_field(&evt, "anthropic.entity.name"), "q4-financial-report.pdf");
        assert_eq!(extract_field(&evt, "anthropic.entity.project_uuid"), "claude_proj_01RRR");
        assert_eq!(extract_field(&evt, "anthropic.useragent"), "Mozilla/5.0 (Windows NT 10.0)");
        assert_eq!(extract_field(&evt, "anthropic.ip"), "198.51.100.22");
    }

    #[test]
    fn test_file_deleted() {
        let evt = parse(r#"{
            "id": "activity_008",
            "created_at": "2026-03-30T18:00:00Z",
            "type": "claude_file_deleted",
            "actor": {
                "type": "user_actor",
                "email_address": "eve@acme.com",
                "user_id": "user_eve01",
                "ip_address": "10.1.2.3",
                "user_agent": "Mozilla/5.0"
            },
            "claude_file_id": "claude_file_01SSS",
            "filename": "compliance-checker.pdf"
        }"#);
        assert_eq!(extract_field(&evt, "anthropic.event"), "claude_file_deleted");
        assert_eq!(extract_field(&evt, "anthropic.entity.id"), "claude_file_01SSS");
        assert_eq!(extract_field(&evt, "anthropic.entity.name"), "compliance-checker.pdf");
    }

    #[test]
    fn test_chat_deleted() {
        let evt = parse(r#"{
            "id": "activity_009",
            "created_at": "2026-03-30T19:00:00Z",
            "type": "claude_chat_deleted",
            "actor": {
                "type": "user_actor",
                "email_address": "frank@acme.com",
                "user_id": "user_frank01",
                "ip_address": "10.1.2.4",
                "user_agent": "Mozilla/5.0"
            },
            "claude_chat_id": "claude_chat_01UUU",
            "claude_project_id": "claude_proj_01VVV"
        }"#);
        assert_eq!(extract_field(&evt, "anthropic.event"), "claude_chat_deleted");
        assert_eq!(extract_field(&evt, "anthropic.entity.id"), "claude_chat_01UUU");
        assert_eq!(extract_field(&evt, "anthropic.entity.project_uuid"), "claude_proj_01VVV");
    }

    // -----------------------------------------------------------------------
    // SSO configuration changes
    // -----------------------------------------------------------------------

    #[test]
    fn test_sso_connection_deleted() {
        let evt = parse(r#"{
            "id": "activity_010",
            "created_at": "2026-03-30T20:00:00Z",
            "type": "org_sso_connection_deleted",
            "actor": {
                "type": "user_actor",
                "email_address": "admin@acme.com",
                "user_id": "user_admin01",
                "ip_address": "10.0.0.1",
                "user_agent": "Mozilla/5.0"
            },
            "connection_type": "SAML",
            "domains": ["acme.com"]
        }"#);
        assert_eq!(extract_field(&evt, "anthropic.event"), "org_sso_connection_deleted");
        assert_eq!(extract_field(&evt, "anthropic.sso.connection_type"), "SAML");
    }

    // -----------------------------------------------------------------------
    // Project sharing / visibility
    // -----------------------------------------------------------------------

    #[test]
    fn test_project_sharing_updated() {
        let evt = parse(r#"{
            "id": "activity_011",
            "created_at": "2026-03-30T12:00:00Z",
            "type": "claude_project_sharing_updated",
            "actor": {
                "type": "user_actor",
                "email_address": "grace@acme.com",
                "user_id": "user_grace01",
                "ip_address": "10.0.0.2",
                "user_agent": "Mozilla/5.0"
            },
            "claude_project_id": "claude_proj_01XXX",
            "name": "HIPAA Compliance Review",
            "visibility": "public"
        }"#);
        assert_eq!(extract_field(&evt, "anthropic.event"), "claude_project_sharing_updated");
        assert_eq!(extract_field(&evt, "anthropic.entity.name"), "HIPAA Compliance Review");
        assert_eq!(extract_field(&evt, "anthropic.entity.visibility"), "public");
        assert_eq!(extract_field(&evt, "anthropic.entity.project_uuid"), "claude_proj_01XXX");
    }

    // -----------------------------------------------------------------------
    // Mobile access
    // -----------------------------------------------------------------------

    #[test]
    fn test_mobile_access() {
        let evt = parse(r#"{
            "id": "activity_012",
            "created_at": "2026-03-30T08:00:00Z",
            "type": "sso_login_succeeded",
            "actor": {
                "type": "user_actor",
                "email_address": "henry@acme.com",
                "user_id": "user_henry01",
                "ip_address": "203.0.113.99",
                "user_agent": "okhttp/4.12.0"
            },
            "client_platform": "ios"
        }"#);
        assert_eq!(extract_field(&evt, "anthropic.platform"), "ios");
        assert_eq!(extract_field(&evt, "anthropic.event"), "sso_login_succeeded");
    }

    // -----------------------------------------------------------------------
    // Data export
    // -----------------------------------------------------------------------

    #[test]
    fn test_data_export_started() {
        let evt = parse(r#"{
            "id": "activity_013",
            "created_at": "2026-03-30T22:00:00Z",
            "type": "org_data_export_started",
            "actor": {
                "type": "user_actor",
                "email_address": "ciso@acme.com",
                "user_id": "user_ciso01",
                "ip_address": "10.0.0.1",
                "user_agent": "python-requests/2.31.0"
            }
        }"#);
        assert_eq!(extract_field(&evt, "anthropic.event"), "org_data_export_started");
        assert_eq!(extract_field(&evt, "anthropic.useragent"), "python-requests/2.31.0");
    }

    // -----------------------------------------------------------------------
    // User deleted
    // -----------------------------------------------------------------------

    #[test]
    fn test_user_deleted() {
        let evt = parse(r#"{
            "id": "activity_014",
            "created_at": "2026-03-30T21:00:00Z",
            "type": "org_user_deleted",
            "actor": {
                "type": "user_actor",
                "email_address": "admin@acme.com",
                "user_id": "user_admin01",
                "ip_address": "10.0.0.1",
                "user_agent": "Mozilla/5.0"
            },
            "deleted_user_id": "user_former01",
            "deleted_user_email": "former@acme.com"
        }"#);
        assert_eq!(extract_field(&evt, "anthropic.event"), "org_user_deleted");
        assert_eq!(extract_field(&evt, "anthropic.entity.id"), "user_former01");
    }

    // -----------------------------------------------------------------------
    // API actor (key-based access)
    // -----------------------------------------------------------------------

    #[test]
    fn test_api_actor() {
        let evt = parse(r#"{
            "id": "activity_015",
            "created_at": "2026-03-30T23:00:00Z",
            "type": "compliance_api_accessed",
            "actor": {
                "type": "api_actor",
                "api_key_id": "apikey_fghij567890",
                "ip_address": "10.0.0.1",
                "user_agent": "Mozilla/5.0"
            }
        }"#);
        assert_eq!(extract_field(&evt, "anthropic.actor.type"), "api_actor");
        assert_eq!(extract_field(&evt, "anthropic.actor.id"), "apikey_fghij567890");
        assert_eq!(extract_field(&evt, "anthropic.ip"), "10.0.0.1");
    }

    // -----------------------------------------------------------------------
    // Timestamp parser
    // -----------------------------------------------------------------------

    #[test]
    fn test_parse_rfc3339_basic() {
        let ns = parse_rfc3339_to_nanos("2024-01-15T10:30:00Z").unwrap();
        assert_eq!(ns, 1705314600_u64 * 1_000_000_000);
    }

    #[test]
    fn test_parse_rfc3339_with_millis() {
        let ns = parse_rfc3339_to_nanos("2024-01-15T10:30:00.500Z").unwrap();
        assert_eq!(ns, 1705314600_u64 * 1_000_000_000 + 500_000_000);
    }

    #[test]
    fn test_parse_rfc3339_too_short() {
        assert!(parse_rfc3339_to_nanos("2024-01").is_none());
    }

    // -----------------------------------------------------------------------
    // Optional / missing fields return empty strings (not panics)
    // -----------------------------------------------------------------------

    #[test]
    fn test_missing_optional_fields() {
        let evt = parse(r#"{"id": "activity_x", "created_at": "2026-01-01T00:00:00Z", "type": "org_user_deleted"}"#);
        assert_eq!(extract_field(&evt, "anthropic.ip"), "");
        assert_eq!(extract_field(&evt, "anthropic.actor.email"), "");
        assert_eq!(extract_field(&evt, "anthropic.entity.type"), "");
        assert_eq!(extract_field(&evt, "anthropic.platform"), "");
    }

    #[test]
    fn test_unknown_extra_fields_ignored() {
        let evt = parse(r#"{
            "id": "activity_y",
            "created_at": "2026-01-01T00:00:00Z",
            "type": "sso_login_succeeded",
            "future_field": "some_value",
            "actor": {"email_address": "test@example.com", "user_id": "user_test01", "new_nested": true, "ip_address": "1.2.3.4", "user_agent": "ua"}
        }"#);
        assert_eq!(extract_field(&evt, "anthropic.event"), "sso_login_succeeded");
        assert_eq!(extract_field(&evt, "anthropic.actor.email"), "test@example.com");
    }
}
