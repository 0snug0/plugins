# Anthropic Audit Plugin

This plugin for [Falco](https://falco.org) reads activity events from the [Anthropic Compliance API](https://trust.anthropic.com/resources) and emits them as Falco events, enabling real-time detection of security-relevant activity on the Claude platform.

The plugin is designed for organizations in regulated industries — financial services, healthcare, legal — that need to monitor Claude platform activity and integrate it into their existing SIEM or compliance infrastructure.

- [Anthropic Audit Plugin](#anthropic-audit-plugin)
- [Event Source](#event-source)
- [Supported Fields](#supported-fields)
- [Development](#development)
  - [Requirements](#requirements)
  - [Build](#build)
  - [Testing](#testing)
- [Settings](#settings)
- [Configuration](#configuration)
- [Rules](#rules)
- [Usage](#usage)

## Event Source

The event source for `anthropic_audit` events is `anthropic_audit`.

## Supported Fields

<!-- README-PLUGIN-FIELDS -->
|                      NAME                     |   TYPE   | ARG  | DESCRIPTION                                                                                          |
|-----------------------------------------------|----------|------|------------------------------------------------------------------------------------------------------|
| `anthropic.event`                             | `string` | None | Activity type (e.g. `api_key_created`, `sso_login_succeeded`, `claude_file_viewed`)                 |
| `anthropic.time`                              | `string` | None | Timestamp when the activity was created (RFC 3339)                                                   |
| `anthropic.ip`                                | `string` | None | IP address of the actor (from the actor object)                                                      |
| `anthropic.device_id`                         | `string` | None | Device identifier if available                                                                       |
| `anthropic.useragent`                         | `string` | None | Browser or client user agent string (from the actor object)                                          |
| `anthropic.platform`                          | `string` | None | Client platform (e.g. `ios`, `android`); present on mobile-originated events                        |
| `anthropic.actor.email`                       | `string` | None | Email address of the actor who performed the action                                                  |
| `anthropic.actor.id`                          | `string` | None | Unique identifier of the actor (`user_id` for users, `api_key_id` for API actors)                   |
| `anthropic.actor.type`                        | `string` | None | Actor type: `user_actor`, `api_actor`, `unauthenticated_user_actor`, `admin_api_key_actor`           |
| `anthropic.actor.name`                        | `string` | None | Display name of the actor                                                                            |
| `anthropic.entity.id`                         | `string` | None | Primary entity ID: `claude_file_id`, `claude_chat_id`, `api_key_id`, `deleted_user_id`, etc.        |
| `anthropic.entity.name`                       | `string` | None | Name of the affected entity: `filename` for file events, `name`/`title` for others                  |
| `anthropic.entity.visibility`                 | `string` | None | Visibility of a project (e.g. `public`, `private`) from `claude_project_sharing_updated` events     |
| `anthropic.entity.role`                       | `string` | None | Role in an invite or membership event (e.g. `member`, `admin`)                                      |
| `anthropic.entity.project_uuid`               | `string` | None | Parent project ID (`claude_project_id`) for file and chat events                                     |
| `anthropic.event_info`                        | `string` | None | Raw JSON of all activity-specific fields (flat fields beyond id, created_at, type, actor)            |
| `anthropic.sso.connection_type`               | `string` | None | SSO connection type (e.g. `SAML`, `OIDC`)                                                           |
| `anthropic.sso.domains`                       | `string` | None | Domains associated with an SSO connection event                                                      |
<!-- /README-PLUGIN-FIELDS -->

## Development

### Requirements

- [Rust](https://rustup.rs/) >= 1.80 (stable toolchain)
- `cargo`

### Build

```shell
# Debug build
make debug

# Release build
make
```

The output shared library is `libanthropic_audit.so` (Linux) / `libanthropic_audit.dylib` (macOS).

### Testing

#### Unit tests

Unit tests cover JSON parsing and field extraction for all activity types without requiring the real API or Falco:

```shell
cargo test
```

#### Integration tests with mock server

A mock HTTP server is included that serves 15 activity types in the real Compliance API response format (`v2026-03-29`), allowing full end-to-end testing without Compliance API access.

**1. Start the mock server:**

```shell
python3 configs/mock_server.py --port 8080
```

The server prints the `init_config` snippet to use:

```
Plugin init_config:
  {"apiKey":"test-key","apiUrl":"http://127.0.0.1:8080","pollIntervalSecs":5}
```

**2. Run Falco with the test config:**

```shell
falco -c configs/falco_test.yaml \
      -r rules/anthropic_audit_rules.yaml
```

You should see alerts like:

```
Critical Anthropic Admin API Key Created (actor=admin@acme.com event=api_key_created ip=10.0.0.5 ...)
Warning  Anthropic File Viewed (actor=dave@acme.com file_name=q4-financial-report.pdf ...)
Critical Claude SSO Configuration Changed (actor=admin@acme.com event=org_sso_connection_deleted connection_type=SAML ...)
```

## Settings

Only `init_config` accepts settings:

| Parameter          | Type   | Default                      | Description                                                                              |
|--------------------|--------|------------------------------|------------------------------------------------------------------------------------------|
| `apiKey`           | string | (required)                   | Admin API key from Claude Console > Organization Settings > Admin keys.                  |
| `apiUrl`           | string | `https://api.anthropic.com`  | Compliance API base URL. Override for testing.                                           |
| `pollIntervalSecs` | number | `30`                         | Minimum seconds between API requests. Increase if rate-limited.                          |
| `batchLimit`       | number | `100`                        | Maximum activities fetched per request.                                                  |

> **Note:** The Compliance API requires an Admin key (created in Claude Console), which is separate from standard API keys. Contact your Anthropic account team to enable the Compliance API for your organization.

### `open_params`

An optional JSON object to filter events by organization:

| Parameter         | Type   | Description                                       |
|-------------------|--------|---------------------------------------------------|
| `organizationId`  | string | Filter events to a specific organization ID.      |

## Configuration

### `falco.yaml`

```yaml
plugins:
  - name: anthropic_audit
    library_path: /usr/share/falco/plugins/libanthropic_audit.so
    init_config: |
      {
        "apiKey": "your-admin-api-key-here",
        "pollIntervalSecs": 30,
        "batchLimit": 100
      }
    open_params: '{}'

load_plugins: [anthropic_audit]
```

## Rules

The plugin ships with a default ruleset at `rules/anthropic_audit_rules.yaml` covering:

| Category               | Rule                                      | Event Types                                                                                  | Priority      |
|------------------------|-------------------------------------------|----------------------------------------------------------------------------------------------|---------------|
| API Key Management     | Anthropic Admin API Key Created           | `api_key_created`, `admin_api_key_created`, `org_api_key_created`                           | CRITICAL      |
| SSO Configuration      | Claude SSO Configuration Changed          | `org_sso_toggled`, `org_sso_add_initiated`, `org_sso_connection_activated/deactivated/deleted`, `org_jit_toggled` | CRITICAL |
| Access Control         | Anthropic Entity Access Modified          | `entity_access_modified` *(stub — event type unconfirmed)*                                  | CRITICAL      |
| Workspace Membership   | Anthropic Organization Invite Accepted    | `org_user_invite_accepted`                                                                   | WARNING       |
| User Management        | Claude Organization User Deleted          | `org_user_deleted`                                                                           | WARNING       |
| Data Export            | Claude Data Export Started                | `org_data_export_started`                                                                    | WARNING       |
| Data Export            | Claude Data Export Completed              | `org_data_export_completed`                                                                  | WARNING       |
| File Access            | Anthropic File Viewed                     | `claude_file_viewed`                                                                         | WARNING       |
| Resource Deletion      | Anthropic Resource Deleted                | `claude_file_deleted`, `claude_chat_deleted`                                                 | WARNING       |
| Project Management     | Claude Project Deleted                    | `project_deleted`                                                                            | WARNING       |
| Domain / JIT           | Claude Domain Verification                | `org_domain_add_initiated`, `org_domain_verified`                                            | WARNING       |
| Domain / JIT           | Claude JIT Provisioning Toggled           | `org_jit_toggled`                                                                            | WARNING       |
| Account Settings       | Anthropic Account Settings Changed        | `account_settings_changed` *(stub — event type unconfirmed)*                                | WARNING       |
| User Management        | Claude Organization User Invited          | `org_user_invite_sent`                                                                       | NOTICE        |
| Project Management     | Claude Project Visibility Changed         | `claude_project_sharing_updated`                                                             | NOTICE        |
| Authentication         | Claude SSO Login Failed                   | `sso_login_failed`                                                                           | NOTICE        |
| Authentication         | Anthropic Magic Link Requested            | `user_requested_magic_link`                                                                  | NOTICE        |
| Mobile Access          | Anthropic Platform Accessed from Mobile   | `client_platform = ios` or `android`                                                         | NOTICE        |
| Authentication         | Claude User Signed In via SSO             | `sso_login_succeeded`, `sso_login_initiated`                                                 | INFORMATIONAL |
| Audit Trail            | Claude User Name Changed                  | `user_name_changed`                                                                          | INFORMATIONAL |

> **Note:** Two rules in the file (`Anthropic Account Settings Changed`, `Anthropic Entity Access Modified`) reference event types not yet confirmed in the Compliance API spec (`account_settings_changed`, `entity_access_modified`). They are kept as stubs and will not fire until those types are confirmed. See [Coverage Gaps](#coverage-gaps) below.

### Coverage Gaps

The following security-relevant activity types exist in the Compliance API but are not yet covered by rules. Contributions welcome.

**Access Control**
- `rbac_role_assigned`, `rbac_role_unassigned`, `rbac_role_created`, `rbac_role_deleted`, `rbac_role_permission_added`, `rbac_role_permission_removed`
- `role_assignment_granted`, `role_assignment_revoked`
- `group_member_added`, `group_member_removed`
- `org_ip_restriction_created`, `org_ip_restriction_updated`, `org_ip_restriction_deleted`

**Key / Credential Lifecycle**
- `admin_api_key_deleted`, `admin_api_key_updated`
- `platform_api_key_created`, `platform_api_key_updated`
- `request_signing_key_created`, `request_signing_key_deleted`, `request_signing_key_updated`
- `webauthn_credential_created`, `webauthn_credential_deleted`, `webauthn_credential_updated`

**Compliance / Policy**
- `org_data_retention_policy_changed`
- `org_compliance_api_settings_updated` — disabling audit logging
- `org_bulk_delete_initiated`
- `scim_user_created`, `scim_user_deleted`, `scim_user_updated`
- `org_directory_sync_activated`, `org_directory_sync_add_initiated`, `org_directory_sync_deleted`

**Authentication**
- `social_login_succeeded` (Google, Apple, Microsoft)
- `magic_link_login_succeeded`, `magic_link_login_failed`

**Platform (Console / API)**
- `platform_file_content_downloaded`
- `platform_skill_version_created`, `platform_skill_version_deleted`
- `platform_workspace_member_added`, `platform_workspace_member_removed`

**Claude Code Governance**
- `org_claude_code_managed_settings_created`, `org_claude_code_managed_settings_updated`, `org_claude_code_managed_settings_deleted`
- `mcp_server_created`, `mcp_server_deleted`, `mcp_server_updated`, `mcp_tool_policy_updated`

### Example custom rule

```yaml
- rule: Detect After-Hours Admin Activity
  desc: Flag any org-level admin event outside of business hours
  condition: >
    anthropic.event startswith "org_" and
    anthropic.actor.type = "user_actor"
  output: >
    After-hours admin activity on Anthropic platform
    (actor=%anthropic.actor.email event=%anthropic.event ip=%anthropic.ip)
  priority: WARNING
  source: anthropic_audit
  tags: [anthropic, after_hours]
```

## Roadmap

### Coding Agents Plugin

A companion plugin is in development for [coding-agents-kit](https://github.com/leogr/coding-agents-kit) that brings the same Falco-native detection model to Claude Code and other AI coding agents. It monitors what coding agents do at runtime — file reads, shell commands, network calls, and code generation — and emits events into the same Falco pipeline.

### Cross-Plugin Attack Correlation with Sysdig Secure

With Sysdig Secure's ability to correlate events across multiple Falco plugins, the combination of this plugin with the coding-agents plugin and existing cloud/CI integrations unlocks end-to-end attack chain detection across the full AI-assisted software delivery pipeline:

```
Anthropic Platform          Coding Agent              Source Control & CI            Cloud
───────────────────         ─────────────────         ──────────────────────         ──────────────
admin_api_key_created  →    agent reads .env     →    suspicious PR opened      →    IAM key used
org_user_invite_sent   →    agent exfils files   →    GitHub Action triggered   →    S3 bucket accessed
sso_login_failed x5   →    agent runs curl      →    secrets modified in repo   →    Lambda deployed
```

A single correlated alert could span all four layers — for example: a new admin API key created on the Anthropic platform, used by a coding agent to read sensitive files, resulting in a pull request that injects malicious code into a GitHub Actions workflow, which then deploys compromised infrastructure to the cloud provider. No single plugin sees the full picture; Sysdig Secure correlates across all of them.

## Usage

```shell
falco -c falco.yaml -r rules/anthropic_audit_rules.yaml
```

### Requirements

- Falco >= 0.37
- Anthropic Enterprise plan with Compliance API enabled
- Admin API key from Claude Console

### Example output

```
2026-04-07T16:45:00Z: Critical Anthropic Admin API Key Created
  (actor=admin@acme.com event=api_key_created ip=10.0.0.5 time=2026-04-07T16:45:00Z)

2026-04-07T17:30:00Z: Warning Anthropic File Viewed
  (actor=dave@acme.com file_id=claude_file_01QQQ file_name=q4-financial-report.pdf project_id=claude_proj_01RRR ip=198.51.100.22)

2026-04-07T20:00:00Z: Critical Claude SSO Configuration Changed
  (actor=admin@acme.com event=org_sso_connection_deleted connection_type=SAML domains=["acme.com"] ip=10.0.0.1)
```
