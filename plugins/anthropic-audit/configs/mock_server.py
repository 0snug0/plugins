#!/usr/bin/env python3
"""
Mock Anthropic Compliance API server for testing the anthropic-audit Falco plugin.

Serves fake audit activity events at GET /v1/compliance/activities in the same
format as the real Anthropic Compliance API (v2026-03-29). No authentication is enforced.

Usage:
    python3 mock_server.py [--port 8080] [--interval 10]

Then configure the plugin with:
    init_config: '{"apiKey":"test-key","apiUrl":"http://localhost:8080","pollIntervalSecs":5}'
"""

import argparse
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from datetime import datetime, timezone, timedelta
from urllib.parse import urlparse, parse_qs
import itertools

# ---------------------------------------------------------------------------
# Canned audit events — one of each type covered by the rules
# ---------------------------------------------------------------------------

def make_events():
    """Return a fresh list of events with current timestamps."""
    now = datetime.now(timezone.utc)

    def ts(offset_secs=0):
        return (now + timedelta(seconds=offset_secs)).strftime("%Y-%m-%dT%H:%M:%SZ")

    return [
        # --- Authentication events ---
        {
            "id": "activity_sso_login",
            "created_at": ts(0),
            "type": "sso_login_succeeded",
            "actor": {
                "type": "user_actor",
                "email_address": "alice@acme.com",
                "user_id": "user_01ABC",
                "ip_address": "203.0.113.42",
                "user_agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36"
            }
        },
        {
            "id": "activity_sso_failed",
            "created_at": ts(1),
            "type": "sso_login_failed",
            "actor": {
                "type": "unauthenticated_user_actor",
                "unauthenticated_email_address": "bob@acme.com",
                "ip_address": "198.51.100.7",
                "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"
            }
        },
        {
            "id": "activity_magic_link",
            "created_at": ts(2),
            "type": "user_requested_magic_link",
            "actor": {
                "type": "unauthenticated_user_actor",
                "unauthenticated_email_address": "carol@acme.com",
                "ip_address": "192.0.2.55",
                "user_agent": "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0)"
            },
            "client_platform": "ios"
        },

        # --- API key creation ---
        {
            "id": "activity_api_key",
            "created_at": ts(3),
            "type": "api_key_created",
            "actor": {
                "type": "user_actor",
                "email_address": "admin@acme.com",
                "user_id": "user_01GHI",
                "ip_address": "10.0.0.5",
                "user_agent": "python-requests/2.31.0"
            },
            "api_key_id": "apikey_01XYZ",
            "scopes": ["read", "write"]
        },
        {
            "id": "activity_admin_api_key",
            "created_at": ts(3),
            "type": "admin_api_key_created",
            "actor": {
                "type": "user_actor",
                "email_address": "admin@acme.com",
                "user_id": "user_01GHI",
                "ip_address": "10.0.0.5",
                "user_agent": "python-requests/2.31.0"
            },
            "admin_api_key_id": "adminkey_01ABC",
            "scopes": ["compliance:read"]
        },

        # --- Workspace membership ---
        {
            "id": "activity_invite_sent",
            "created_at": ts(4),
            "type": "org_user_invite_sent",
            "actor": {
                "type": "user_actor",
                "email_address": "admin@acme.com",
                "user_id": "user_01GHI",
                "ip_address": "10.0.0.1",
                "user_agent": "Mozilla/5.0"
            },
            "role": "member"
        },
        {
            "id": "activity_invite_accepted",
            "created_at": ts(5),
            "type": "org_user_invite_accepted",
            "actor": {
                "type": "user_actor",
                "email_address": "newuser@acme.com",
                "user_id": "user_01JKL",
                "ip_address": "172.16.0.9",
                "user_agent": "Mozilla/5.0"
            },
            "role": "member"
        },

        # --- File events ---
        {
            "id": "activity_file_view",
            "created_at": ts(6),
            "type": "claude_file_viewed",
            "actor": {
                "type": "user_actor",
                "email_address": "dave@acme.com",
                "user_id": "user_01MNO",
                "ip_address": "198.51.100.22",
                "user_agent": "Mozilla/5.0 (Windows NT 10.0)"
            },
            "claude_file_id": "claude_file_01QQQ",
            "filename": "q4-financial-report.pdf",
            "claude_project_id": "claude_proj_01RRR"
        },
        {
            "id": "activity_file_deleted",
            "created_at": ts(7),
            "type": "claude_file_deleted",
            "actor": {
                "type": "user_actor",
                "email_address": "eve@acme.com",
                "user_id": "user_01PQR",
                "ip_address": "10.1.2.3",
                "user_agent": "Mozilla/5.0"
            },
            "claude_file_id": "claude_file_01SSS",
            "filename": "compliance-checker.pdf"
        },
        {
            "id": "activity_chat_deleted",
            "created_at": ts(8),
            "type": "claude_chat_deleted",
            "actor": {
                "type": "user_actor",
                "email_address": "frank@acme.com",
                "user_id": "user_01STU",
                "ip_address": "10.1.2.4",
                "user_agent": "Mozilla/5.0"
            },
            "claude_chat_id": "claude_chat_01UUU",
            "claude_project_id": "claude_proj_01VVV"
        },

        # --- SSO configuration change ---
        {
            "id": "activity_sso_deleted",
            "created_at": ts(9),
            "type": "org_sso_connection_deleted",
            "actor": {
                "type": "user_actor",
                "email_address": "admin@acme.com",
                "user_id": "user_01GHI",
                "ip_address": "10.0.0.1",
                "user_agent": "Mozilla/5.0"
            },
            "connection_type": "SAML",
            "domains": ["acme.com", "acme.io"]
        },

        # --- Project sharing update ---
        {
            "id": "activity_project_sharing",
            "created_at": ts(10),
            "type": "claude_project_sharing_updated",
            "actor": {
                "type": "user_actor",
                "email_address": "grace@acme.com",
                "user_id": "user_01VWX",
                "ip_address": "10.0.0.2",
                "user_agent": "Mozilla/5.0"
            },
            "claude_project_id": "claude_proj_01XXX",
            "name": "HIPAA Compliance Review",
            "visibility": "public"
        },

        # --- Data export ---
        {
            "id": "activity_export_start",
            "created_at": ts(11),
            "type": "org_data_export_started",
            "actor": {
                "type": "user_actor",
                "email_address": "ciso@acme.com",
                "user_id": "user_01YZA",
                "ip_address": "10.0.0.1",
                "user_agent": "python-requests/2.31.0"
            }
        },

        # --- User deleted ---
        {
            "id": "activity_user_deleted",
            "created_at": ts(12),
            "type": "org_user_deleted",
            "actor": {
                "type": "user_actor",
                "email_address": "admin@acme.com",
                "user_id": "user_01GHI",
                "ip_address": "10.0.0.1",
                "user_agent": "Mozilla/5.0"
            },
            "deleted_user_id": "user_01ZZZ",
            "deleted_user_email": "former@acme.com"
        },

        # --- Mobile access ---
        {
            "id": "activity_mobile",
            "created_at": ts(13),
            "type": "sso_login_succeeded",
            "actor": {
                "type": "user_actor",
                "email_address": "henry@acme.com",
                "user_id": "user_01BCD",
                "ip_address": "203.0.113.99",
                "user_agent": "okhttp/4.12.0"
            },
            "client_platform": "android"
        },

        # --- Compliance API accessed (api_actor) ---
        {
            "id": "activity_compliance_access",
            "created_at": ts(14),
            "type": "compliance_api_accessed",
            "actor": {
                "type": "api_actor",
                "api_key_id": "adminkey_01ABC",
                "ip_address": "10.0.0.1",
                "user_agent": "python-requests/2.31.0"
            },
            "request_method": "GET",
            "url": "https://api.anthropic.com/v1/compliance/activities"
        },
    ]


# ---------------------------------------------------------------------------
# State: rotate through event batches to simulate a live feed
# ---------------------------------------------------------------------------

class EventFeed:
    def __init__(self, batch_size=5):
        self.batch_size = batch_size
        self.lock = threading.Lock()
        self.all_events = make_events()
        self._cycle = itertools.cycle(range(len(self.all_events)))
        self.cursor_map = {}  # after_id -> index in all_events

    def get_page(self, after_id=None, limit=100):
        with self.lock:
            effective_limit = min(limit, self.batch_size)

            if after_id and after_id in self.cursor_map:
                start = self.cursor_map[after_id]
            else:
                start = 0

            end = min(start + effective_limit, len(self.all_events))
            page = self.all_events[start:end]
            has_more = end < len(self.all_events)
            last_id = page[-1]["id"] if page else None

            if last_id:
                self.cursor_map[last_id] = end

            return page, has_more, last_id


FEED = EventFeed(batch_size=5)


# ---------------------------------------------------------------------------
# HTTP handler
# ---------------------------------------------------------------------------

class ComplianceAPIHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        ts = datetime.now().strftime("%H:%M:%S")
        print(f"[{ts}] {fmt % args}")

    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path != "/v1/compliance/activities":
            self._send(404, {"error": "not found"})
            return

        qs = parse_qs(parsed.query)
        limit = int(qs.get("limit", ["100"])[0])
        after_id = qs.get("after_id", [None])[0]

        page, has_more, last_id = FEED.get_page(after_id=after_id, limit=limit)

        body = {
            "data": page,
            "has_more": has_more,
        }
        if last_id:
            body["last_id"] = last_id

        self._send(200, body)

    def _send(self, status, body):
        payload = json.dumps(body, indent=2).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", len(payload))
        self.end_headers()
        self.wfile.write(payload)


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(description="Mock Anthropic Compliance API server")
    parser.add_argument("--port", type=int, default=8080, help="Port to listen on (default: 8080)")
    parser.add_argument("--batch-size", type=int, default=5,
                        help="Events returned per request (default: 5)")
    args = parser.parse_args()

    FEED.batch_size = args.batch_size

    server = HTTPServer(("127.0.0.1", args.port), ComplianceAPIHandler)
    print(f"Mock Compliance API listening on http://127.0.0.1:{args.port}")
    print(f"Serving {len(FEED.all_events)} event types, {args.batch_size} per page")
    print()
    print("Plugin init_config:")
    print(f'  {{"apiKey":"test-key","apiUrl":"http://127.0.0.1:{args.port}","pollIntervalSecs":5}}')
    print()
    print("Press Ctrl+C to stop.")

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")


if __name__ == "__main__":
    main()
