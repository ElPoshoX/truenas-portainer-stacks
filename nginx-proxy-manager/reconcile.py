#!/usr/bin/env python3
"""Compare or reconcile declared Nginx Proxy Manager hosts through its API."""

import argparse
import getpass
import json
import os
import sqlite3
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path


HOST_FLAGS = (
    "ssl_forced", "hsts_enabled", "hsts_subdomains", "trust_forwarded_proto",
    "http2_support", "block_exploits", "caching_enabled",
    "allow_websocket_upgrade", "enabled",
)
HOST_FIELDS = (
    "forward_scheme", "forward_host", "forward_port", "access_list_id",
    *HOST_FLAGS, "advanced_config", "locations",
)
STREAM_FIELDS = (
    "forwarding_host", "forwarding_port", "tcp_forwarding",
    "udp_forwarding", "enabled",
)


def domains(value):
    if isinstance(value, str):
        value = json.loads(value)
    if not isinstance(value, list) or not value or not all(
        isinstance(domain, str) and domain for domain in value
    ):
        raise ValueError("Expected a nonempty list of domain names")
    return sorted(value)


def certificate_lookup(certificates):
    result = {}
    for cert in certificates:
        key = tuple(domains(cert["domain_names"]))
        if key in result:
            raise ValueError(f"Ambiguous certificate domains: {key}")
        result[key] = cert["id"]
    return result


def normalize_host(host, certificates_by_id):
    result = {"domains": domains(host.get("domains", host.get("domain_names")))}
    result.update({key: host[key] for key in HOST_FIELDS})
    result.update({key: bool(result[key]) for key in HOST_FLAGS})
    result["locations"] = result["locations"] or []
    result["certificate_domains"] = certificates_by_id.get(host["certificate_id"], [])
    return result


def normalize_stream(stream, certificates_by_id):
    result = {"incoming_port": stream["incoming_port"]}
    result.update({key: stream[key] for key in STREAM_FIELDS})
    for key in ("tcp_forwarding", "udp_forwarding", "enabled"):
        result[key] = bool(result[key])
    result["certificate_domains"] = certificates_by_id.get(stream["certificate_id"], [])
    return result


def load_offline(path):
    connection = sqlite3.connect(f"file:{urllib.parse.quote(str(path))}?mode=ro", uri=True)
    connection.row_factory = sqlite3.Row
    try:
        certificates = [dict(row) for row in connection.execute(
            "SELECT id, domain_names FROM certificate WHERE is_deleted = 0"
        )]
        hosts = [dict(row) for row in connection.execute(
            "SELECT * FROM proxy_host WHERE is_deleted = 0"
        )]
        streams = [dict(row) for row in connection.execute(
            "SELECT * FROM stream WHERE is_deleted = 0"
        )]
        for host in hosts:
            host["locations"] = json.loads(host["locations"] or "[]")
    finally:
        connection.close()
    return certificates, hosts, streams


class Api:
    def __init__(self, base_url, token=None):
        self.base_url = base_url.rstrip("/")
        parsed = urllib.parse.urlsplit(self.base_url)
        if (parsed.scheme != "https" and not
                (parsed.scheme == "http" and parsed.hostname in ("localhost", "127.0.0.1"))):
            raise ValueError("NPM_URL must use HTTPS")
        if (not parsed.hostname or parsed.username or parsed.password or parsed.path or
                parsed.query or parsed.fragment):
            raise ValueError("NPM_URL must be a plain HTTPS origin")
        self.token = token

    def request(self, method, path, payload=None):
        headers = {"Accept": "application/json"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        body = None
        if payload is not None:
            headers["Content-Type"] = "application/json"
            body = json.dumps(payload).encode()
        request = urllib.request.Request(
            self.base_url + "/api" + path, data=body, headers=headers, method=method
        )
        try:
            with urllib.request.urlopen(request, timeout=20) as response:
                data = response.read()
                return json.loads(data) if data else None
        except urllib.error.HTTPError as error:
            # Error bodies can contain user data or credentials; do not print them.
            raise RuntimeError(f"NPM {method} {path} returned HTTP {error.code}") from error

    def login(self, email, password):
        result = self.request("POST", "/tokens", {"identity": email, "secret": password})
        if not isinstance(result, dict) or not result.get("token"):
            raise RuntimeError("NPM did not return a token; check for an authentication challenge")
        self.token = result["token"]


def index(items, kind):
    result = {}
    for item in items:
        key = tuple(item["domains"]) if kind == "proxy_hosts" else item["incoming_port"]
        if key in result:
            raise ValueError(f"Duplicate {kind} identity: {key}")
        result[key] = item
    return result


def plan(desired, certificates, live_hosts, live_streams):
    if not all(isinstance(items, list) for items in (certificates, live_hosts, live_streams)):
        raise ValueError("NPM returned an invalid inventory; refusing to reconcile")
    cert_by_id = {cert["id"]: domains(cert["domain_names"]) for cert in certificates}
    cert_by_domains = certificate_lookup(certificates)
    for item in (*live_hosts, *live_streams):
        if item["certificate_id"] and item["certificate_id"] not in cert_by_id:
            raise ValueError("NPM returned an incomplete certificate inventory; refusing to reconcile")
    for kind in ("proxy_hosts", "streams"):
        for item in desired[kind]:
            if tuple(domains(item["certificate_domains"])) and tuple(
                domains(item["certificate_domains"])
            ) not in cert_by_domains:
                raise ValueError(f"Missing certificate for {kind}: {item['certificate_domains']}")
    live = {
        "proxy_hosts": [normalize_host(item, cert_by_id) for item in live_hosts],
        "streams": [normalize_stream(item, cert_by_id) for item in live_streams],
    }
    changes = []
    for kind in ("proxy_hosts", "streams"):
        wanted = index(desired[kind], kind)
        actual = index(live[kind], kind)
        for key, item in wanted.items():
            current = actual.get(key)
            label = ",".join(key) if kind == "proxy_hosts" else str(key)
            if current is None:
                changes.append((kind, "create", key, label, list(item)))
            elif current != item:
                fields = sorted(field for field in item if item[field] != current.get(field))
                changes.append((kind, "update", key, label, fields))
        for key in actual.keys() - wanted.keys():
            label = ",".join(key) if kind == "proxy_hosts" else str(key)
            changes.append((kind, "unmanaged", key, label, []))
    return changes, cert_by_domains


def payload(kind, item, cert_by_domains):
    cert_id = cert_by_domains.get(tuple(domains(item["certificate_domains"])), 0)
    if kind == "proxy_hosts":
        fields = ("forward_scheme", "forward_host", "forward_port", "access_list_id",
                  "ssl_forced", "hsts_enabled", "hsts_subdomains", "trust_forwarded_proto",
                  "http2_support", "block_exploits", "caching_enabled",
                  "allow_websocket_upgrade", "advanced_config", "locations")
        return {"domain_names": item["domains"], "certificate_id": cert_id,
                **{field: item[field] for field in fields}}
    fields = ("incoming_port", "forwarding_host", "forwarding_port",
              "tcp_forwarding", "udp_forwarding")
    return {"certificate_id": cert_id, **{field: item[field] for field in fields}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, default=Path(__file__).with_name("config.json"))
    parser.add_argument("--offline-db", type=Path, help="Read a copied SQLite database; never writes")
    parser.add_argument("--apply", action="store_true", help="Create or update declared entries")
    args = parser.parse_args()
    if args.offline_db and args.apply:
        parser.error("--offline-db cannot be combined with --apply")
    desired = json.loads(args.config.read_text())
    if desired.get("schema_version") != 1 or not all(
        isinstance(desired.get(kind), list) for kind in ("proxy_hosts", "streams")
    ):
        raise ValueError("Invalid configuration schema")
    for host in desired["proxy_hosts"]:
        host["domains"] = domains(host["domains"])
        host["certificate_domains"] = domains(host["certificate_domains"]) if host["certificate_domains"] else []
    for stream in desired["streams"]:
        stream["certificate_domains"] = domains(stream["certificate_domains"]) if stream["certificate_domains"] else []
    index(desired["proxy_hosts"], "proxy_hosts")
    index(desired["streams"], "streams")
    if args.offline_db:
        certificates, hosts, streams = load_offline(args.offline_db)
        api = None
    else:
        api = Api(os.environ.get("NPM_URL", "https://nginx-manager.elposhox.dev"),
                  os.environ.get("NPM_API_TOKEN"))
        if not api.token:
            email = os.environ.get("NPM_EMAIL")
            if not email:
                raise ValueError("Set NPM_API_TOKEN or NPM_EMAIL")
            api.login(email, os.environ.get("NPM_PASSWORD") or getpass.getpass("NPM password: "))
        certificates = api.request("GET", "/nginx/certificates")
        hosts = api.request("GET", "/nginx/proxy-hosts")
        streams = api.request("GET", "/nginx/streams")
    changes, cert_by_domains = plan(desired, certificates, hosts, streams)
    for kind, action, _, label, fields in changes:
        print(f"{kind} {label}: {action}" + (f" ({', '.join(fields)})" if fields else ""))
    writes = [change for change in changes if change[1] != "unmanaged"]
    if not writes:
        print("Declared configuration matches the live state")
        return
    if not args.apply:
        print(f"Dry run: {len(writes)} change(s); pass --apply to write")
        return
    for kind, action, key, label, _ in writes:
        item = index(desired[kind], kind)[key]
        current = hosts if kind == "proxy_hosts" else streams
        identity = (lambda row: tuple(domains(row["domain_names"]))) if kind == "proxy_hosts" else (
            lambda row: row["incoming_port"]
        )
        existing = next((row for row in current if identity(row) == key), None)
        endpoint = "/nginx/proxy-hosts" if kind == "proxy_hosts" else "/nginx/streams"
        body = payload(kind, item, cert_by_domains)
        if action == "create":
            result = api.request("POST", endpoint, body)
            object_id = result["id"]
        else:
            object_id = existing["id"]
            api.request("PUT", f"{endpoint}/{object_id}", body)
        if not item["enabled"]:
            api.request("POST", f"{endpoint}/{object_id}/disable")
        elif existing and not existing["enabled"]:
            api.request("POST", f"{endpoint}/{object_id}/enable")
        print(f"Applied {kind} {label}")
    _, verified_hosts, verified_streams = (
        api.request("GET", "/nginx/certificates"),
        api.request("GET", "/nginx/proxy-hosts"),
        api.request("GET", "/nginx/streams"),
    )
    remaining, _ = plan(desired, certificates, verified_hosts, verified_streams)
    if any(action != "unmanaged" for _, action, *_ in remaining):
        raise RuntimeError("Post-apply verification failed; inspect live state before retrying")
    print("Post-apply verification passed")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, RuntimeError, OSError, KeyError, urllib.error.URLError) as error:
        print(f"Error: {error}", file=sys.stderr)
        sys.exit(1)
