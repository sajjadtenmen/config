#!/usr/bin/env python3
"""Collect, deduplicate, geo-label, and rename proxy subscription links."""

from __future__ import annotations

import argparse
import base64
import concurrent.futures
import datetime as dt
import ipaddress
import json
import os
import re
import socket
import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from html.parser import HTMLParser
from pathlib import Path
from typing import Callable, Iterable

import yaml


SUPPORTED_SCHEMES = {
    "vless",
    "vmess",
    "trojan",
    "ss",
    "ssr",
    "hysteria",
    "hysteria2",
    "hy2",
    "tuic",
}

MIHOMO_SS_CIPHERS = {
    "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305",
    "aegis-128l",
    "aegis-256",
    "aes-128-ccm",
    "aes-128-cfb",
    "aes-128-ctr",
    "aes-128-gcm",
    "aes-128-gcm-siv",
    "aes-192-ccm",
    "aes-192-cfb",
    "aes-192-ctr",
    "aes-192-gcm",
    "aes-256-ccm",
    "aes-256-cfb",
    "aes-256-ctr",
    "aes-256-gcm",
    "aes-256-gcm-siv",
    "aez-384",
    "chacha20",
    "chacha20-ietf",
    "chacha20-ietf-poly1305",
    "chacha8-ietf-poly1305",
    "deoxys-ii-256-128",
    "lea-128-gcm",
    "lea-192-gcm",
    "lea-256-gcm",
    "none",
    "rabbit128-poly1305",
    "rc4-md5",
    "xchacha20",
    "xchacha20-ietf-poly1305",
    "xchacha8-ietf-poly1305",
}

MIHOMO_VMESS_CIPHERS = {
    "auto",
    "none",
    "zero",
    "aes-128-gcm",
    "chacha20-poly1305",
}


class QuotedString(str):
    """A YAML string that must remain quoted to avoid scalar coercion."""


class SubscriptionDumper(yaml.SafeDumper):
    pass


def represent_quoted_string(
    dumper: yaml.SafeDumper, value: QuotedString
) -> yaml.nodes.ScalarNode:
    return dumper.represent_scalar("tag:yaml.org,2002:str", value, style="'")


SubscriptionDumper.add_representer(QuotedString, represent_quoted_string)


def dump_yaml(document: object) -> str:
    return yaml.dump(
        document,
        Dumper=SubscriptionDumper,
        allow_unicode=True,
        sort_keys=False,
        width=1000,
    )


@dataclass(frozen=True)
class ProxyConfig:
    original: str
    scheme: str
    host: str
    canonical: str
    details: dict[str, str]


@dataclass(frozen=True)
class SourceFetch:
    text: str
    upstream_last_modified: str | None
    etag: str | None


def add_base64_padding(value: str) -> str:
    return value + "=" * (-len(value) % 4)


def decode_base64_text(value: str) -> str | None:
    compact = "".join(value.split())
    if not compact:
        return None
    try:
        decoded = base64.urlsafe_b64decode(add_base64_padding(compact)).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return None
    return decoded if "://" in decoded else None


def extract_links(text: str) -> list[str]:
    """Extract proxy links from plain text or a Base64 subscription."""
    decoded = decode_base64_text(text)
    if decoded is not None:
        text = decoded

    links: list[str] = []
    for raw_line in text.replace("\r", "\n").split("\n"):
        line = raw_line.strip().lstrip("\ufeff")
        if not line or line.startswith("#"):
            continue
        scheme = line.partition("://")[0].lower()
        if scheme in SUPPORTED_SCHEMES:
            links.append(line)
    return links


def decode_vmess(link: str) -> dict[str, object]:
    payload = link.split("://", 1)[1].split("#", 1)[0]
    decoded = base64.urlsafe_b64decode(add_base64_padding(payload)).decode("utf-8")
    data = json.loads(decoded)
    if not isinstance(data, dict):
        raise ValueError("VMess payload is not an object")
    return data


def normalize_reality_short_id(value: str) -> str | None:
    """Return a Mihomo-compatible REALITY short ID, if one can be recovered."""
    candidate = value.strip()
    if re.fullmatch(r"[0-9a-fA-F]{2,16}", candidate) and len(candidate) % 2 == 0:
        return candidate

    # Some public lists append a channel name to an otherwise valid ID, for
    # example ``c39cc7310a@freenettir``. Recover only a complete leading hex
    # token; never guess by truncating an overlong or odd-length value.
    prefix = re.match(r"[0-9a-fA-F]+", candidate)
    if prefix:
        recovered = prefix.group(0)
        if (
            len(recovered) < len(candidate)
            and 2 <= len(recovered) <= 16
            and len(recovered) % 2 == 0
        ):
            return recovered
    return None


def is_valid_reality_public_key(value: str | None) -> bool:
    """Return whether a REALITY public key is a raw URL-safe Base64 X25519 key."""
    if not value or not re.fullmatch(r"[A-Za-z0-9_-]{43}", value):
        return False
    try:
        decoded = base64.urlsafe_b64decode(add_base64_padding(value))
    except ValueError:
        return False
    return len(decoded) == 32


def parse_config(link: str) -> ProxyConfig | None:
    scheme = link.partition("://")[0].lower()
    if scheme not in SUPPORTED_SCHEMES:
        return None

    if scheme == "vmess":
        try:
            data = decode_vmess(link)
        except (ValueError, UnicodeDecodeError, json.JSONDecodeError):
            return None
        host = str(data.get("add", "")).strip("[] ")
        canonical_data = dict(data)
        canonical_data.pop("ps", None)
        canonical = "vmess://" + json.dumps(
            canonical_data, ensure_ascii=False, sort_keys=True, separators=(",", ":")
        )
        details = {str(k).lower(): str(v) for k, v in data.items() if v is not None}
        return ProxyConfig(link, scheme, host, canonical, details)

    try:
        parsed = urllib.parse.urlsplit(link)
    except ValueError:
        return None
    host = parsed.hostname or ""
    query_pairs = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
    raw_details = {key.lower(): value for key, value in query_pairs}
    if (raw_details.get("security") or "").lower() == "reality" and "sid" in raw_details:
        normalized_sid = normalize_reality_short_id(raw_details["sid"])
        query_pairs = [
            (key, normalized_sid if key.lower() == "sid" else value)
            for key, value in query_pairs
            if key.lower() != "sid" or normalized_sid is not None
        ]
        if normalized_sid != raw_details["sid"]:
            normalized_query = urllib.parse.urlencode(query_pairs)
            link = urllib.parse.urlunsplit(
                (parsed.scheme, parsed.netloc, parsed.path, normalized_query, parsed.fragment)
            )
    query = urllib.parse.urlencode(sorted(query_pairs))
    canonical = urllib.parse.urlunsplit(
        (parsed.scheme.lower(), parsed.netloc, parsed.path, query, "")
    )
    details = {key.lower(): value for key, value in query_pairs}
    return ProxyConfig(link, scheme, host, canonical, details)


def protocol_label(config: ProxyConfig) -> str:
    protocol = {"hysteria2": "HY2", "hysteria": "HY", "hy2": "HY2"}.get(
        config.scheme, config.scheme.upper()
    )
    transport = (
        config.details.get("type")
        or config.details.get("network")
        or config.details.get("net")
        or "raw"
    ).lower()
    if transport in {"tcp", "none"}:
        transport = "raw"

    security = (config.details.get("security") or config.details.get("tls") or "none").lower()
    if security in {"1", "true"}:
        security = "tls"
    elif security in {"0", "false", ""}:
        security = "none"
    if config.scheme == "trojan" and security == "none":
        security = "tls"
    return f"{protocol}/{transport.upper()}/{security.upper()}"


def country_flag(country_code: str | None) -> str:
    code = (country_code or "").upper()
    if len(code) != 2 or not code.isalpha():
        return "\U0001f310"
    return "".join(chr(0x1F1E6 + ord(char) - ord("A")) for char in code)


class CountryLookup:
    def __init__(self, database: Path | None) -> None:
        self.reader = None
        if database and database.exists():
            try:
                import geoip2.database  # type: ignore[import-not-found]

                self.reader = geoip2.database.Reader(str(database))
            except ImportError as exc:
                raise RuntimeError("Install requirements.txt to use the GeoLite database") from exc

    def close(self) -> None:
        if self.reader:
            self.reader.close()

    def __enter__(self) -> "CountryLookup":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    @staticmethod
    def resolve(host: str) -> str | None:
        if not host:
            return None
        # Some legacy SS/SSR links place an encoded payload where a normal
        # hostname would appear. Never let an invalid DNS label abort a full
        # subscription refresh; it can still be retained with the globe flag.
        if len(host) > 253 or any(len(label) > 63 for label in host.split(".")):
            return None
        try:
            return str(ipaddress.ip_address(host))
        except ValueError:
            pass
        try:
            results = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        except (socket.gaierror, UnicodeError, OSError):
            return None
        public = []
        for result in results:
            address = result[4][0]
            try:
                if ipaddress.ip_address(address).is_global:
                    public.append(address)
            except ValueError:
                continue
        return sorted(set(public))[0] if public else None

    def code_for_host(self, host: str) -> str | None:
        address = self.resolve(host)
        if not address or not self.reader:
            return None
        try:
            return self.reader.country(address).country.iso_code
        except Exception:  # geoip2 uses several address/database-specific exceptions
            return None


def rename_config(config: ProxyConfig, name: str) -> str:
    if config.scheme == "vmess":
        data = decode_vmess(config.original)
        data["ps"] = name
        payload = json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        return "vmess://" + base64.urlsafe_b64encode(payload).decode("ascii").rstrip("=")

    base = config.original.split("#", 1)[0]
    return base + "#" + urllib.parse.quote(name, safe="")


def config_display_name(config: ProxyConfig) -> str:
    if config.scheme == "vmess":
        return str(decode_vmess(config.original).get("ps") or "Proxy")
    fragment = urllib.parse.urlsplit(config.original).fragment
    return urllib.parse.unquote(fragment) or "Proxy"


def as_bool(value: str | None) -> bool:
    return (value or "").lower() in {"1", "true", "yes"}


def uri_parts(config: ProxyConfig) -> urllib.parse.SplitResult:
    return urllib.parse.urlsplit(config.original.split("#", 1)[0])


def network_options(proxy: dict[str, object], details: dict[str, str]) -> None:
    network = (details.get("type") or details.get("network") or details.get("net") or "").lower()
    if network in {"", "tcp", "raw", "none"}:
        return
    proxy["network"] = network
    if network == "ws":
        ws_options: dict[str, object] = {}
        if details.get("path"):
            ws_options["path"] = details["path"]
        if details.get("host"):
            ws_options["headers"] = {"Host": details["host"]}
        if ws_options:
            proxy["ws-opts"] = ws_options
    elif network == "grpc" and (details.get("serviceName") or details.get("servicename")):
        proxy["grpc-opts"] = {
            "grpc-service-name": details.get("serviceName") or details.get("servicename")
        }


def tls_options(proxy: dict[str, object], details: dict[str, str], default_tls: bool = False) -> None:
    security = (details.get("security") or details.get("tls") or "").lower()
    tls = default_tls or security in {"tls", "reality", "1", "true"}
    if tls:
        proxy["tls"] = True
    server_name = details.get("sni") or details.get("servername") or details.get("serverName")
    if server_name:
        proxy["servername"] = server_name
    if as_bool(details.get("allowinsecure") or details.get("insecure") or details.get("skip-cert-verify")):
        proxy["skip-cert-verify"] = True
    fingerprint = details.get("fp") or details.get("client-fingerprint")
    if fingerprint:
        proxy["client-fingerprint"] = fingerprint
    if security == "reality":
        reality: dict[str, object] = {}
        if details.get("pbk"):
            reality["public-key"] = details["pbk"]
        if details.get("sid"):
            # Values such as 11e9 are valid hexadecimal IDs but some YAML
            # parsers coerce an unquoted scalar into scientific notation.
            reality["short-id"] = QuotedString(details["sid"])
        if reality:
            proxy["reality-opts"] = reality


def hysteria_options(proxy: dict[str, object], details: dict[str, str]) -> None:
    """Apply Mihomo's Hysteria-specific TLS and bandwidth field names."""
    server_name = details.get("sni") or details.get("servername")
    if server_name:
        proxy["sni"] = server_name
    if as_bool(details.get("allowinsecure") or details.get("insecure") or details.get("skip-cert-verify")):
        proxy["skip-cert-verify"] = True
    if details.get("up") or details.get("upmbps"):
        proxy["up"] = details.get("up") or f"{details['upmbps']} Mbps"
    if details.get("down") or details.get("downmbps"):
        proxy["down"] = details.get("down") or f"{details['downmbps']} Mbps"


def decode_ss_parts(config: ProxyConfig) -> tuple[str, int, str, str] | None:
    raw = config.original.split("#", 1)[0]
    parsed = urllib.parse.urlsplit(raw)
    try:
        if parsed.hostname and parsed.port:
            userinfo = parsed.netloc.rsplit("@", 1)[0] if "@" in parsed.netloc else ""
            decoded_userinfo = decode_base64_text(userinfo)
            if decoded_userinfo is None:
                try:
                    decoded_userinfo = base64.urlsafe_b64decode(add_base64_padding(userinfo)).decode()
                except (ValueError, UnicodeDecodeError):
                    decoded_userinfo = urllib.parse.unquote(userinfo)
            cipher, password = decoded_userinfo.split(":", 1)
            return parsed.hostname, parsed.port, cipher, password
        payload = raw.split("://", 1)[1].split("?", 1)[0]
        decoded = base64.urlsafe_b64decode(add_base64_padding(payload)).decode()
        legacy = urllib.parse.urlsplit("ss://" + decoded)
        if legacy.hostname and legacy.port and legacy.username is not None:
            return legacy.hostname, legacy.port, legacy.username, legacy.password or ""
    except (ValueError, UnicodeDecodeError):
        return None
    return None


def to_mihomo_proxy(config: ProxyConfig, name: str) -> dict[str, object] | None:
    """Convert supported URI fields into a Mihomo/Clash proxy mapping."""
    security = (config.details.get("security") or config.details.get("tls") or "").lower()
    if security == "reality" and not is_valid_reality_public_key(config.details.get("pbk")):
        # REALITY cannot connect without a valid X25519 server public key, and
        # Mihomo rejects the entire configuration when this field is malformed.
        return None
    proxy: dict[str, object] = {"name": name}
    if config.scheme == "vmess":
        data = decode_vmess(config.original)
        cipher = str(data.get("scy") or "auto").strip().lower()
        if cipher not in MIHOMO_VMESS_CIPHERS:
            return None
        try:
            proxy.update(
                {
                    "type": "vmess",
                    "server": str(data["add"]),
                    "port": int(str(data["port"])),
                    "uuid": str(data["id"]),
                    "alterId": int(str(data.get("aid", 0) or 0)),
                    "cipher": cipher,
                    "udp": True,
                }
            )
        except (KeyError, ValueError):
            return None
        network_options(proxy, config.details)
        tls_options(proxy, config.details)
        return proxy

    if config.scheme == "ss":
        parts = decode_ss_parts(config)
        if not parts:
            return None
        server, port, cipher, password = parts
        cipher = cipher.strip().lower()
        if cipher not in MIHOMO_SS_CIPHERS:
            return None
        proxy.update(
            {"type": "ss", "server": server, "port": port, "cipher": cipher, "password": password, "udp": True}
        )
        return proxy

    parsed = uri_parts(config)
    try:
        server, port = parsed.hostname, parsed.port
    except ValueError:
        return None
    if not server or not port:
        return None
    username = urllib.parse.unquote(parsed.username or "")
    password = urllib.parse.unquote(parsed.password or "")

    if config.scheme == "vless":
        flow = config.details.get("flow", "")
        if not username or flow not in {"", "xtls-rprx-vision", "xtls-rprx-vision-udp443"}:
            return None
        proxy.update({"type": "vless", "server": server, "port": port, "uuid": username, "udp": True})
        if flow:
            proxy["flow"] = "xtls-rprx-vision"
        network_options(proxy, config.details)
        tls_options(proxy, config.details)
    elif config.scheme == "trojan":
        if not username:
            return None
        proxy.update({"type": "trojan", "server": server, "port": port, "password": username, "udp": True})
        network_options(proxy, config.details)
        tls_options(proxy, config.details, default_tls=True)
    elif config.scheme in {"hysteria2", "hy2"}:
        auth = password or username
        if not auth:
            return None
        obfs = config.details.get("obfs")
        obfs_password = config.details.get("obfs-password")
        if obfs and not obfs_password:
            # Mihomo treats an enabled Hysteria2 obfuscator without its
            # password as a fatal config error, rejecting every proxy in the
            # generated subscription. Keep the URI in all.txt, but omit this
            # malformed entry from Mihomo YAML.
            return None
        proxy.update({"type": "hysteria2", "server": server, "port": port, "password": auth})
        hysteria_options(proxy, config.details)
        if obfs:
            proxy["obfs"] = obfs
        if obfs_password:
            proxy["obfs-password"] = obfs_password
    elif config.scheme == "hysteria":
        proxy.update({"type": "hysteria", "server": server, "port": port})
        if username:
            proxy["auth-str"] = username
        hysteria_options(proxy, config.details)
        proxy.setdefault("up", "30 Mbps")
        proxy.setdefault("down", "200 Mbps")
        proxy["protocol"] = config.details.get("protocol") or "udp"
    else:
        return None
    return proxy


def build_yaml_documents(configs: list[ProxyConfig]) -> tuple[dict[str, object], dict[str, object]]:
    counts: dict[str, int] = {}
    proxies: list[dict[str, object]] = []
    for config in configs:
        base_name = config_display_name(config)
        counts[base_name] = counts.get(base_name, 0) + 1
        sequence = counts[base_name]
        unique_name = base_name if sequence == 1 else f"{base_name}-{sequence}"
        proxy = to_mihomo_proxy(config, unique_name)
        if proxy:
            proxies.append(proxy)

    names = [str(proxy["name"]) for proxy in proxies]
    provider = {"proxies": proxies}
    full_config: dict[str, object] = {
        "mixed-port": 7890,
        "allow-lan": True,
        "mode": "rule",
        "log-level": "info",
        "ipv6": True,
        "proxies": proxies,
        "proxy-groups": [
            {
                "name": "♻️ Auto",
                "type": "url-test",
                "proxies": names,
                "url": "http://www.gstatic.com/generate_204",
                "interval": 300,
            },
            {"name": "🚀 Proxy", "type": "select", "proxies": ["♻️ Auto", "DIRECT", *names]},
        ],
        "rules": ["MATCH,🚀 Proxy"],
    }
    return full_config, provider


def normalize_source_url(url: str) -> str:
    parsed = urllib.parse.urlsplit(url)
    if parsed.netloc.lower() == "github.com" and "/blob/" in parsed.path:
        owner_repo, file_path = parsed.path.split("/blob/", 1)
        return urllib.parse.urlunsplit(
            ("https", "raw.githubusercontent.com", f"{owner_repo}/{file_path}", "", "")
        )
    return url


def github_source_parts(source: str) -> tuple[str, str, str, str] | None:
    parsed = urllib.parse.urlsplit(normalize_source_url(source))
    if parsed.netloc.lower() != "raw.githubusercontent.com":
        return None
    parts = [urllib.parse.unquote(part) for part in parsed.path.strip("/").split("/")]
    if len(parts) < 4:
        return None
    owner, repository = parts[0], parts[1]
    remainder = parts[2:]
    if len(remainder) >= 4 and remainder[:2] == ["refs", "heads"]:
        reference = remainder[2]
        file_path = "/".join(remainder[3:])
    else:
        reference = remainder[0]
        file_path = "/".join(remainder[1:])
    if not file_path:
        return None
    return owner, repository, reference, file_path


def github_file_last_modified(source: str, timeout: int) -> str | None:
    parts = github_source_parts(source)
    if not parts:
        return None
    owner, repository, reference, file_path = parts
    query = urllib.parse.urlencode(
        {"path": file_path, "sha": reference, "per_page": 1}
    )
    endpoint = (
        f"https://api.github.com/repos/{urllib.parse.quote(owner)}/"
        f"{urllib.parse.quote(repository)}/commits?{query}"
    )
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "STenmenB-config-collector/1.0",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if token := os.environ.get("GITHUB_TOKEN"):
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(endpoint, headers=headers)
    with urllib.request.urlopen(request, timeout=timeout) as response:
        document = json.loads(response.read().decode("utf-8"))
    if not isinstance(document, list) or not document:
        return None
    commit = document[0].get("commit", {})
    if not isinstance(commit, dict):
        return None
    for role in ("committer", "author"):
        identity = commit.get(role, {})
        if isinstance(identity, dict) and identity.get("date"):
            return str(identity["date"])
    return None


def read_sources(path: Path) -> list[str]:
    sources = []
    for raw_line in path.read_text(encoding="utf-8-sig").splitlines():
        line = raw_line.strip()
        if line and not line.startswith("#"):
            sources.append(line)
    return sources


class TelegramPage(HTMLParser):
    """Read public channel message bodies, publication times and the older-page cursor."""

    def __init__(self) -> None:
        super().__init__()
        self.before = None
        self.posts: dict[str, tuple[dt.datetime, str]] = {}
        self.post = None
        self.depth = 0
        self.body: list[str] = []

    def handle_starttag(self, tag, attrs):
        fields = dict(attrs)
        if tag == "a" and fields.get("data-before"):
            self.before = fields["data-before"]
        if tag == "div" and fields.get("data-post"):
            self.post = fields["data-post"]
            self.body = []
            self.depth = 0
        if not self.post:
            return
        if tag == "div" and (self.depth or "tgme_widget_message_text" in (fields.get("class") or "").split()):
            self.depth += 1
        if self.depth and tag in {"br", "pre", "code"}:
            self.body.append("\n")
        if tag == "time" and fields.get("datetime") and not self.depth:
            published = dt.datetime.fromisoformat(fields["datetime"].replace("Z", "+00:00"))
            if published.tzinfo is None:
                raise ValueError("Missing timezone on Telegram post")
            self.posts[self.post] = (published, "".join(self.body))
            self.post = None

    def handle_data(self, data):
        if self.depth:
            self.body.append(data)

    def handle_endtag(self, tag):
        if self.depth and tag == "div":
            self.depth -= 1
        if self.depth and tag in {"pre", "code"}:
            self.body.append("\n")


TELEGRAM_LINK = re.compile(
    r"(?<![\w+.-])(?:" + "|".join(sorted(SUPPORTED_SCHEMES)) + r")://[^\s<>\u200b]+",
    re.IGNORECASE,
)


def fetch_telegram(channel: str, timeout: int) -> SourceFetch:
    now = dt.datetime.now(dt.timezone.utc)
    cutoff = now - dt.timedelta(hours=48)
    preview = f"https://t.me/s/{channel}"
    url = preview
    before = None
    latest = None
    links = []
    seen = set()
    for _ in range(100):
        request = urllib.request.Request(url, headers={"User-Agent": "STenmenB-config-collector/1.0"})
        with urllib.request.urlopen(request, timeout=timeout) as response:
            page = TelegramPage()
            page.feed(response.read().decode("utf-8", errors="replace"))
            page.close()
        if not page.posts:
            raise ValueError("No dated posts in Telegram public preview")
        for post, (published, body) in page.posts.items():
            if latest is None or published > latest:
                latest = published
            if cutoff <= published <= now and post not in seen:
                links.extend(TELEGRAM_LINK.findall(body))
                seen.add(post)
        if not page.before or min(date for date, _ in page.posts.values()) < cutoff:
            break
        if not page.before.isdecimal() or (before is not None and int(page.before) >= before):
            raise ValueError("Invalid Telegram pagination cursor")
        before = int(page.before)
        url = f"{preview}?before={before}"
    else:
        raise ValueError("Telegram history exceeded 100 pages")
    return SourceFetch("\n".join(links), latest.isoformat(), None)


def fetch_source_details(source: str, timeout: int) -> SourceFetch:
    channel = re.fullmatch(r"https?://t\.me/(?:s/)?([a-z0-9_]+)/?", source, re.I)
    if channel:
        return fetch_telegram(channel[1], timeout)
    if source.startswith(("http://", "https://")):
        request = urllib.request.Request(
            normalize_source_url(source),
            headers={"User-Agent": "STenmenB-config-collector/1.0"},
        )
        with urllib.request.urlopen(request, timeout=timeout) as response:
            text = response.read().decode("utf-8-sig", errors="replace")
            last_modified = response.headers.get("Last-Modified")
            etag = response.headers.get("ETag")
        if last_modified is None and github_source_parts(source):
            try:
                last_modified = github_file_last_modified(source, timeout)
            except (OSError, urllib.error.URLError, json.JSONDecodeError):
                pass
        return SourceFetch(
            text,
            last_modified,
            etag,
        )
    path = Path(source)
    modified = dt.datetime.fromtimestamp(path.stat().st_mtime, dt.timezone.utc).isoformat()
    return SourceFetch(path.read_text(encoding="utf-8-sig"), modified, None)


def fetch_source(source: str, timeout: int) -> str:
    return fetch_source_details(source, timeout).text


def read_source_status(path: Path) -> dict[str, dict[str, object]]:
    if not path.exists():
        return {}
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    entries = document.get("sources", []) if isinstance(document, dict) else []
    if not isinstance(entries, list):
        return {}
    return {
        str(entry["url"]): entry
        for entry in entries
        if isinstance(entry, dict) and entry.get("url")
    }


def write_source_status(path: Path, statuses: list[dict[str, object]]) -> None:
    successful = sum(status.get("status") == "ok" for status in statuses)
    document = {
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "summary": {
            "total": len(statuses),
            "ok": successful,
            "failed": len(statuses) - successful,
        },
        "sources": statuses,
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(document, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def unique_configs(links: Iterable[str]) -> list[ProxyConfig]:
    unique: dict[str, ProxyConfig] = {}
    for link in links:
        config = parse_config(link)
        if config and config.canonical not in unique:
            unique[config.canonical] = config
    return list(unique.values())


def collect_with_status(
    sources: list[str],
    timeout: int,
    country_lookup: Callable[[str], str | None],
    brand: str,
    previous_status: dict[str, dict[str, object]] | None = None,
) -> tuple[list[str], list[str], list[dict[str, object]]]:
    all_links: list[str] = []
    errors: list[str] = []
    statuses: list[dict[str, object]] = []
    previous_status = previous_status or {}
    checked_at = dt.datetime.now(dt.timezone.utc).isoformat()

    def load(source: str) -> tuple[str, list[str], SourceFetch | None, str | None]:
        try:
            fetched = fetch_source_details(source, timeout)
            return source, extract_links(fetched.text), fetched, None
        except Exception as exc:
            return source, [], None, str(exc)

    with concurrent.futures.ThreadPoolExecutor(max_workers=min(12, max(1, len(sources)))) as pool:
        results = list(pool.map(load, sources))
    for source, links, fetched, error in results:
        previous = previous_status.get(source, {})
        if error:
            errors.append(f"{source}: {error}")
            statuses.append(
                {
                    "url": source,
                    "status": "error",
                    "checked_at": checked_at,
                    "last_success_at": previous.get("last_success_at"),
                    "upstream_last_modified": previous.get("upstream_last_modified"),
                    "etag": previous.get("etag"),
                    "configs_found": None,
                    "last_success_configs": previous.get("last_success_configs"),
                    "error": error,
                }
            )
        else:
            all_links.extend(links)
            config_count = len(unique_configs(links))
            statuses.append(
                {
                    "url": source,
                    "status": "ok",
                    "checked_at": checked_at,
                    "last_success_at": checked_at,
                    "upstream_last_modified": fetched.upstream_last_modified if fetched else None,
                    "etag": fetched.etag if fetched else None,
                    "configs_found": config_count,
                    "last_success_configs": config_count,
                    "error": None,
                }
            )

    if len(errors) == len(sources):
        raise RuntimeError("Every source failed:\n" + "\n".join(errors))
    for error in errors:
        print(f"warning: {error}", file=sys.stderr)

    configs = unique_configs(all_links)
    hosts = sorted({config.host for config in configs if config.host})
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(32, max(1, len(hosts)))) as pool:
        codes = dict(zip(hosts, pool.map(country_lookup, hosts)))

    renamed = []
    for config in configs:
        display_name = f"{brand} {country_flag(codes.get(config.host))} {protocol_label(config)}"
        renamed.append(rename_config(config, display_name))
    return renamed, errors, statuses


def collect(
    sources: list[str],
    timeout: int,
    country_lookup: Callable[[str], str | None],
    brand: str,
) -> tuple[list[str], list[str]]:
    links, errors, _ = collect_with_status(sources, timeout, country_lookup, brand)
    return links, errors


def write_outputs(
    links: list[str],
    plain_path: Path,
    base64_path: Path,
    mihomo_path: Path,
    provider_path: Path,
) -> tuple[int, int]:
    plain = "\n".join(links) + ("\n" if links else "")
    encoded = base64.b64encode(plain.encode("utf-8")).decode("ascii")
    plain_path.parent.mkdir(parents=True, exist_ok=True)
    base64_path.parent.mkdir(parents=True, exist_ok=True)
    plain_path.write_text(plain, encoding="utf-8", newline="\n")
    base64_path.write_text(encoded + "\n", encoding="ascii", newline="\n")
    configs = [config for link in links if (config := parse_config(link))]
    mihomo, provider = build_yaml_documents(configs)
    mihomo_path.parent.mkdir(parents=True, exist_ok=True)
    provider_path.parent.mkdir(parents=True, exist_ok=True)
    mihomo_path.write_text(dump_yaml(mihomo), encoding="utf-8", newline="\n")
    provider_path.write_text(dump_yaml(provider), encoding="utf-8", newline="\n")
    return len(configs), len(provider["proxies"])


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sources", type=Path, default=Path("sources.txt"))
    parser.add_argument("--output", type=Path, default=Path("subscriptions/all.txt"))
    parser.add_argument("--base64-output", type=Path, default=Path("subscriptions/base64.txt"))
    parser.add_argument("--mihomo-output", type=Path, default=Path("subscriptions/mihomo.yaml"))
    parser.add_argument("--provider-output", type=Path, default=Path("subscriptions/proxies.yaml"))
    parser.add_argument(
        "--source-status-output",
        type=Path,
        default=Path("subscriptions/sources-status.json"),
    )
    parser.add_argument("--geo-db", type=Path, default=Path(".cache/GeoLite2-Country.mmdb"))
    parser.add_argument("--brand", default="@STenmenB")
    parser.add_argument("--timeout", type=int, default=30)
    args = parser.parse_args()

    sources = read_sources(args.sources)
    if not sources:
        print(f"No sources found in {args.sources}", file=sys.stderr)
        return 2
    try:
        with CountryLookup(args.geo_db) as lookup:
            previous_status = read_source_status(args.source_status_output)
            links, errors, statuses = collect_with_status(
                sources,
                args.timeout,
                lookup.code_for_host,
                args.brand,
                previous_status,
            )
    except RuntimeError as exc:
        print(exc, file=sys.stderr)
        return 1
    write_source_status(args.source_status_output, statuses)
    if not links:
        print("No supported proxy configurations were found; outputs were not changed.", file=sys.stderr)
        return 1
    _, yaml_count = write_outputs(
        links, args.output, args.base64_output, args.mihomo_output, args.provider_output
    )
    print(
        f"Wrote {len(links)} unique configurations and {yaml_count} YAML proxies "
        f"({len(errors)} source errors)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
