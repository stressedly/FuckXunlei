#!/usr/bin/env python3
"""FuckXunlei - ban Xunlei (Thunder) and other leech-only peers from qBittorrent.

qBittorrent has no plugin API for peer filtering, so this runs alongside it and
talks to the WebUI API: it polls the peer list of every torrent that has
leechers connected, and bans peers that

  1. identify as a known leech-only client (client name / peer-id prefix), or
  2. cheat on progress: we have uploaded far more to them than their reported
     progress accounts for (catches clients that spoof their identity), or
  3. swarm in from one subnet (download farms / PCDN nodes), or
  4. sit in an IP range or country you have chosen to block.

It also keeps a PeerGuardian-style IP blocklist (anti-P2P and monitoring
organisations) downloaded, up to date and loaded into qBittorrent's IP filter,
so those addresses can never connect in the first place.

With --relaxed, clients that sometimes do upload (Xunlei by default) are only
watched at first; they are banned if, after a grace period, they cheat on
progress or keep taking from us while refusing to send back pieces we need.

Bans can expire automatically, since these clients mostly sit on dynamic IPs.
Standard library only; needs Python 3.11+.
"""

from __future__ import annotations

import argparse
import bisect
import gzip
import http.cookiejar
import ipaddress
import json
import logging
import math
import mmap
import os
import re
import shutil
import signal
import struct
import sys
import time
import tomllib
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

log = logging.getLogger("fuckxunlei")

MIB = 1024 * 1024

# Client-name signatures: regex (case-insensitive, re.search) -> what it is.
CLIENT_SIGNATURES = {
    r"xunlei|thunder|xlliveud|^xl\d|^sd\d": "Xunlei",
    r"^7\.\d+\.\d+\.\d+": "Xunlei",  # Xunlei 7.x reporting a bare version number
    r"xfplay|xf\d{4}": "Xfplay",
    r"qqdownload|qq旋风": "QQDownload",
    r"baidu|netdisk": "Baidu Netdisk",
    r"dandanplay|dl3760": "dandanplay",
    r"torrentstorm|flashget|tuotu|nettransport": "leech-only client",
    r"cacao[ _]torrent|stellarplayer": "streaming leecher",
    r"taipei-?torrent|dt[ /]torrent|hp[ /]torrent|go\.torrent": "offline-download farm",
    r"trafficconsume|ljyun\.cn|pcdn": "PCDN / traffic burner",
    r"gopeed dev|rain 0\.0\.0": "PCDN / traffic burner",
    r"qbittorrent[ /]3\.3\.15": "fake qBittorrent 3.3.15 (PCDN)",
}
DEFAULT_CLIENT_PATTERNS = list(CLIENT_SIGNATURES)

# Peer-id signatures: prefix of the raw peer id (e.g. "-XL0012-...") -> what it is.
PEER_ID_SIGNATURES = {
    "-XL": "Xunlei",
    "-SD": "Xunlei",
    "-XF": "Xfplay",
    "-QD": "QQDownload",
    "-BN": "Baidu Netdisk",
    "-DL": "dandanplay",
    "-TS": "TorrentStorm",
    "-FG": "FlashGet",
    "-TT": "TuoTu",
    "-NX": "Net Transport",
    "-DT": "offline-download farm",
    "-HP": "offline-download farm",
    "-GT0002": "offline-download farm",
    "-GT0003": "offline-download farm",
    "-RN0.0.0": "PCDN / traffic burner",
}
DEFAULT_PEER_ID_PREFIXES = list(PEER_ID_SIGNATURES)

# Bluetack "level1": the classic PeerGuardian list of anti-P2P organisations.
LEVEL1_URL = "https://list.iblocklist.com/?list=ydxerpxkpcfqjaybcssw&fileformat=p2p&archiveformat=gz"

DEFAULTS = {
    "qbittorrent": {
        "url": "http://127.0.0.1:8080",
        "username": "admin",
        "password": "",
    },
    "blocker": {
        "interval": 5.0,  # seconds between scans
        "ban_hours": 24.0,  # 0 = never unban
        "dry_run": False,
        "ignore_lan": True,
        "ignore_ips": [],  # IPs / CIDRs that are never banned
        "show_refused": True,  # log connections qBittorrent turns away
        "state_file": "",
    },
    "rules": {
        "client_patterns": DEFAULT_CLIENT_PATTERNS,
        "extra_client_patterns": [],
        "peer_id_prefixes": DEFAULT_PEER_ID_PREFIXES,
        "extra_peer_id_prefixes": [],
        "block_ips": [],  # IPs / CIDRs whose peers are always banned
        "block_countries": [],  # two-letter country codes, e.g. ["cn"]
    },
    "subnet": {
        # Ban every leecher on a torrent when more than max_peers of them come
        # from the same subnet at once.
        "enabled": True,
        "max_peers": 4,
        "ipv4_prefix": 24,
        "ipv6_prefix": 64,
    },
    "blocklist": {
        "enabled": False,
        # P2P-format ("name:1.2.3.4-1.2.3.255") or CIDR lists, optionally gzipped.
        "urls": [LEVEL1_URL],
        "update_hours": 24.0,
        "file": "",
    },
    "geoip": {
        # Show "[City, Country]" next to every banned / refused address, looked
        # up offline in the free DB-IP City Lite database (downloaded monthly).
        "enabled": False,
        "url": "https://download.db-ip.com/free/dbip-city-lite-{year}-{month:02d}.mmdb.gz",
        "update_days": 30,
        "file": "",
    },
    "behavior": {
        "enabled": True,
        # Ban when uploaded-to-peer exceeds what its progress explains by more
        # than max(slack_ratio * torrent size, slack_pieces * piece size, min_slack_mib).
        "slack_ratio": 0.10,
        "slack_pieces": 20,
        "min_slack_mib": 16,
    },
    "relaxed": {
        # Watch peers of these clients (signature labels, see CLIENT_SIGNATURES /
        # PEER_ID_SIGNATURES) instead of banning them on sight, and ban only
        # those that misbehave once grace_minutes have passed.
        "enabled": False,
        "clients": ["Xunlei"],
        "grace_minutes": 10.0,
        # While they hold pieces we need: ban if, after we have sent them at
        # least min_upload_mib, they have sent us less than min_ratio of it.
        "min_upload_mib": 32,
        "min_ratio": 0.05,
    },
}


def load_config(path: Path | None) -> dict:
    cfg = {section: dict(values) for section, values in DEFAULTS.items()}
    if path is not None:
        with open(path, "rb") as f:
            user = tomllib.load(f)
        for section, values in user.items():
            if section not in cfg or not isinstance(values, dict):
                raise SystemExit(f"{path}: unknown section [{section}]")
            for key, value in values.items():
                if key not in cfg[section]:
                    raise SystemExit(f"{path}: unknown option {section}.{key}")
                cfg[section][key] = value
    env = os.environ
    qb = cfg["qbittorrent"]
    qb["url"] = env.get("QBT_URL", qb["url"]).rstrip("/")
    qb["username"] = env.get("QBT_USERNAME", qb["username"])
    qb["password"] = env.get("QBT_PASSWORD", qb["password"])
    return cfg


class ApiError(Exception):
    pass


class QBittorrent:
    def __init__(self, url: str, username: str, password: str):
        self.url = url
        self.username = username
        self.password = password
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar())
        )

    def _request(self, endpoint: str, params: dict | None = None, post: bool = False) -> bytes:
        url = f"{self.url}/api/v2/{endpoint}"
        data = None
        if params:
            encoded = urllib.parse.urlencode(params)
            if post:
                data = encoded.encode()
            else:
                url += "?" + encoded
        elif post:
            data = b""
        req = urllib.request.Request(url, data=data, headers={"Referer": self.url})
        with self.opener.open(req, timeout=15) as resp:
            return resp.read()

    def login(self) -> None:
        try:
            body = self._request(
                "auth/login", {"username": self.username, "password": self.password}, post=True
            )
        except urllib.error.HTTPError as e:
            raise ApiError(f"login failed (HTTP {e.code}) - check username/password") from e
        if body.strip() == b"Fails.":
            raise ApiError("login failed - check username/password")

    def call(self, endpoint: str, params: dict | None = None, post: bool = False) -> bytes:
        try:
            return self._request(endpoint, params, post)
        except urllib.error.HTTPError as e:
            if e.code not in (401, 403):
                raise
        self.login()  # session missing or expired
        return self._request(endpoint, params, post)

    def get_json(self, endpoint: str, params: dict | None = None):
        return json.loads(self.call(endpoint, params))

    def version(self) -> str:
        version = self.call("app/version").decode(errors="replace").strip()
        if not re.match(r"v?\d+\.\d+", version):
            raise ApiError(f"{self.url} does not look like a qBittorrent WebUI")
        return version

    def torrents(self) -> list[dict]:
        return self.get_json("torrents/info")

    def peers(self, torrent_hash: str) -> dict:
        return self.get_json("sync/torrentPeers", {"hash": torrent_hash, "rid": 0}).get("peers", {})

    def piece_size(self, torrent_hash: str) -> int:
        return int(self.get_json("torrents/properties", {"hash": torrent_hash}).get("piece_size", 0))

    def peer_log(self, after_id: int) -> list[dict]:
        """qBittorrent's log of refused peers (its "Blocked IPs" tab)."""
        return self.get_json("log/peers", {"last_known_id": after_id})

    def ban(self, endpoints: list[str]) -> None:
        self.call("transfer/banPeers", {"peers": "|".join(endpoints)}, post=True)

    def preferences(self) -> dict:
        return self.get_json("app/preferences")

    def set_preferences(self, prefs: dict) -> None:
        self.call("app/setPreferences", {"json": json.dumps(prefs)}, post=True)

    def banned_ips(self) -> list[str]:
        raw = self.preferences().get("banned_IPs", "")
        return [line.strip() for line in raw.splitlines() if line.strip()]

    def set_banned_ips(self, ips: list[str]) -> None:
        self.set_preferences({"banned_IPs": "\n".join(ips)})


class ClientMatcher:
    def __init__(self, rules: dict):
        patterns = list(rules["client_patterns"]) + list(rules["extra_client_patterns"])
        self.patterns = [
            (re.compile(p, re.IGNORECASE), CLIENT_SIGNATURES.get(p, "blocked client")) for p in patterns
        ]
        self.prefixes = tuple(rules["peer_id_prefixes"]) + tuple(rules["extra_peer_id_prefixes"])
        self.blocked_nets = [ipaddress.ip_network(n, strict=False) for n in rules["block_ips"]]
        self.blocked_countries = {c.lower() for c in rules["block_countries"]}

    def prefix_label(self, text: str) -> str:
        prefix = next(p for p in self.prefixes if text.startswith(p))
        return PEER_ID_SIGNATURES.get(prefix, "blocked client")

    def match(self, peer: dict) -> tuple[str, str | None] | None:
        """Return (reason, client label) if this peer is blocked, else None.

        The label is the signature's name (e.g. "Xunlei") for client matches,
        and None for IP-range / country matches.
        """
        peer_id = peer.get("peer_id_client") or ""
        if self.prefixes and peer_id.startswith(self.prefixes):
            label = self.prefix_label(peer_id)
            return f"{label}, peer id {peer_id!r}", label
        client = peer.get("client") or ""
        # Clients qBittorrent cannot name are shown by their raw peer id.
        if self.prefixes and client.startswith(self.prefixes):
            label = self.prefix_label(client)
            return f"{label}, client {client!r}", label
        if client:
            for pattern, label in self.patterns:
                if pattern.search(client):
                    return f"{label}, client {client!r}", label
        country = (peer.get("country_code") or "").lower()
        if country and country in self.blocked_countries:
            return f"blocked country {country.upper()}", None
        addr = canonical_ip(peer.get("ip") or "")
        if addr is not None:
            for net in self.blocked_nets:
                if net.version == addr.version and addr in net:
                    return f"blocked range {net}", None
        return None


@dataclass
class UploadRecord:
    """What we have uploaded to one IP on one torrent, across reconnects."""

    banked: int = 0  # bytes from connections that have since closed
    conns: dict[int, int] = field(default_factory=dict)  # port -> uploaded bytes
    max_conns: int = 1
    last_seen: float = 0.0

    def update(self, current: dict[int, int], now: float) -> int:
        for port, old in self.conns.items():
            # A vanished connection, or a counter that went backwards (port reuse).
            if port not in current or current[port] < old:
                self.banked += old
        self.conns = current
        self.max_conns = max(self.max_conns, len(current))
        self.last_seen = now
        return self.banked + sum(current.values())


class ProgressCheatDetector:
    """Flags peers that take far more data than their reported progress shows.

    An honest peer's progress is at least (bytes received from us) / (torrent
    size). Leech clients that hide or reset their progress to keep being served
    break that invariant no matter what client name they claim.
    """

    FORGET_AFTER = 6 * 3600

    def __init__(self, cfg: dict):
        self.cfg = cfg
        self.records: dict[tuple[str, str], UploadRecord] = {}

    def check(self, torrent: dict, piece_size: int, ip: str, conns: list[dict], now: float) -> str | None:
        size = torrent.get("total_size") or torrent.get("size") or 0
        if size <= 0:
            return None
        record = self.records.setdefault((torrent["hash"], ip), UploadRecord())
        uploaded = record.update({int(p["port"]): int(p.get("uploaded") or 0) for p in conns}, now)
        progress = max(float(p.get("progress") or 0) for p in conns)
        # Several peers may share one IP (NAT); each is entitled to its own copy.
        explained = size * progress * record.max_conns
        slack = max(
            self.cfg["slack_ratio"] * size,
            self.cfg["slack_pieces"] * piece_size,
            self.cfg["min_slack_mib"] * MIB,
        )
        if uploaded - explained > slack:
            return (
                f"progress cheat: sent {uploaded / MIB:.1f} MiB of a {size / MIB:.1f} MiB "
                f"torrent but peer reports {progress:.1%}"
            )
        return None

    def forget(self, torrent_hash: str, ip: str) -> None:
        self.records.pop((torrent_hash, ip), None)

    def prune(self, now: float) -> None:
        stale = [k for k, r in self.records.items() if now - r.last_seen > self.FORGET_AFTER]
        for key in stale:
            del self.records[key]


@dataclass
class WatchRecord:
    first_seen: float
    sent: UploadRecord = field(default_factory=UploadRecord)  # us -> peer
    received: UploadRecord = field(default_factory=UploadRecord)  # peer -> us
    wanted: bool = False  # the peer has had pieces we were interested in


class LeechWatcher:
    """Relaxed mode: judges suspect clients by what they do, not what they are.

    A watched peer is left alone for a grace period. After that it is banned
    if it keeps taking data from us while sending back (almost) nothing,
    although it holds pieces we want. Seeding torrents cannot be judged this
    way (nobody can upload to a seed), so there only the progress-cheat check
    applies.
    """

    FORGET_AFTER = 6 * 3600

    def __init__(self, cfg: dict):
        self.cfg = cfg
        self.clients = {c.lower() for c in cfg["clients"]}
        self.records: dict[tuple[str, str], WatchRecord] = {}

    def watches(self, label: str | None) -> bool:
        return label is not None and label.lower() in self.clients

    def in_grace(self, torrent_hash: str, ip: str, now: float) -> bool:
        record = self.records.get((torrent_hash, ip))
        return record is None or now - record.first_seen < self.cfg["grace_minutes"] * 60

    def check(self, torrent: dict, ip: str, conns: list[dict], why: str, now: float) -> str | None:
        key = (torrent["hash"], ip)
        record = self.records.get(key)
        if record is None:
            record = self.records[key] = WatchRecord(first_seen=now)
            log.debug("watching %s (%s) on %r", ip, why, torrent.get("name", "?"))
        sent = record.sent.update({int(p["port"]): int(p.get("uploaded") or 0) for p in conns}, now)
        received = record.received.update({int(p["port"]): int(p.get("downloaded") or 0) for p in conns}, now)
        # qBittorrent flags: "D" = downloading from peer, "d" = we want its
        # pieces but it is choking us. Either way it has something we need.
        if any({"D", "d"} & set((p.get("flags") or "").split()) for p in conns):
            record.wanted = True
        if self.in_grace(*key, now) or not record.wanted:
            return None
        if sent >= self.cfg["min_upload_mib"] * MIB and received < self.cfg["min_ratio"] * sent:
            return (
                f"refuses to upload: sent it {sent / MIB:.1f} MiB, "
                f"got {received / MIB:.1f} MiB back while it held pieces we need"
            )
        return None

    def forget(self, torrent_hash: str, ip: str) -> None:
        self.records.pop((torrent_hash, ip), None)

    def prune(self, now: float) -> None:
        stale = [k for k, r in self.records.items() if now - r.sent.last_seen > self.FORGET_AFTER]
        for key in stale:
            del self.records[key]


class BanLedger:
    """Remembers which bans are ours and when they expire, across restarts."""

    def __init__(self, path: Path):
        self.path = path
        self.expiry: dict[str, float] = {}
        self.reasons: dict[str, str] = {}
        self.torrents: dict[str, str] = {}  # ip -> name of the torrent it was banned on
        try:
            for ip, value in json.loads(path.read_text()).items():
                # Older files stored just the expiry time, or [expiry, reason].
                ts, reason, torrent = (value + ["", ""])[:3] if isinstance(value, list) else (value, "", "")
                self.expiry[ip] = float(ts)
                if reason:
                    self.reasons[ip] = str(reason)
                if torrent:
                    self.torrents[ip] = str(torrent)
        except FileNotFoundError:
            pass
        except (ValueError, OSError) as e:
            log.warning("ignoring unreadable state file %s: %s", path, e)

    def add(self, ip: str, expires: float, reason: str, torrent: str = "") -> None:
        self.expiry[ip] = expires
        self.reasons[ip] = reason
        self.torrents[ip] = torrent

    def pop_expired(self, now: float) -> list[str]:
        expired = [ip for ip, ts in self.expiry.items() if ts <= now]
        for ip in expired:
            del self.expiry[ip]
            self.reasons.pop(ip, None)
            self.torrents.pop(ip, None)
        return expired

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        entries = {
            ip: [ts, self.reasons.get(ip, ""), self.torrents.get(ip, "")] for ip, ts in self.expiry.items()
        }
        tmp.write_text(json.dumps(entries))
        tmp.replace(self.path)


def state_dir() -> Path:
    base = os.environ.get("XDG_STATE_HOME") or os.path.expanduser("~/.local/state")
    return Path(base) / "fuckxunlei"


def default_state_file() -> Path:
    return state_dir() / "bans.json"


P2P_LINE = re.compile(r"^(.*):\s*(\d+\.\d+\.\d+\.\d+)\s*-\s*(\d+\.\d+\.\d+\.\d+)\s*$")


def parse_blocklist(text: str) -> list[tuple[int, int, str]]:
    """IPv4 ranges from a P2P-format or CIDR list, as (first, last, owner name)."""
    ranges = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            if m := P2P_LINE.match(line):
                name = m[1].strip() or "blocklist"
                first, last = int(ipaddress.IPv4Address(m[2])), int(ipaddress.IPv4Address(m[3]))
            else:
                name = "blocklist"
                net = ipaddress.IPv4Network(line.split()[0], strict=False)
                first, last = int(net.network_address), int(net.broadcast_address)
        except ValueError:
            continue
        if first <= last:
            ranges.append((first, last, name))
    return ranges


class MMDB:
    """Minimal reader for MaxMind DB (.mmdb) files."""

    MARKER = b"\xab\xcd\xefMaxMind.com"

    def __init__(self, path: Path):
        with open(path, "rb") as f:
            self.buf = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
        at = self.buf.rfind(self.MARKER)
        if at < 0:
            raise ValueError(f"{path} is not a MaxMind DB file")
        self.data_start = at + len(self.MARKER)
        meta, _ = self._decode(self.data_start)
        self.node_count = meta["node_count"]
        self.record_size = meta["record_size"]
        self.ip_version = meta["ip_version"]
        if self.record_size not in (24, 28, 32):
            raise ValueError(f"{path}: unsupported record size {self.record_size}")
        self.tree_size = self.node_count * self.record_size // 4
        self.data_start = self.tree_size + 16
        # In an IPv6 tree, IPv4 addresses live under 96 zero bits.
        node = 0
        if self.ip_version == 6:
            for _ in range(96):
                if node >= self.node_count:
                    break
                node = self._record(node, 0)
        self.ipv4_start = node

    def _record(self, node: int, bit: int) -> int:
        buf, size = self.buf, self.record_size
        at = node * size // 4
        if size == 24:
            at += 3 * bit
            return int.from_bytes(buf[at:at + 3], "big")
        if size == 28:
            middle = buf[at + 3]
            if bit == 0:
                return ((middle >> 4) << 24) | int.from_bytes(buf[at:at + 3], "big")
            return ((middle & 0x0F) << 24) | int.from_bytes(buf[at + 4:at + 7], "big")
        at += 4 * bit
        return int.from_bytes(buf[at:at + 4], "big")

    def _decode(self, at: int):
        """Decode the data field at this offset -> (value, offset after it)."""
        buf = self.buf
        ctrl = buf[at]
        at += 1
        kind = ctrl >> 5
        if kind == 1:  # pointer
            width = (ctrl >> 3) & 3
            raw = int.from_bytes(buf[at:at + width + 1], "big")
            at += width + 1
            if width < 3:
                raw = (((ctrl & 7) << (8 * (width + 1))) | raw) + (0, 2048, 526336)[width]
            return self._decode(self.data_start + raw)[0], at
        if kind == 0:  # extended type
            kind = 7 + buf[at]
            at += 1
        size = ctrl & 0x1F
        if size == 29:
            size = 29 + buf[at]
            at += 1
        elif size == 30:
            size = 285 + int.from_bytes(buf[at:at + 2], "big")
            at += 2
        elif size == 31:
            size = 65821 + int.from_bytes(buf[at:at + 3], "big")
            at += 3
        if kind == 7:  # map
            result = {}
            for _ in range(size):
                key, at = self._decode(at)
                result[key], at = self._decode(at)
            return result, at
        if kind == 11:  # array
            items = []
            for _ in range(size):
                item, at = self._decode(at)
                items.append(item)
            return items, at
        if kind == 14:
            return bool(size), at
        raw = buf[at:at + size]
        at += size
        if kind == 2:
            return raw.decode("utf-8", errors="replace"), at
        if kind == 3:
            return struct.unpack(">d", raw)[0], at
        if kind == 15:
            return struct.unpack(">f", raw)[0], at
        if kind == 4:
            return raw, at
        if kind in (5, 6, 9, 10):
            return int.from_bytes(raw, "big"), at
        if kind == 8:
            return int.from_bytes(raw, "big", signed=True), at
        raise ValueError(f"unknown MaxMind DB field type {kind}")

    def lookup(self, addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> dict | None:
        if addr.version == 4:
            node, bits = self.ipv4_start, 32
        elif self.ip_version == 6:
            node, bits = 0, 128
        else:
            return None
        value = int(addr)
        for shift in range(bits - 1, -1, -1):
            if node >= self.node_count:
                break
            node = self._record(node, (value >> shift) & 1)
        if node <= self.node_count:
            return None
        record, _ = self._decode(node - self.node_count + self.tree_size)
        return record if isinstance(record, dict) else None


class GeoIP:
    """Offline IP -> "City, Country" lookups from a city-level .mmdb database."""

    RETRY_AFTER = 3600

    def __init__(self, cfg: dict):
        self.url = cfg["url"]
        self.max_age = cfg["update_days"] * 86400
        self.path = Path(cfg["file"] or state_dir() / "geoip-city.mmdb").expanduser()
        self.next_try = 0.0
        self.db: MMDB | None = None
        self.cache: dict[str, str] = {}

    def download(self) -> None:
        today = time.gmtime()
        # The current month's file can lag a few days; fall back to last month's.
        months = [(today.tm_year, today.tm_mon)]
        months.append((today.tm_year, today.tm_mon - 1) if today.tm_mon > 1 else (today.tm_year - 1, 12))
        error: Exception | None = None
        for year, month in months:
            url = self.url.format(year=year, month=month)
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_suffix(".tmp")
            try:
                req = urllib.request.Request(url, headers={"User-Agent": "fuckxunlei"})
                with urllib.request.urlopen(req, timeout=120) as resp, open(tmp, "wb") as out:
                    source = gzip.GzipFile(fileobj=resp) if url.endswith(".gz") else resp
                    shutil.copyfileobj(source, out)
                MMDB(tmp)  # refuse to install something unreadable
                tmp.replace(self.path)
                return
            except (OSError, ValueError, KeyError, EOFError) as e:
                error = e
                tmp.unlink(missing_ok=True)
        raise OSError(f"could not download location database: {error}")

    def refresh(self) -> None:
        now = time.time()
        try:
            stale = now - self.path.stat().st_mtime > self.max_age
        except FileNotFoundError:
            stale = True
        if stale and self.url and now >= self.next_try:
            self.next_try = now + self.RETRY_AFTER
            log.info("downloading location database (about 60 MB, once a month)...")
            try:
                self.download()
            except OSError as e:
                log.warning("%s - will retry in an hour", e)
            else:
                log.info("location database saved to %s", self.path)
                self.db = None
        if self.db is None and self.path.exists():
            try:
                self.db = MMDB(self.path)
                self.cache.clear()
            except (OSError, ValueError, KeyError) as e:
                log.warning("cannot read location database %s: %s", self.path, e)

    def where(self, ip: str) -> str:
        """' [City, Country]' for log lines, or '' when unknown."""
        if self.db is None:
            return ""
        if ip not in self.cache:
            if len(self.cache) > 50000:
                self.cache.clear()
            self.cache[ip] = self._locate(ip)
        return self.cache[ip]

    def _locate(self, ip: str) -> str:
        addr = canonical_ip(ip)
        try:
            record = self.db.lookup(addr) if addr is not None else None
        except (ValueError, IndexError, RecursionError):
            record = None
        if not record:
            return ""

        def english(key: str) -> str:
            names = (record.get(key) or {}).get("names") or {}
            return names.get("en") or ""

        parts = [part for part in (english("city"), english("country")) if part]
        return f" [{', '.join(parts)}]" if parts else ""


class IpBlocklist:
    """Downloads IP blocklists and keeps them loaded in qBittorrent's IP filter.

    qBittorrent enforces the filter itself, so listed addresses are refused
    before they connect. The file must be readable by qBittorrent, i.e. this
    tool has to run on the same machine.
    """

    RETRY_AFTER = 3600

    def __init__(self, cfg: dict):
        self.urls = list(cfg["urls"])
        self.max_age = cfg["update_hours"] * 3600
        self.path = Path(cfg["file"] or state_dir() / "blocklist.p2p").expanduser()
        self.next_try = 0.0
        self.applied = False
        self.index: list[tuple[int, int, str]] = []
        self.index_mtime = 0.0

    def fetch(self, url: str) -> str:
        req = urllib.request.Request(url, headers={"User-Agent": "fuckxunlei"})
        with urllib.request.urlopen(req, timeout=120) as resp:
            data = resp.read()
        if data[:2] == b"\x1f\x8b":
            data = gzip.decompress(data)
        return data.decode("utf-8", errors="replace")

    def download(self) -> int:
        ranges = []
        for url in self.urls:
            found = parse_blocklist(self.fetch(url))
            if not found:
                raise ValueError(f"no IP ranges found in {url}")
            ranges += found
        unique = sorted({(first, last): name for first, last, name in ranges}.items())
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        with open(tmp, "w", encoding="utf-8") as f:
            for (first, last), name in unique:
                f.write(f"{name}:{ipaddress.IPv4Address(first)}-{ipaddress.IPv4Address(last)}\n")
        tmp.replace(self.path)
        return len(unique)

    def lookup(self, ip: str) -> str | None:
        """Name of the blocklist entry covering this address, if any."""
        addr = canonical_ip(ip)
        if addr is None or addr.version != 4:
            return None
        try:
            mtime = self.path.stat().st_mtime
        except OSError:
            return None
        if mtime != self.index_mtime:
            self.index = sorted(parse_blocklist(self.path.read_text(encoding="utf-8", errors="replace")))
            self.index_mtime = mtime
        value = int(addr)
        at = bisect.bisect_right(self.index, (value, 2**32, ""))
        # Ranges can overlap, so the match is not always the nearest one below.
        for first, last, name in reversed(self.index[max(0, at - 64):at]):
            if first <= value <= last:
                return name
        return None

    def refresh(self, qb: QBittorrent, dry_run: bool) -> None:
        now = time.time()
        try:
            stale = now - self.path.stat().st_mtime > self.max_age
        except FileNotFoundError:
            stale = True
        updated = False
        if stale and self.urls and now >= self.next_try:
            self.next_try = now + self.RETRY_AFTER
            try:
                count = self.download()
            except (OSError, ValueError) as e:
                log.warning("blocklist update failed, will retry in an hour: %s", e)
            else:
                updated = True
                log.info("blocklist updated: %d IP ranges in %s", count, self.path)
        if not self.path.exists() or (self.applied and not updated):
            return
        if dry_run:
            if not self.applied:
                log.info("[dry run] would load %s into qBittorrent's IP filter", self.path)
            self.applied = True
            return
        prefs = qb.preferences()
        current = prefs.get("ip_filter_path") or ""
        loaded = prefs.get("ip_filter_enabled") and current == str(self.path)
        if loaded and not updated:
            self.applied = True
            return
        if current and current != str(self.path):
            log.warning("replacing qBittorrent's existing IP filter file %s", current)
        if loaded:
            qb.set_preferences({"ip_filter_enabled": False})  # force a re-read of the file
        qb.set_preferences({"ip_filter_enabled": True, "ip_filter_path": str(self.path)})
        self.applied = True
        log.info("qBittorrent IP filter now uses %s", self.path)


def parse_duration(text: str) -> float:
    """"90s", "30m", "2h", "1d" (a bare number is minutes) -> seconds; "0" = forever."""
    m = re.fullmatch(r"\s*(\d+(?:\.\d+)?)\s*([smhd]?)\s*", text.lower())
    if not m:
        raise argparse.ArgumentTypeError(f"bad duration {text!r}, use e.g. 30m, 2h, 1d or 0 (until resumed)")
    seconds = float(m[1]) * {"s": 1, "m": 60, "": 60, "h": 3600, "d": 86400}[m[2]]
    return seconds if seconds > 0 else math.inf


def describe_until(until: float) -> str:
    if math.isinf(until):
        return "until --resume-blocks"
    return "until " + time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(until))


def canonical_ip(ip: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        addr = ipaddress.ip_address(ip.split("%")[0])
    except ValueError:
        return None
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        return addr.ipv4_mapped
    return addr


class Blocker:
    def __init__(self, cfg: dict):
        self.cfg = cfg["blocker"]
        qb = cfg["qbittorrent"]
        self.qb = QBittorrent(qb["url"], qb["username"], qb["password"])
        self.matcher = ClientMatcher(cfg["rules"])
        self.watcher = LeechWatcher(cfg["relaxed"]) if cfg["relaxed"]["enabled"] else None
        # Relaxed mode needs the progress check for watched peers even when it
        # is switched off for everyone else.
        self.check_all = cfg["behavior"]["enabled"]
        self.detector = (
            ProgressCheatDetector(cfg["behavior"]) if self.check_all or self.watcher is not None else None
        )
        self.ledger = BanLedger(Path(self.cfg["state_file"] or default_state_file()).expanduser())
        self.ignored = [ipaddress.ip_network(n, strict=False) for n in self.cfg["ignore_ips"]]
        self.subnet = cfg["subnet"]
        self.blocklist = IpBlocklist(cfg["blocklist"]) if cfg["blocklist"]["enabled"] else None
        self.geo = GeoIP(cfg["geoip"]) if cfg["geoip"]["enabled"] else None
        # Where our blocklist lives even when [blocklist] is off, so a pause
        # can still recognise (and switch off) a filter we loaded earlier.
        self.blocklist_path = (self.blocklist or IpBlocklist(cfg["blocklist"])).path
        self.pause_path = self.ledger.path.with_name("paused.json")
        self.paused = False
        self.last_log_id: int | None = None
        self.refused_seen: set[str] = set()
        self.piece_sizes: dict[str, int] = {}
        self.reported: set[str] = set()  # dry-run: IPs already logged

    def is_exempt(self, ip: str) -> bool:
        addr = canonical_ip(ip)
        if addr is None:
            return True  # I2P and other non-IP peers cannot be IP-banned
        if self.cfg["ignore_lan"] and (addr.is_private or addr.is_loopback or addr.is_link_local):
            return True
        return any(addr in net for net in self.ignored if net.version == addr.version)

    def piece_size(self, torrent_hash: str) -> int:
        if torrent_hash not in self.piece_sizes:
            self.piece_sizes[torrent_hash] = self.qb.piece_size(torrent_hash)
        return self.piece_sizes[torrent_hash]

    def where(self, ip: str) -> str:
        return self.geo.where(ip) if self.geo is not None else ""

    def crowded_subnets(self, by_ip: dict[str, list[dict]]) -> dict[str, str]:
        """IPs of leechers that arrive in a pack from one subnet -> reason."""
        groups: dict[ipaddress.IPv4Network | ipaddress.IPv6Network, list[str]] = {}
        for ip, conns in by_ip.items():
            addr = canonical_ip(ip)
            if addr is None or all(float(p.get("progress") or 0) >= 1 for p in conns):
                continue  # seeds take nothing from us
            prefix = self.subnet["ipv4_prefix" if addr.version == 4 else "ipv6_prefix"]
            groups.setdefault(ipaddress.ip_network((addr, prefix), strict=False), []).append(ip)
        return {
            ip: f"{len(ips)} leechers from {net}"
            for net, ips in groups.items()
            if len(ips) > self.subnet["max_peers"]
            for ip in ips
        }

    def scan(self) -> int:
        now = time.time()
        torrents = self.qb.torrents()
        to_ban: dict[str, tuple[str, str, str]] = {}  # ip -> (endpoint, torrent name, reason)

        for torrent in torrents:
            # Peers downloading from us are leechers; nothing to protect otherwise.
            if torrent.get("num_leechs", 0) <= 0:
                continue
            by_ip: dict[str, list[dict]] = {}
            for peer in self.qb.peers(torrent["hash"]).values():
                ip = peer.get("ip")
                if ip and peer.get("port") is not None and not self.is_exempt(ip):
                    by_ip.setdefault(ip, []).append(peer)

            crowded = self.crowded_subnets(by_ip) if self.subnet["enabled"] else {}
            for ip, conns in by_ip.items():
                if ip in to_ban:
                    continue
                reason, watched = None, None
                match = next(filter(None, map(self.matcher.match, conns)), None)
                if match is not None:
                    reason, label = match
                    if self.watcher is not None and self.watcher.watches(label):
                        reason, watched = None, reason
                reason = reason or crowded.get(ip)
                if reason is None and watched:
                    reason = self.watcher.check(torrent, ip, conns, watched, now)
                    if reason is None:
                        # Always fed, so uploads during the grace period count,
                        # but only held against the peer once it is over.
                        cheat = self.detector.check(
                            torrent, self.piece_size(torrent["hash"]), ip, conns, now
                        )
                        if cheat and not self.watcher.in_grace(torrent["hash"], ip, now):
                            reason = cheat
                    if reason:
                        reason = f"{watched}, {reason}"
                elif reason is None and self.check_all:
                    reason = self.detector.check(
                        torrent, self.piece_size(torrent["hash"]), ip, conns, now
                    )
                if reason:
                    if self.detector is not None:
                        self.detector.forget(torrent["hash"], ip)
                    if self.watcher is not None:
                        self.watcher.forget(torrent["hash"], ip)
                    host = f"[{ip}]" if ":" in ip else ip
                    to_ban[ip] = (f"{host}:{conns[0]['port']}", torrent.get("name", "?"), reason)

        if self.detector is not None:
            self.detector.prune(now)
        if self.watcher is not None:
            self.watcher.prune(now)
        live = {t["hash"] for t in torrents}
        self.piece_sizes = {h: s for h, s in self.piece_sizes.items() if h in live}

        if self.cfg["dry_run"]:
            for ip, (_, name, reason) in to_ban.items():
                if ip not in self.reported:
                    self.reported.add(ip)
                    log.info("[dry run] would ban %s%s - %s - on %r", ip, self.where(ip), reason, name)
            return len(to_ban)

        if to_ban:
            self.qb.ban([endpoint for endpoint, _, _ in to_ban.values()])
            hours = self.cfg["ban_hours"]
            # Permanent bans are recorded too, so --pause-blocks can lift them.
            expires = now + hours * 3600 if hours > 0 else math.inf
            for ip, (_, name, reason) in to_ban.items():
                log.info("banned %s%s - %s - on %r", ip, self.where(ip), reason, name)
                self.ledger.add(ip, expires, reason, name)
            self.ledger.save()
        return len(to_ban)

    def paused_until(self) -> float | None:
        """End of the current pause (math.inf = until resumed), or None."""
        try:
            return float(json.loads(self.pause_path.read_text())["until"])
        except FileNotFoundError:
            return None
        except (ValueError, KeyError, TypeError, OSError) as e:
            log.warning("ignoring unreadable pause file %s: %s", self.pause_path, e)
            return None

    def pause(self, until: float) -> None:
        """Lift this tool's bans and unload its IP blocklist until `until`."""
        if not self.cfg["dry_run"]:  # the file would pause a running instance for real
            self.pause_path.parent.mkdir(parents=True, exist_ok=True)
            self.pause_path.write_text(json.dumps({"until": until}))
        self.lift_blocks()

    def lift_blocks(self) -> None:
        self.paused = True
        dry = "[dry run] would have " if self.cfg["dry_run"] else ""
        ours = {canonical_ip(ip) for ip in self.ledger.expiry}
        current = self.qb.banned_ips()
        kept = [ip for ip in current if canonical_ip(ip) not in ours]
        if len(kept) != len(current) and not self.cfg["dry_run"]:
            self.qb.set_banned_ips(kept)
        log.info("%slifted %d ban(s); they come back when blocking resumes", dry, len(current) - len(kept))
        prefs = self.qb.preferences()
        if prefs.get("ip_filter_enabled") and prefs.get("ip_filter_path") == str(self.blocklist_path):
            if not self.cfg["dry_run"]:
                self.qb.set_preferences({"ip_filter_enabled": False})
            log.info("%sswitched off the IP blocklist", dry)
        if self.blocklist is not None:
            self.blocklist.applied = False  # reload it on resume

    def resume(self) -> None:
        """End a pause: put back unexpired bans and reload the IP blocklist."""
        self.pause_path.unlink(missing_ok=True)
        self.paused = False
        dry = "[dry run] would have " if self.cfg["dry_run"] else ""
        now = time.time()
        current = self.qb.banned_ips()
        have = {canonical_ip(ip) for ip in current}
        missing = [ip for ip, ts in self.ledger.expiry.items() if ts > now and canonical_ip(ip) not in have]
        if missing and not self.cfg["dry_run"]:
            self.qb.set_banned_ips(current + missing)
        log.info("%sresumed blocking: restored %d ban(s)", dry, len(missing))
        if self.blocklist is not None:
            self.blocklist.refresh(self.qb, self.cfg["dry_run"])

    def check_pause(self) -> bool:
        """Apply pause / resume changes made by --pause-blocks. True while paused."""
        until = self.paused_until()
        if until is not None and time.time() >= until:
            log.info("pause expired")
            self.resume()
        elif until is not None and not self.paused:
            log.info("blocking paused %s", describe_until(until))
            self.lift_blocks()
        elif until is None and self.paused:
            self.resume()
        return self.paused

    def report_refused(self) -> None:
        """Log each address qBittorrent has turned away since the last call."""
        first_call = self.last_log_id is None
        entries = self.qb.peer_log(-1 if first_call else self.last_log_id)
        if entries:
            self.last_log_id = max(e["id"] for e in entries)
        if first_call:
            self.last_log_id = self.last_log_id if self.last_log_id is not None else -1
            return  # skip history from before we started
        if len(self.refused_seen) > 20000:
            self.refused_seen.clear()
        for entry in entries:
            ip = entry.get("ip") or ""
            if not entry.get("blocked") or ip in self.refused_seen:
                continue
            self.refused_seen.add(ip)
            owner = self.blocklist.lookup(ip) if self.blocklist is not None else None
            who = ip + self.where(ip)
            if owner:
                log.info("refused %s - on blocklist: %s", who, owner)
            elif ip in self.ledger.expiry:
                # qBittorrent does not say which torrent a refused connection was
                # for; what we do know is the torrent this peer was banned on.
                why = self.ledger.reasons.get(ip)
                torrent = self.ledger.torrents.get(ip)
                log.info(
                    "refused %s - banned earlier%s, tried to reconnect%s",
                    who, f" ({why})" if why else "", f" - banned on {torrent!r}" if torrent else "",
                )
            else:
                log.info("refused %s - %s", who, entry.get("reason") or "blocked by qBittorrent")

    def expire_bans(self) -> None:
        if self.cfg["dry_run"]:
            return
        expired = self.ledger.pop_expired(time.time())
        if not expired:
            return
        # Only lift bans this tool placed; anything the user banned by hand stays.
        gone = {canonical_ip(ip) for ip in expired}
        current = self.qb.banned_ips()
        kept = [ip for ip in current if canonical_ip(ip) not in gone]
        if len(kept) != len(current):
            self.qb.set_banned_ips(kept)
        self.ledger.save()
        log.info("unbanned %d expired IP(s)", len(expired))

    def run(self, once: bool) -> None:
        connected = False
        last_expiry = 0.0
        while True:
            try:
                if not connected:
                    log.info("connected to qBittorrent %s at %s", self.qb.version(), self.qb.url)
                    connected = True
                paused = self.check_pause()
                if time.monotonic() - last_expiry >= 60:
                    last_expiry = time.monotonic()
                    if self.geo is not None:
                        self.geo.refresh()
                    self.expire_bans()
                    if self.blocklist is not None and not paused:
                        self.blocklist.refresh(self.qb, self.cfg["dry_run"])
                if not paused:
                    self.scan()
                if self.cfg["show_refused"]:
                    self.report_refused()
            except (ApiError, OSError, ValueError) as e:
                # qBittorrent not running, WebUI off, bad credentials... keep retrying.
                log.warning("qBittorrent API unavailable: %s", e)
                connected = False
                if once:
                    raise SystemExit(1) from e
            if once:
                return
            time.sleep(self.cfg["interval"] if connected else max(self.cfg["interval"], 30))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("-c", "--config", type=Path, help="path to config.toml")
    parser.add_argument("--dry-run", action="store_true", help="log what would be banned, ban nothing")
    parser.add_argument("--once", action="store_true", help="scan once and exit")
    parser.add_argument(
        "--relaxed",
        action="store_true",
        help="watch Xunlei peers instead of banning on sight; ban only those that leech (see [relaxed])",
    )
    pause = parser.add_mutually_exclusive_group()
    pause.add_argument(
        "--pause-blocks",
        metavar="DURATION",
        nargs="?",
        const="1h",
        type=parse_duration,
        help="lift this tool's bans and IP blocklist and stop banning for DURATION "
        "(e.g. 30m, 2h, 1d; default 1h; 0 = until --resume-blocks), then exit. "
        "A running instance notices and restores everything when the pause ends",
    )
    pause.add_argument(
        "--resume-blocks", action="store_true", help="end a pause now: restore bans and blocklist, then exit"
    )
    parser.add_argument("-v", "--verbose", action="store_true")
    args = parser.parse_args()

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    config_path = args.config
    if config_path is None:
        base = os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser("~/.config")
        default = Path(base) / "fuckxunlei" / "config.toml"
        config_path = default if default.exists() else None
    cfg = load_config(config_path)
    if args.dry_run:
        cfg["blocker"]["dry_run"] = True
    if args.relaxed:
        cfg["relaxed"]["enabled"] = True

    if args.pause_blocks is not None or args.resume_blocks:
        blocker = Blocker(cfg)
        try:
            if args.resume_blocks:
                if blocker.paused_until() is None:
                    log.info("blocking is not paused; making sure all bans are in place")
                blocker.resume()
            else:
                until = time.time() + args.pause_blocks
                blocker.pause(until)
                log.info("blocking paused %s", describe_until(until))
        except (ApiError, OSError, ValueError) as e:
            raise SystemExit(f"qBittorrent API unavailable: {e}") from e
        return

    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    try:
        Blocker(cfg).run(once=args.once)
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
