# FuckXunlei

Bans Xunlei (Thunder) and other leech-only clients from qBittorrent.

qBittorrent has no plugin API for peer filtering (its plugins are search-only),
so this is a small companion daemon that drives the WebUI API. Single file,
Python 3.11+, no dependencies.

## What gets banned

1. **Known leech clients**, by client name or peer-id prefix: Xunlei/Thunder,
   Xfplay, QQDownload, Baidu Netdisk, dandanplay, TorrentStorm, FlashGet,
   offline-download farms (`dt/torrent`, `hp/torrent`, `go.torrent`,
   Taipei-Torrent), PCDN / traffic burners (`TrafficConsume`, fake
   `qBittorrent/3.3.15`, ...). The lists are at the top of `fuckxunlei.py` and
   can be extended in the config.
2. **Progress cheaters**, whatever they call themselves: peers we have uploaded
   far more to than their reported progress accounts for. This is what catches
   Xunlei builds that spoof another client's identity.
3. **Subnet swarms**: when more than 4 leechers on one torrent come from the
   same /24 (IPv4) or /64 (IPv6), which is how download farms and PCDN nodes
   show up. Tune or disable under `[subnet]`.
4. **Anything you list**: `block_ips` (IPs / CIDRs) and `block_countries`
   under `[rules]`.

With `--relaxed` (or `enabled = true` under `[relaxed]`), Xunlei peers are not
banned on sight. They are watched for a grace period (10 minutes) and then
banned only if they cheat on progress, or keep downloading from us while
sending back less than 5% of it although they have pieces we need. Since nobody
can upload to a seed, on torrents you are seeding only the progress check
applies. Which clients get this treatment is set by `clients` under
`[relaxed]`; farms, PCDN nodes and subnet swarms are always banned straight
away.

```
banned 61.170.218.12 - Xunlei, peer id '-XL0019-', refuses to upload: sent it 212.4 MiB, got 0.0 MiB back while it held pieces we need - on '...'
```

Bans are per IP and lift after 24 hours by default (these clients mostly sit on
dynamic addresses). Only bans placed by this tool are ever lifted; IPs you
banned by hand are left alone. LAN peers are never banned.

## Pausing

To let everyone in for a while (say, to check whether the blocking is behind a
slow torrent):

```sh
./fuckxunlei.py --pause-blocks 2h   # 30m, 2h, 1d...; default 1h; 0 = until resumed
./fuckxunlei.py --resume-blocks     # end the pause early
```

Pausing lifts every ban this tool placed and switches off its IP blocklist in
qBittorrent, then exits. A running instance (e.g. the systemd service) sees the
pause and stops banning; when the pause ends it puts back every ban that has not
expired in the meantime and reloads the blocklist. Bans you added by hand are
never touched. If nothing is running when the pause ends, everything is
restored the next time the tool starts.

## IP blocklist (PeerGuardian-style)

With `enabled = true` under `[blocklist]`, the tool downloads an IP blocklist of
anti-P2P and monitoring organisations (Bluetack "level1" by default), refreshes
it daily, and loads it into qBittorrent's built-in IP filter. qBittorrent then
refuses those addresses outright, before any data is exchanged. Other lists in
P2P or CIDR format (plain or gzipped) can be added under `urls`. IPv4 only.

While running, every address qBittorrent turns away is logged once, with the
name of the blocklist entry it matched:

```
refused 12.48.216.60 - on blocklist: GSA ACCTS PAYABLE BR7BCP 299X
refused 61.170.218.12 - banned earlier (Xunlei, peer id '-XL0019-'), tried to reconnect - banned on '...'
```

qBittorrent refuses blocklisted addresses before the connection reaches a
torrent, so no torrent can be shown for those. For a peer this tool banned, the
line names the torrent it was banned on.

## Locations in the log

With `enabled = true` under `[geoip]`, each banned or refused address is shown
with its city and country:

```
banned 61.170.218.12 [Shanghai, China] - Xunlei, peer id '-XL0019-' - on '...'
```

Lookups are done offline against the free City Lite database from
[DB-IP](https://db-ip.com) (IP Geolocation by DB-IP, CC BY 4.0), downloaded once
a month to `~/.local/state/fuckxunlei/`. City-level accuracy is approximate.

## Setup

1. In qBittorrent: **Tools → Preferences → WebUI**, tick *Web User Interface
   (Remote control)*, pick a port, and either set a username/password or tick
   *Bypass authentication for clients on localhost*.
2. Configure:

   ```sh
   mkdir -p ~/.config/fuckxunlei
   cp config.example.toml ~/.config/fuckxunlei/config.toml
   $EDITOR ~/.config/fuckxunlei/config.toml   # set url / username / password
   ```

3. Try it without banning anything:

   ```sh
   ./fuckxunlei.py --dry-run
   ```

4. Run it for real (`./fuckxunlei.py`), or install the systemd user service
   (edit the path in `fuckxunlei.service` if the repo is not at
   `~/git/FuckXunlei`):

   ```sh
   cp fuckxunlei.service ~/.config/systemd/user/
   systemctl --user enable --now fuckxunlei
   journalctl --user -u fuckxunlei -f
   ```

## Options

`-c/--config PATH`, `--dry-run`, `--once` (single scan, then exit),
`--relaxed`, `--pause-blocks [DURATION]`, `--resume-blocks` (see above), `-v` (also logs which peers relaxed mode is watching).
`QBT_URL`, `QBT_USERNAME` and `QBT_PASSWORD` override the config file.
See `config.example.toml` for everything else.
