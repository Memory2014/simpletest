#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""

sudo apt update && sudo apt install -y python3 python3-pip
sudo pip3 install "requests>=2.31"
curl -fsSL https://raw.githubusercontent.com/Memory2014/simpletest/refs/heads/main/livetest.py | python3 - -o /root/itv/out

依赖：Python 3.8+、requests
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import threading
import time
import urllib3
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from typing import Dict, List, Optional
from urllib.parse import urljoin, urlsplit, urlunsplit

import requests
from requests.exceptions import RequestException

TARGET_URLS = [
    "https://raw.githubusercontent.com/Memory2014/simpletest/refs/heads/main/targets.txt",
]
# ---------------------------------------------------------------------------
# 目标列表：固定 IP 和端口，格式为 "IP:端口"（也可用 -t / -f 传入）
# ---------------------------------------------------------------------------
# cssbyd.imwork.net:8082 220.168.77.153:8082 42.48.45.176:808 119.39.69.142:8089 42.48.45.151:808 58.20.20.77:8089 175.10.198.22:8082 119.39.70.122:808
# 118.249.6.254:8082 36.158.97.9:808 58.20.21.249:8089 119.39.70.118:808  58.20.89.229:8089 58.20.73.229:808 58.20.89.196:8089 119.39.70.77:808 
# 58.20.20.26:808 42.48.45.244:808 175.0.75.156:8082 119.39.70.72:808  58.20.89.236:8089 119.39.70.112:808 119.39.70.87:808  175.0.74.164:8082
# 58.20.89.235:8089 42.48.45.143:808 175.0.65.10:8082  119.39.70.105:808 42.48.49.205:808  220.168.79.68:8082 

TARGETS = [
  "210.22.62.138:809",
  "118.251.68.78:8090",
  "118.251.34.147:8090","csjsly.cn:3078","chinalhjx.com:3078","118.251.97.95:5678",

  "175.10.228.155:9002",
  "175.8.214.163:9002",
  "175.10.228.234:9002",
  "175.0.66.186:9002",
  "123.159.70.169:85",
  "113.218.242.49:9002",
  "113.218.242.46:9002",
  "220.168.77.153:8082",
]

# ---------------------------------------------------------------------------
# 接口类型
#   path          探测路径
#   rewrite_host  频道列表里的绝对地址是否替换为当前目标的主机和端口
#   marker        响应正文必须包含的标记（不区分大小写），为空则不检查
#   is_list       True 表示频道列表，False 表示只做识别（如 udpxy）
# ---------------------------------------------------------------------------

ONLINE_TIMEOUT = 15           # 获取在线目标列表的超时（秒）
MAX_TARGET_LIST_BYTES = 1024 * 1024

# ---------------------------------------------------------------------------
# 接口类型
#   path          探测路径
#   rewrite_host  频道列表里的绝对地址是否替换为当前目标的主机和端口
#   marker        响应正文必须包含的标记（不区分大小写），为空则不检查
#   is_list       True 表示频道列表，False 表示只做识别（如 udpxy）
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ProbeType:
    name: str
    path: str
    rewrite_host: bool = False
    marker: str = ""
    is_list: bool = True


PROBE_TYPES = [
    # ssili126/tv 仓库中使用的两种频道列表接口
    ProbeType("txiptv", "/iptv/live/1000.json?key=txiptv"),
    # 同类系统的另一种前缀（由频道地址 /tsfile/live/xxx.m3u8?key=txiptv 推断，未在真实设备上验证）
    ProbeType("txiptv-tsfile", "/tsfile/live/1000.json?key=txiptv"),
    ProbeType("zhgxtv", "/ZHGXTV/Public/json/live_interface.txt", rewrite_host=True),
    # udpxy 中继：用于把 rtp:// udp:// 组播地址转换为可播放的 HTTP 地址
    ProbeType("udpxy", "/status/", marker="udpxy", is_list=False),
]

# 通用候选路径：按响应内容自动识别格式，不需要可直接删除
EXTRA_PROBE_TYPES = [
    ProbeType("m3u", "/index.m3u"),
    ProbeType("m3u", "/live.m3u"),
    ProbeType("txt", "/live.txt"),
]

# ---------------------------------------------------------------------------
# 测速与输出参数
# ---------------------------------------------------------------------------
PROBE_WORKERS = 50            # 接口探测并发数
SPEED_WORKERS = 20            # 测速并发数
REQUEST_TIMEOUT = 2.0         # 单次网络请求超时（秒）
SPEED_BUDGET = 5.0            # 单个频道测速的总时限（秒）
MAX_BYTES = 2 * 1024 * 1024   # 测速时每个分片最多读取的字节数
MAX_PLAYLIST_BYTES = 256 * 1024
MAX_PLAYLIST_DEPTH = 2        # 多码率主列表最多跟进的层数
MAX_UDPXY_BASES = 3           # 每个组播地址最多尝试的 udpxy 中继数
CHANNEL_LIMIT = 8             # 每个频道最多保留的线路数
CHUNK_SIZE = 64 * 1024
SNIFF_BYTES = 4096

OUTPUT_M3U = "itvlist.m3u"

TARGET_RE = re.compile(r"^[A-Za-z0-9.\-]+:\d{1,5}$")
MULTICAST_RE = re.compile(r"^(udp|rtp)://@?(\d{1,3}(?:\.\d{1,3}){3}:\d+)", re.I)
HTTP_RE = re.compile(r"^https?://", re.I)

# 频道名归一化：顺序有意义，"超高清"必须排在"高清"之前
NAME_REPLACEMENTS = (
    ("cctv", "CCTV"),
    ("中央", "CCTV"),
    ("央视", "CCTV"),
    ("超高清", ""),
    ("高清", ""),
    ("HD", ""),
    ("标清", ""),
    ("频道", ""),
    ("-", ""),
    (" ", ""),
    ("PLUS", "+"),
    ("＋", "+"),
    ("(", ""),
    (")", ""),
)
CCTV_REPLACEMENTS = (
    ("CCTV1综合", "CCTV1"),
    ("CCTV2财经", "CCTV2"),
    ("CCTV3综艺", "CCTV3"),
    ("CCTV4国际", "CCTV4"),
    ("CCTV4中文国际", "CCTV4"),
    ("CCTV4欧洲", "CCTV4"),
    ("CCTV5体育", "CCTV5"),
    ("CCTV6电影", "CCTV6"),
    ("CCTV7军事", "CCTV7"),
    ("CCTV7军农", "CCTV7"),
    ("CCTV7农业", "CCTV7"),
    ("CCTV7国防军事", "CCTV7"),
    ("CCTV8电视剧", "CCTV8"),
    ("CCTV9记录", "CCTV9"),
    ("CCTV9纪录", "CCTV9"),
    ("CCTV10科教", "CCTV10"),
    ("CCTV11戏曲", "CCTV11"),
    ("CCTV12社会与法", "CCTV12"),
    ("CCTV13新闻", "CCTV13"),
    ("CCTV新闻", "CCTV13"),
    ("CCTV14少儿", "CCTV14"),
    ("CCTV15音乐", "CCTV15"),
    ("CCTV16奥林匹克", "CCTV16"),
    ("CCTV17农业农村", "CCTV17"),
    ("CCTV17农业", "CCTV17"),
    ("CCTV5+体育赛视", "CCTV5+"),
    ("CCTV5+体育赛事", "CCTV5+"),
    ("CCTV5+体育", "CCTV5+"),
)


@dataclass(frozen=True)
class Channel:
    name: str
    url: str
    source: str


@dataclass(frozen=True)
class ScoredChannel(Channel):
    speed: float  # MB/s


@dataclass
class ProbeReport:
    target: str          # IP:端口
    probe: ProbeType
    channels: List[Channel] = field(default_factory=list)
    udpxy: bool = False


# ---------------------------------------------------------------------------
# HTTP
# ---------------------------------------------------------------------------
_local = threading.local()
_insecure = False  # 由 --insecure 开启：目标设备使用自签名证书时才需要


def get_session() -> requests.Session:
    """每个线程一个 Session。"""
    session = getattr(_local, "session", None)
    if session is None:
        session = requests.Session()
        session.headers["User-Agent"] = "Mozilla/5.0"
        session.verify = not _insecure
        _local.session = session
    return session


def decode_text(data: bytes) -> str:
    for encoding in ("utf-8-sig", "gb18030"):
        try:
            return data.decode(encoding)
        except UnicodeDecodeError:
            continue
    return data.decode("utf-8", errors="replace")


def fetch_text(session: requests.Session, url: str, timeout: float, limit: int) -> Optional[str]:
    try:
        response = session.get(url, timeout=timeout)
    except RequestException:
        return None
    if response.status_code != 200:
        return None
    if len(response.content) > limit:
        return None
    return decode_text(response.content)


# ---------------------------------------------------------------------------
# 频道列表解析
# ---------------------------------------------------------------------------
def resolve_url(raw: str, list_url: str, probe: ProbeType) -> Optional[str]:
    """把列表中的原始地址转成绝对地址；无法使用的地址返回 None。"""
    raw = raw.strip()
    if not raw or "," in raw:
        return None  # 空地址或带逗号的多地址
    if HTTP_RE.match(raw):
        if not probe.rewrite_host:
            return raw
        parts = urlsplit(raw)
        host = urlsplit(list_url).netloc
        return urlunsplit((parts.scheme, host, parts.path, parts.query, ""))
    match = MULTICAST_RE.match(raw)
    if match:
        return f"{match.group(1).lower()}://{match.group(2)}"  # 组播地址，汇总时经 udpxy 转换
    if "://" in raw:
        return None  # rtsp / rtmp 等非 HTTP 协议
    if not raw.startswith("/"):
        return None
    return urljoin(list_url, raw)


def parse_channels(text: str, list_url: str, probe: ProbeType) -> List[Channel]:
    body = text.lstrip("\ufeff \t\r\n")
    if body.startswith(("{", "[")):
        return _parse_json(body, list_url, probe)
    if body[:64].upper().startswith("#EXTM3U"):
        return _parse_m3u(body, list_url, probe)
    return _parse_txt(body, list_url, probe)


def _parse_json(text: str, list_url: str, probe: ProbeType) -> List[Channel]:
    try:
        data = json.loads(text)
    except ValueError:
        return []
    items = data.get("data") if isinstance(data, dict) else data
    if not isinstance(items, list):
        return []
    channels = []
    for item in items:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or "").strip()
        url = resolve_url(str(item.get("url") or ""), list_url, probe)
        if name and url:
            channels.append(Channel(name, url, probe.name))
    return channels


def _parse_txt(text: str, list_url: str, probe: ProbeType) -> List[Channel]:
    channels = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "," not in line:
            continue
        name, raw_url = line.split(",", 1)
        name = name.strip()
        url = resolve_url(raw_url, list_url, probe)
        if name and url:
            channels.append(Channel(name, url, probe.name))
    return channels


def _parse_m3u(text: str, list_url: str, probe: ProbeType) -> List[Channel]:
    channels = []
    pending_name = None
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        if line.startswith("#EXTINF:") and "," in line:
            pending_name = line.rsplit(",", 1)[1].strip()
        elif line.startswith("#"):
            continue
        elif pending_name:
            url = resolve_url(line, list_url, probe)
            if url:
                channels.append(Channel(pending_name, url, probe.name))
            pending_name = None
    return channels


def normalize_name(name: str) -> str:
    for old, new in NAME_REPLACEMENTS:
        name = name.replace(old, new)
    name = re.sub(r"CCTV(\d+)台", r"CCTV\1", name)
    for old, new in CCTV_REPLACEMENTS:
        name = name.replace(old, new)
    return name.strip()


# ---------------------------------------------------------------------------
# 接口探测
# ---------------------------------------------------------------------------
def probe_one(target: str, probe: ProbeType, timeout: float) -> Optional[ProbeReport]:
    base_url = f"http://{target}"
    report = ProbeReport(target, probe)
    text = fetch_text(get_session(), base_url + probe.path, timeout, MAX_PLAYLIST_BYTES)
    if text is None:
        return None
    lowered = text.lower()
    if probe.marker and probe.marker not in lowered:
        return None
    if probe.is_list:
        report.channels = parse_channels(text, base_url + probe.path, probe)
    else:
        report.udpxy = True
    return report


def probe_all(targets: List[str], probes: List[ProbeType], timeout: float) -> List[ProbeReport]:
    reports = []
    with ThreadPoolExecutor(max_workers=PROBE_WORKERS) as pool:
        futures = [pool.submit(probe_one, t, p, timeout) for t in targets for p in probes]
        for future in as_completed(futures):
            report = future.result()
            if report is not None:
                reports.append(report)
    reports.sort(key=lambda r: (r.target, r.probe.name, r.probe.path))
    return reports


# ---------------------------------------------------------------------------
# 频道汇总
# ---------------------------------------------------------------------------
def collect_channels(
    reports: List[ProbeReport], max_udpxy: int
) -> tuple:
    channels: Dict[tuple, Channel] = {}
    multicast: Dict[tuple, Channel] = {}
    skipped: Counter = Counter()

    for report in reports:
        source = f"{report.probe.name}@{report.target}"
        for channel in report.channels:
            name = normalize_name(channel.name)
            if not name:
                skipped["频道名为空"] += 1
                continue
            channel = Channel(name, channel.url, source)
            match = MULTICAST_RE.match(channel.url)
            if match:
                key = (match.group(1).lower(), match.group(2))
                multicast.setdefault(key, channel)
            else:
                channels.setdefault((name, channel.url), channel)

    udpxy_targets = list(dict.fromkeys(r.target for r in reports if r.udpxy))
    for (proto, address), channel in multicast.items():
        if not udpxy_targets:
            skipped["组播地址（未发现 udpxy）"] += 1
            continue
        for target in udpxy_targets[:max_udpxy]:
            url = f"http://{target}/{proto}/{address}"
            channels.setdefault(
                (channel.name, url), Channel(channel.name, url, f"udpxy@{target}")
            )
    return list(channels.values()), skipped, udpxy_targets


# ---------------------------------------------------------------------------
# 测速
# ---------------------------------------------------------------------------
def mb_per_second(size: int, elapsed: float) -> float:
    return size / max(elapsed, 1e-6) / (1024 * 1024)


def download_speed(
    session: requests.Session, url: str, timeout: float, deadline: float, max_bytes: int
) -> Optional[float]:
    """下载单个视频分片，读取到 max_bytes 或超过时限即停止。"""
    start = time.monotonic()
    received = 0
    try:
        response = session.get(url, stream=True, timeout=timeout)
        if response.status_code != 200:
            return None
        try:
            for chunk in response.iter_content(CHUNK_SIZE):
                received += len(chunk)
                if received >= max_bytes or time.monotonic() > deadline:
                    break
        except RequestException:
            pass  # 已收到的数据仍然有效
        finally:
            response.close()
    except RequestException:
        pass
    return mb_per_second(received, time.monotonic() - start) if received else None


def first_media_uri(playlist: str) -> Optional[str]:
    for line in playlist.splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            return line
    return None


def resolve_segment(
    session: requests.Session, playlist: str, playlist_url: str, timeout: float, deadline: float
) -> Optional[str]:
    """取出第一个视频分片的地址；多码率主列表会继续跟进子列表。"""
    text, current_url = playlist, playlist_url
    for _ in range(MAX_PLAYLIST_DEPTH):
        uri = first_media_uri(text)
        if not uri:
            return None
        current_url = urljoin(current_url, uri)
        if "#EXT-X-STREAM-INF" not in text:
            return current_url
        if time.monotonic() > deadline:
            return None
        text = fetch_text(session, current_url, timeout, MAX_PLAYLIST_BYTES)
        if text is None:
            return None
    return None


def measure_speed(
    session: requests.Session, url: str, timeout: float, budget: float, max_bytes: int
) -> Optional[float]:
    """返回频道地址的下载速度（MB/s），不可用时返回 None。"""
    deadline = time.monotonic() + budget
    start = time.monotonic()
    received = bytearray()
    playlist = None
    looks_like_m3u8 = urlsplit(url).path.lower().endswith(".m3u8")
    try:
        response = session.get(url, stream=True, timeout=timeout)
        if response.status_code != 200:
            return None
        try:
            chunks = response.iter_content(CHUNK_SIZE)
            for chunk in chunks:
                received += chunk
                if len(received) >= SNIFF_BYTES:
                    break
            is_playlist = bytes(received).lstrip(b"\xef\xbb\xbf \t\r\n").upper().startswith(
                b"#EXTM3U"
            )
            if is_playlist:
                for chunk in chunks:
                    received += chunk
                    if len(received) > MAX_PLAYLIST_BYTES:
                        return None
                playlist = decode_text(bytes(received))
            elif looks_like_m3u8:
                return None
            else:
                for chunk in chunks:
                    received += chunk
                    if len(received) >= max_bytes or time.monotonic() > deadline:
                        break
        except RequestException:
            pass
        finally:
            response.close()
    except RequestException:
        pass

    if playlist is None:
        return mb_per_second(len(received), time.monotonic() - start) if received else None
    segment = resolve_segment(session, playlist, url, timeout, deadline)
    if segment is None:
        return None
    return download_speed(session, segment, timeout, deadline, max_bytes)


def speed_test(channels: List[Channel], workers: int, timeout: float) -> tuple:
    usable: List[ScoredChannel] = []
    unusable: List[Channel] = []
    lock = threading.Lock()
    total = len(channels)
    progress = {"done": 0, "percent": -1}  # percent：最近一次打印时的进度（5% 一档）

    def report_progress(usable_count: int, unusable_count: int) -> None:
        print(
            f"测速进度：{progress['done']}/{total}，可用 {usable_count} 个，"
            f"不可用 {unusable_count} 个",
            flush=True,
        )

    def work(channel: Channel) -> None:
        speed = measure_speed(get_session(), channel.url, timeout, SPEED_BUDGET, MAX_BYTES)
        with lock:
            if speed is None:
                unusable.append(channel)
            else:
                usable.append(ScoredChannel(channel.name, channel.url, channel.source, speed))
            progress["done"] += 1
            percent = progress["done"] * 20 // total if total else 20
            if percent > progress["percent"]:
                progress["percent"] = percent
                report_progress(len(usable), len(unusable))

    with ThreadPoolExecutor(max_workers=workers) as pool:
        list(pool.map(work, channels))
    if progress["percent"] < 20:
        report_progress(len(usable), len(unusable))
    return usable, unusable


# ---------------------------------------------------------------------------
# 输出
# ---------------------------------------------------------------------------
def group_title(channel: ScoredChannel) -> str:
    """分组名：频道地址的 IP（不含端口）。"""
    return urlsplit(channel.url).hostname or ""


def group_sort_key(title: str) -> tuple:
    parts = title.split(".")
    if len(parts) == 4 and all(part.isdigit() for part in parts):
        return (tuple(int(part) for part in parts), "")  # IPv4 按数值大小排序
    return ((float("inf"),), title)


def sort_key(channel: ScoredChannel) -> tuple:
    match = re.search(r"\d+", channel.name)
    return (int(match.group()) if match else float("inf"), channel.name, -channel.speed)


def select_channels(results: List[ScoredChannel], limit: int) -> List[ScoredChannel]:
    """每个频道名最多保留 limit 条线路；名称含"测试"的频道不输出。"""
    selected = []
    counters: Counter = Counter()
    for channel in sorted(results, key=sort_key):
        if "测试" in channel.name:
            continue
        if counters[channel.name] >= limit:
            continue
        counters[channel.name] += 1
        selected.append(channel)
    return selected


def write_m3u(channels: List[ScoredChannel], output_dir: str) -> int:
    """按 IP 分组写入 m3u 文件，返回分组数。"""
    groups: Dict[str, List[ScoredChannel]] = {}
    for channel in channels:
        groups.setdefault(group_title(channel), []).append(channel)
    os.makedirs(output_dir, exist_ok=True)
    with open(os.path.join(output_dir, OUTPUT_M3U), "w", encoding="utf-8") as m3u:
        m3u.write("#EXTM3U\n")
        for title in sorted(groups, key=group_sort_key):
            for channel in groups[title]:
                m3u.write(f'#EXTINF:-1 group-title="{title}",{channel.name}\n{channel.url}\n')
    return len(groups)


# ---------------------------------------------------------------------------
# 入口
# ---------------------------------------------------------------------------
def normalize_target(raw: str) -> str:
    target = raw.strip().rstrip("/")
    target = urlsplit(target).netloc or target
    if not TARGET_RE.match(target):
        raise ValueError(f"目标格式不正确（应为 IP:端口）：{raw}")
    return target


def parse_target_lines(text: str) -> List[str]:
    return [line.strip() for line in text.splitlines() if line.strip() and not line.startswith("#")]


def fetch_online_targets(url: str) -> List[str]:
    response = requests.get(url, timeout=ONLINE_TIMEOUT, verify=not _insecure)
    response.raise_for_status()
    if len(response.content) > MAX_TARGET_LIST_BYTES:
        raise ValueError(f"目标列表过大：{len(response.content)} 字节")
    return parse_target_lines(decode_text(response.content))


def load_targets(args: argparse.Namespace) -> List[str]:
    if args.target or args.target_file or args.target_url:
        raw_targets = list(args.target or [])
        if args.target_file:
            with open(args.target_file, encoding="utf-8") as file:
                raw_targets += parse_target_lines(file.read())
        for url in args.target_url or []:
            raw_targets += fetch_online_targets(url)
        return list(dict.fromkeys(normalize_target(t) for t in raw_targets))

    online_targets = []
    for url in TARGET_URLS:
        try:
            online_targets += fetch_online_targets(url)
        except (RequestException, ValueError) as error:
            print(f"警告：在线目标列表 {url} 获取失败：{error}", file=sys.stderr, flush=True)
    if online_targets:
        print(f"从在线地址获取到 {len(online_targets)} 个目标", flush=True)
        return list(dict.fromkeys(normalize_target(t) for t in online_targets))

    if not TARGETS:
        raise ValueError("没有可用的目标：在线目标列表为空或获取失败，且脚本内 TARGETS 为空")
    print("警告：使用脚本内置的 TARGETS", file=sys.stderr, flush=True)
    return list(dict.fromkeys(normalize_target(t) for t in TARGETS))


def parse_args(argv: Optional[List[str]]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="酒店 IPTV 接口探测、测速与导出")
    parser.add_argument("-t", "--target", action="append", help="目标 IP:端口，可重复指定")
    parser.add_argument("-f", "--target-file", help="目标文件，每行一个 IP:端口")
    parser.add_argument("-u", "--target-url", action="append", help="在线目标列表地址，可重复指定")
    parser.add_argument("-o", "--output-dir", default=".", help="输出目录，默认为当前目录")
    parser.add_argument("--workers", type=int, default=SPEED_WORKERS, help="测速并发数")
    parser.add_argument("--timeout", type=float, default=REQUEST_TIMEOUT, help="单次请求超时（秒）")
    parser.add_argument("--limit", type=int, default=CHANNEL_LIMIT, help="每个频道保留的线路数")
    parser.add_argument(
        "--insecure", action="store_true", help="不校验 HTTPS 证书（仅用于自签名证书的设备）"
    )
    return parser.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> int:
    global _insecure
    args = parse_args(argv)
    _insecure = args.insecure
    if _insecure:
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    try:
        targets = load_targets(args)
    except (ValueError, OSError) as error:
        print(f"错误：{error}", file=sys.stderr)
        return 1

    probes = PROBE_TYPES + EXTRA_PROBE_TYPES
    print(f"目标 {len(targets)} 个，每个目标探测 {len(probes)} 个接口路径", flush=True)
    reports = probe_all(targets, probes, args.timeout)
    for report in reports:
        if report.probe.is_list:
            print(f"[{report.target}] {report.probe.name}：{len(report.channels)} 个频道", flush=True)
        else:
            print(f"[{report.target}] 发现 {report.probe.name}", flush=True)
    if not reports:
        print("没有发现可用接口", flush=True)

    channels, skipped, udpxy_targets = collect_channels(reports, MAX_UDPXY_BASES)
    for reason, count in skipped.items():
        print(f"跳过 {reason}：{count} 个", flush=True)
    if not channels:
        print("没有获取到可测速的频道", flush=True)
        return 1
    print(
        f"共 {len(channels)} 个待测速频道，udpxy 中继 {len(udpxy_targets)} 个，"
        f"开始测速（并发 {args.workers}）",
        flush=True,
    )

    usable, _ = speed_test(channels, args.workers, args.timeout)
    selected = select_channels(usable, args.limit)
    group_count = write_m3u(selected, args.output_dir)
    print(
        f"完成：可用 {len(usable)} 个，不可用 {len(channels) - len(usable)} 个，"
        f"写入 {len(selected)} 条线路（{group_count} 个 IP 分组）到 {args.output_dir}",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())

