#!/usr/bin/env python
"""lan-lib-search：向院内所有在线资料库并发发一句话查询，合并后打印。

只依赖标准库（设计 §8 / D6）：同事机器上不一定有第三方包，pip 也不一定通。
用法：
    python query.py libs                       # 列出在线库
    python query.py search 马斯京根             # 对你开放的库一起查
    python query.py search 马斯京根 --lib 陈鋆   # 只查某人的库
    python query.py tables --lib 陈鋆 --path "2026年项目/xxx.docx.md"
    python query.py whoami --set 陈鋆          # 登记自己的名字（可选）
    python query.py search 乐平 --json          # 给程序读

网络约定（设计 §7 / §8）：
- 名单 = 本机自己的库 + 登记中心 GET /libraries 拿到的别人共享的库（缓存 24 h 备用）；带上
  identity.txt 的姓名后，中心只返回"这个姓名/IP 有权限访问"的库。中心不通时用缓存 + 并发 /api/health 探活。
- 本机自己的库（含"仅本机自用"）从不向中心登记，所以单独从本机取：读 %LOCALAPPDATA%\\LanDocShare 下的
  workspace.json（库端口、库主姓名）与 node_identity.json（本机管理令牌），回环 + 令牌 = 库主视角。
  没装 LanDocShare 的机器自动跳过，行为与以前一致。
- 每库 GET /api/search?q=…&limit=8&name=…，单库超时按"这个库历来多快"单独定
  （默认 1.2 s，连上不回的库压到 0.6 s，慢库放宽到 2 s），并发 32 路；
  某个库超时不报错，只在脚注里说"在线 X/Y 个库返回结果"。
- 合并：score 归一到各库最大值 × 库级权重（默认 1，可在 config.json 里按人调），
  同一个库内保持原顺序；**同一份文档（标题+文件名+类型相同）只留排名最高的一条**，
  其余位置折成"共 N 处"，取前 20。
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import ipaddress
import json
import os
import re
import sys
import time
import ssl
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

# 默认登记中心（院内主中心）。其它机器可通过环境变量 LANLIB_REGISTRY
# 或 %LOCALAPPDATA%\lan-lib-search\config.json 覆盖；LanDocShare 分发 skill 时会自动写入 config.json。
DEFAULT_REGISTRY = "https://10.91.1.206:8769"
PER_LIB_LIMIT = 8
TAKE = 20
TIMEOUT = 1.2  # 单库默认超时：睡着的库最多拖 1.2 s（原来是 2 s）
TIMEOUT_MIN = 0.6  # 连续超时过的库（多半在睡/离线）用最短预算，不陪它等
TIMEOUT_MAX = 2.0  # 历史延迟确实高的库才放宽到这里
PROBE_SECONDS = 600.0  # 连超的库每隔这么久给一次完整预算，探它是否醒了
# 并发扇出的库数。库多了要抬高（12 并发时 60 个库要跑 5 批，实测 747 ms；
# 32 并发同样 60 个库 268 ms）。可用环境变量 LANLIB_WORKERS 覆盖，上限 64。
WORKERS = max(1, min(64, int(os.environ.get("LANLIB_WORKERS") or 32)))

# 中心在 /libraries 里告诉我们"最新版本是多少"，用来提示哪些库该升级
_LATEST: dict[str, str] = {"version": ""}


# ---------------------------------------------------------------- 位置与配置
def script_dir() -> Path:
    return Path(__file__).resolve().parent


def data_dir() -> Path:
    """缓存/身份/配置放用户的本地应用目录，不往 skill 安装目录里写（可能只读）。"""
    override = os.environ.get("LANLIB_HOME")
    base = Path(override) if override else Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "lan-lib-search"
    base.mkdir(parents=True, exist_ok=True)
    return base


def load_config() -> dict:
    for path in (data_dir() / "config.json", script_dir() / "config.json"):
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
    return {}


def registry_url(cfg: dict | None = None) -> str:
    cfg = cfg if cfg is not None else load_config()
    value = os.environ.get("LANLIB_REGISTRY") or cfg.get("registry") or DEFAULT_REGISTRY
    value = str(value).rstrip("/")
    # 复审第十轮 E-4：中心已是 HTTPS（v1.2.0 起），仍配明文 http:// 时查询词与姓名在网内裸奔——只警告，不替用户改配置
    if value.lower().startswith("http://") and not _PLAIN_HTTP_WARNED:
        _PLAIN_HTTP_WARNED.append(True)
        print(
            "警告：登记中心走的是明文 HTTP（%s），查询词与姓名未加密；建议改成 https:// 并在 config.json 填 hub_cert_sha256。" % value,
            file=sys.stderr,
        )
    return value


_PLAIN_HTTP_WARNED: list[bool] = []


# ---------------------------------------------------------------- HTTP
def _ssl_context(url: str = ""):
    """按配置里的证书指纹校验自签名中心（复审第八轮 #5）。

    院内部署用自签名证书，公共 CA 无法验证；直接用 CERT_NONE 等于不校验，
    只依赖系统信任又要求每台机器都装根证书。这里优先用 config.json 的
    hub_cert_sha256 做指纹固定，与主程序保持一致；未配置指纹时沿用系统默认校验。
    """
    cfg = load_config()
    pinned = (cfg.get("hub_cert_sha256") or "").replace(":", "").replace(" ", "").lower()
    if not pinned:
        return None
    # 第九轮 #8b：config.json 的 pin_scope 为 "hub"（中心下发的默认值）时，指纹只用于中心地址；
    # 各知识库节点按自身地址访问，走系统默认校验——以前把中心指纹套在每个 https 请求上，
    # 用独立证书的知识库永远连不上。老 config.json 没有这个字段，同样按 hub 处理（这才是原意）。
    if (cfg.get("pin_scope") or "hub").strip().lower() == "hub":
        hub_host = (urllib.parse.urlsplit(registry_url(cfg)).hostname or "").lower()
        url_host = (urllib.parse.urlsplit(url).hostname or "").lower()
        if url_host and hub_host and url_host != hub_host:
            return None
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    # Python 的 ssl 没有 OpenSSL 那样的 verify callback，这里手工完成：
    # 先不校验拿到对端证书，比对指纹，再自行判断。urllib 不做第二次握手，
    # 所以这个 ctx 的校验结果就是最终结果。
    der_holder: dict[str, bytes] = {"der": b""}

    def _pin(host: str, der: bytes) -> bool:
        return hashlib.sha256(der).hexdigest() == pinned

    ctx.verify_mode = ssl.CERT_NONE
    ctx.verify_flags = 0

    # 把指纹校验挂到 socket 上：连接后立刻取证书指纹
    original_wrap = ctx.wrap_socket

    def wrap_socket(sock, *a, **kw):  # noqa: ANN001
        ss = original_wrap(sock, *a, **kw)
        der = ss.getpeercert(binary_form=True) or b""
        if not _pin("", der):
            ss.close()
            raise ssl.SSLError("中心证书指纹不匹配（config.json 的 hub_cert_sha256）")
        return ss

    ctx.wrap_socket = wrap_socket  # type: ignore[assignment]
    return ctx

MAX_RESPONSE_BYTES = 4 * 1024 * 1024   # 一个检索响应远用不到 4 MB；对端无限吐数据时不能把内存吃光


class _SameOriginRedirect(urllib.request.HTTPRedirectHandler):
    """复审第十轮 E-4：只允许同主机、同协议（或 http→https）的重定向——中心/库把请求引到别的主机时，查询词与姓名会被带过去。"""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001, D401
        old, new = urllib.parse.urlsplit(req.full_url), urllib.parse.urlsplit(newurl)
        same_host = (old.hostname or "").lower() == (new.hostname or "").lower()
        scheme_ok = new.scheme in ("http", "https") and (new.scheme == "https" or new.scheme == old.scheme)
        if not same_host or not scheme_ok:
            raise urllib.error.URLError("拒绝跨主机/降级重定向：" + newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_OPENER = urllib.request.build_opener(_SameOriginRedirect)


def _get_json(url: str, timeout: float = TIMEOUT, headers: dict | None = None) -> dict:
    # OpenerDirector.open 不接受 context 参数：需要指纹固定时现建一个带 HTTPSHandler(context=…) 的 opener
    opener = _OPENER
    if url.lower().startswith("https://"):
        ctx = _ssl_context(url)
        if ctx is not None:
            opener = urllib.request.build_opener(_SameOriginRedirect, urllib.request.HTTPSHandler(context=ctx))
    req = urllib.request.Request(url, headers=headers or {})
    with opener.open(req, timeout=timeout) as resp:  # noqa: S310 - 内网地址
        return json.loads(resp.read(MAX_RESPONSE_BYTES + 1).decode("utf-8") or "{}")


def _cache_path(name: str) -> Path:
    """按身份分缓存：换了姓名不能拿别人的可见库清单。

    姓名的哈希只用来分文件，不把姓名写进文件名（避免中文/特殊字符）。
    """
    if not name:
        return data_dir() / "cache_libraries.json"
    digest = hashlib.sha256(name.encode("utf-8")).hexdigest()[:12]
    return data_dir() / f"cache_libraries_{digest}.json"


def fetch_libraries(name: str = "") -> tuple[list[dict], str]:
    """取在线库清单。返回 (libraries, 来源)，来源是 registry / cache+health / none。

    带上 name 后，中心只返回"这个姓名/IP 有权限访问"的库；匿名则只按来源 IP。
    """
    cache_path = _cache_path(name)
    params = {"name": name} if name else {}
    url = registry_url() + "/libraries" + ("?" + urllib.parse.urlencode(params) if params else "")
    try:
        payload = _get_json(url, timeout=3.0)
        libraries = payload.get("libraries", [])
        _LATEST["version"] = str(payload.get("latest_version") or "")
        payload["_fetched_at"] = time.time()
        cache_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        return libraries, "registry"
    except (OSError, ValueError, urllib.error.URLError):
        pass  # 中心不可达 → 用缓存
    try:
        cached = json.loads(cache_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return [], "none"
    # 复审第十轮 E-4：缓存 24 小时有效（SKILL.md 一直这么写，代码却从不过期——
    # 一份被污染的名单在中心不可达时会永久生效，把查询词导向任意主机）。没有时间戳的旧缓存同样视为过期。
    fetched_at = float(cached.get("_fetched_at") or 0)
    if not fetched_at or time.time() - fetched_at > 24 * 3600:
        print("中心不可达，且本地库清单缓存已超过 24 小时（或没有时间戳），本次不使用缓存。", file=sys.stderr)
        return [], "none"
    libraries = cached.get("libraries", [])
    _LATEST["version"] = str(cached.get("latest_version") or "")
    return _probe_online(libraries), "cache+health"


def _probe_online(libraries: list[dict]) -> list[dict]:
    """缓存里的"在线"是会过期的，逐库探活一次——但要并发探。

    串行探时 N 个库最坏要 N × 1.5 秒（20 个库 30 秒），而这只是"中心挂了"的
    兜底路径，没人愿意为它等半分钟。并发探的墙钟上限是 ⌈N/WORKERS⌉ × 1.5 秒。
    原地改 `online` 字段、保持原有顺序（顺序要跟缓存里的登记顺序一致）。
    """
    targets = [lib for lib in libraries if lib.get("online", True)]
    if not targets:
        return libraries
    with ThreadPoolExecutor(max_workers=min(WORKERS, len(targets))) as pool:
        alive = list(pool.map(lambda lib: _health_ok(lib.get("url", "")), targets))
    for lib, ok in zip(targets, alive):
        lib["online"] = ok
    return libraries


def upgrade_note(libraries: list[dict]) -> str:
    """哪些库的版本比中心公布的最新版旧 —— 一行提示，不打断查询。"""
    latest = _LATEST.get("version") or ""
    if not latest:
        return ""
    stale = [lib for lib in libraries if lib.get("version") and lib["version"] != latest]
    if not stale:
        return ""
    names = "、".join(sorted({str(lib.get("name") or lib.get("ip") or "?") for lib in stale}))
    return f"（{len(stale)} 个库版本落后，最新 {latest}：{names}；提醒库主人升级）"


def _health_ok(url: str, timeout: float = 1.5) -> bool:
    if not url:
        return False
    try:
        _get_json(urllib.parse.urljoin(url, "api/health"), timeout=timeout)
        return True
    except (OSError, ValueError, urllib.error.URLError):
        return False


# ---------------------------------------------------------------- 查询与合并
def _lan_share_home() -> Path:
    # LANDOC_HOME 可覆盖：测试/多实例排查时指向别处，免得读到真实安装的那一份
    override = os.environ.get("LANDOC_HOME")
    if override:
        return Path(override)
    return Path(os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")) / "LanDocShare"


def local_node() -> dict:
    """本机 LanDocShare 的库服务：端口、本机管理令牌、库主姓名。

    读不到（没装程序 / 从没启动过 / 不是本用户）就返回空 dict——这台机器就只查中心名单，与以前一致。
    令牌只在内存里用于向 127.0.0.1 发请求，不落盘、不打印。
    """
    home = _lan_share_home()
    try:
        ident = json.loads((home / "node_identity.json").read_text(encoding="utf-8-sig"))
        token = str(ident.get("LocalAdminToken") or "").strip()
    except (OSError, ValueError):
        return {}
    if not token:
        return {}
    port, owner = 8766, ""
    try:
        ws = json.loads((home / "workspace.json").read_text(encoding="utf-8-sig"))
        port = int(ws.get("port") or port)
        owner = str(ws.get("ownerName") or "").strip()
    except (OSError, ValueError, TypeError):
        pass
    return {"port": port, "token": token, "owner": owner}


def local_libraries() -> list:
    """本机自己的全部库（含"仅本机自用"）。拿不到就返回空列表，任何异常都不抛。"""
    # LANLIB_NO_LOCAL=1：只查中心名单（测试用；也给「只想看全院、不想看自己本机」的场景留个开关）
    if (os.environ.get("LANLIB_NO_LOCAL") or os.environ.get("LANDOC_SHARE_NO_LOCAL") or "").strip() not in ("", "0"):
        return []
    node = local_node()
    if not node:
        return []
    base = f"http://127.0.0.1:{node['port']}/"
    try:
        payload = _get_json(base + "api/v2/admin/dashboard", timeout=1.5, headers={"X-LanDoc-Admin": node["token"]})
    except (OSError, ValueError, urllib.error.URLError):
        return []
    owner = node["owner"] or "本机"
    out = []
    for item in payload.get("libraries") or []:
        if not isinstance(item, dict):
            continue
        prof = item.get("profile") or {}
        prog = item.get("progress") or {}
        lib_name = str(prof.get("name") or "").strip()
        if not lib_name:
            continue
        out.append(
            {
                "name": owner,
                "lib_name": lib_name,
                "lib_id": str(prof.get("id") or ""),
                "url": base,
                "doc_count": int(prog.get("visibleDocs") or 0),
                "scope": str(prof.get("scope") or ""),
                "online": True,
                "local": True,
                # 令牌不放进条目：libs --json 会把条目原样打印出来
            }
        )
    return out


def merge_local_first(local: list, libraries: list) -> list:
    """本机自己的库排前面；中心名单里「我自己」的那条同名部门共享库去掉（本机视角更全）。"""
    if not local:
        return libraries
    local_names = {lib["lib_name"] for lib in local}
    owner = local[0]["name"]
    rest = [lib for lib in libraries if not (lib.get("name") == owner and lib.get("lib_name") in local_names)]
    return local + rest


def personal_name() -> str:
    try:
        return (data_dir() / "identity.txt").read_text(encoding="utf-8").strip()
    except OSError:
        return ""


class LatencyBook:
    """记住每个库历来多快，据此给每个库单独定超时。

    库多了以后最拖时间的不是"查得慢"，而是"某个同事电脑睡着了"：连上不回，
    只能等超时。第一次白等一次默认超时，之后把它记成连连超时，预算压到
    TIMEOUT_MIN，后面的查询就不再陪它等 2 秒。
    """

    def __init__(self, path: Path | None = None) -> None:
        self.path = path or (data_dir() / "latency.json")
        self.entries: dict[str, dict] = {}
        self.dirty = False
        self._load()

    def _load(self) -> None:
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return
        now = time.time()
        for url, entry in (raw.get("libs") or {}).items():
            if not isinstance(entry, dict):
                continue
            if now - float(entry.get("seen", 0) or 0) > 30 * 86400:
                continue
            self.entries[str(url)] = entry

    def save(self) -> None:
        if not self.dirty:
            return
        payload = {"saved_at": time.time(), "libs": self.entries}
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
            os.replace(tmp, self.path)
        except OSError:
            pass  # 记不下来不影响查询
        self.dirty = False

    def timeout_for(self, url: str) -> float:
        entry = self.entries.get(url) or {}
        strikes = int(entry.get("strikes", 0) or 0)
        if strikes > 0:
            # 连着超时的库：预算减半，最低 TIMEOUT_MIN。但每 PROBE_SECONDS 给一次
            # 完整预算探它是否回来了——否则它永远没机会证明自己已经醒了。
            last_fail = float(entry.get("last_fail", 0) or 0)
            if time.time() - last_fail >= PROBE_SECONDS:
                return TIMEOUT
            return max(TIMEOUT_MIN, TIMEOUT / (2**strikes))
        ewma = float(entry.get("ewma_ms", 0) or 0)
        if ewma > 0:
            return max(TIMEOUT_MIN, min(TIMEOUT_MAX, ewma * 3 / 1000))
        return TIMEOUT

    def record(self, url: str, elapsed_ms: float, ok: bool) -> None:
        entry = self.entries.setdefault(url, {})
        entry["seen"] = time.time()
        if ok:
            previous = float(entry.get("ewma_ms", 0) or 0)
            entry["ewma_ms"] = elapsed_ms if previous <= 0 else previous * 0.7 + elapsed_ms * 0.3
            entry["strikes"] = 0
            entry["last_ok"] = time.time()
        else:
            entry["strikes"] = int(entry.get("strikes", 0) or 0) + 1
            entry["last_fail"] = time.time()
            entry.setdefault("last_ok", 0)
        self.dirty = True


def _library_url_problem(url: str) -> str:
    """复审第十轮 E-4：库地址来自中心/缓存，不由本机控制。只接受 http/https 且主机是内网 IP 或 localhost；
    file:// 经 urllib 能读本机文件，任意主机名会把查询词与姓名发到别处。返回空串表示没问题。"""
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        return "库地址无法解析"
    if parts.scheme not in ("http", "https"):
        return "库地址协议不允许（%s）" % (parts.scheme or "空")
    host = (parts.hostname or "").strip().lower().strip("[]")
    if not host:
        return "库地址缺少主机"
    if host == "localhost":
        return ""
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return "库地址不是 IP 字面量"
    if not (ip.is_private or ip.is_loopback):
        return "库地址不是内网地址"
    return ""


def search_one(
    lib: dict,
    query: str,
    name: str = "",
    limit: int = PER_LIB_LIMIT,
    timeout: float = TIMEOUT,
    explicit_lib: str = "",
) -> dict:
    """查一个库；失败也返回结构、不抛异常（不能让一个库拖垮全院）。

    explicit_lib 只有「用户点名只查这一个库」时才传（对应 /api/search?...&lib=xxx）。
    带上的后果要说清楚：库主的审计里会把这条记成「有人点名只搜我的库」，
    于是库主能看到查询人姓名和查询词；泛搜（不带 lib）则记为空 scope，
    库主只看到「有人搜过」，看不到是谁。这是有意的隐私设计，别顺手改成总是带。
    """
    params = {"q": query, "limit": str(limit)}
    if name:
        params["name"] = name
    if explicit_lib:
        params["lib"] = explicit_lib
    base = str(lib.get("url") or "").strip()
    started = time.perf_counter()
    reason = _library_url_problem(base)
    if reason:
        return {"lib": lib, "ok": False, "error": reason, "results": [], "elapsed_ms": 0.0}
    url = urllib.parse.urljoin(base, "api/search") + "?" + urllib.parse.urlencode(params)
    # 本机自己的库：回环 + 本机管理令牌 = 库主视角，才查得到"仅本机自用"的那些。
    # 令牌现取、只在内存里用：不放进条目（libs --json 会把条目原样打印），也不落盘。
    req_headers = None
    if lib.get("local"):
        token = local_node().get("token")
        if token:
            req_headers = {"X-LanDoc-Admin": token}
    try:
        payload = _get_json(url, timeout=timeout, headers=req_headers)
        elapsed = (time.perf_counter() - started) * 1000
        return {
            "lib": lib,
            "ok": True,
            "error": "",
            "results": payload.get("results", []),
            "fallback": bool(payload.get("fallback")),
            "elapsed_ms": round(elapsed, 1),
        }
    except urllib.error.HTTPError as exc:
        elapsed = (time.perf_counter() - started) * 1000
        detail = ""
        try:
            detail = json.loads(exc.read().decode("utf-8")).get("error", "")
        except Exception:  # noqa: BLE001 - 读不到错误体就只报状态码
            pass
        return {
            "lib": lib,
            "ok": False,
            "error": detail or f"HTTP {exc.code}",
            "results": [],
            "elapsed_ms": round(elapsed, 1),
        }
    except (OSError, ValueError, urllib.error.URLError) as exc:
        elapsed = (time.perf_counter() - started) * 1000
        return {
            "lib": lib,
            "ok": False,
            "error": exc.__class__.__name__,
            "results": [],
            "elapsed_ms": round(elapsed, 1),
        }


def search_all(
    libraries: list[dict],
    query: str,
    name: str = "",
    per_lib: int = PER_LIB_LIMIT,
    book: LatencyBook | None = None,
    explicit_lib: bool = False,
) -> list[dict]:
    """并发查所有库。explicit_lib=True 表示用户点名只查这些库（会把 lib 参数带给服务端）。"""
    online = [lib for lib in libraries if lib.get("online", True)]
    if not online:
        return []
    book = book if book is not None else LatencyBook()
    out: list[dict] = []
    with ThreadPoolExecutor(max_workers=min(WORKERS, len(online))) as pool:
        futures = [
            pool.submit(
                search_one,
                lib,
                query,
                name,
                per_lib,
                book.timeout_for(lib.get("url", "")),
                _lib_param(lib) if explicit_lib else "",
            )
            for lib in online
        ]
        for future in as_completed(futures):
            item = future.result()
            out.append(item)
            book.record(item["lib"].get("url", ""), float(item.get("elapsed_ms") or 0), item["ok"])
    book.save()
    return out


# snippet 里的命中标记形如 <<表象线>>；数一共有几种不同词被标出，
# 就是「这条结果覆盖了查询里的几个词」。跨库可比（不受各库语料规模影响）。
_HIGHLIGHT_RE = re.compile(r"<<([^<>]{1,40})>>")


def _term_coverage(row: dict) -> int:
    text = (row.get("snippet") or "") + " " + (row.get("title") or "")
    return len({m.strip().lower() for m in _HIGHLIGHT_RE.findall(text) if m.strip()})


# 自己库的优先级系数：命中最多的那个库之下，自己库优先。
#
# 为什么不是「自己库一律置顶」：各库的 bm25 分数不可比，代码把「每个库自己的最佳」
# 归一到 1.0，所以自己库的弱命中与别人库的精准命中都等于 1.0。系数一大，
# 自己库里一堆勉强命中就会全压在别人库的精准命中之上。
# 1.05 是个折中：自己库排名前 5% 的结果能胜出，更靠后的仍按质量排。
# config.json 可覆盖：{"self_priority": 1.3}（1.0 = 完全不优先）。
DEFAULT_SELF_PRIORITY = 1.05


def merge(
    found: list[dict],
    weights: dict | None = None,
    take: int = TAKE,
    self_name: str = "",
    self_priority: float | None = None,
    group_self_first: bool = False,
) -> list[dict]:
    """按库归一化后合并排序。

    bm25 的 score 是负数、越负越相关，且各库量纲不同（篇数、词频），
    所以先除以本库最负的那条（= 本库最佳）得到 0~1，再乘库级权重。

    排序优先级（从高到低）：
      1) 命中质量（跨库归一化后的 ratio × 自己库系数）
      2) 命中覆盖度（snippet 里被高亮的词种数，跨库可比，用来打破 1.0 平局）
      3) 库名、库内次序
    """
    weights = weights or {}
    priority = DEFAULT_SELF_PRIORITY if self_priority is None else _num(self_priority, DEFAULT_SELF_PRIORITY)
    self_key = (self_name or "").strip().lower()

    merged: list[dict] = []
    for item in found:
        if not item["ok"] or not item["results"]:
            continue
        lib = item["lib"]
        lib_name = lib.get("name") or lib.get("lib_name", "")
        weight = _num(weights.get(lib_name), 1.0)
        is_self = bool(self_key) and lib_name.strip().lower() == self_key
        best = min(_num(row.get("score")) for row in item["results"])
        for order, row in enumerate(item["results"]):
            score = _num(row.get("score"))
            ratio = (score / best) if best else 0.0
            boosted = ratio * (priority if is_self else 1.0) * weight
            merged.append(
                {
                    "lib_name": lib_name,
                    "lib_url": lib.get("url", ""),
                    "doc_count": lib.get("doc_count", 0),
                    "title": row.get("title", ""),
                    "path": row.get("path", ""),
                    "ext": row.get("ext", ""),
                    "snippet": row.get("snippet", ""),
                    "score": score,
                    "is_self": is_self,
                    "coverage": _term_coverage(row),
                    "rank": round(boosted, 4),
                    "order": order,
                }
            )
    # 排序：
    #   默认（group_self_first=false）：按 rank（已含自己库系数）→ coverage → 库名 → 库内次序，
    #     这样别人库的精准命中仍能压过自己库的弱命中。
    #   开启 group_self_first：自己的库整体排前面，组内再按 rank，
    #     适合「先看自己有没有，没有再看同事」的使用习惯。
    if group_self_first:
        merged.sort(key=lambda row: (0 if row.get("is_self") else 1,
                                     -row["rank"], -row.get("coverage", 0),
                                     row["lib_name"], row["order"]))
    else:
        merged.sort(key=lambda row: (-row["rank"], -row.get("coverage", 0), row["lib_name"], row["order"]))
    result = _dedupe(merged)[:take]
    annotate_cross_library_overlap(result)
    return result


def _norm_text(text: str) -> str:
    """去空格/标点、统一大小写，用来判断"两份是不是同一份文档"。"""
    return re.sub(r"[\W_]+", "", str(text or "").lower(), flags=re.UNICODE)


def _doc_key(row: dict) -> tuple[str, str, str]:
    """同一份文档被多个库收录时，标题、类型、文件名通常一模一样。

    故意只认这三样同时相等：宁可漏合并（多显示一条），也不要把标题相近的
    不同文档并掉——「计算书」「设计报告」这类标题在院里很常见。
    """
    return (
        _norm_text(row.get("title", "")),
        _norm_text(row.get("ext", "")),
        _norm_text(Path(str(row.get("path") or "")).name),
    )


def _dedupe(rows: list[dict]) -> list[dict]:
    """把重复文档折成一条：保留排名最高的，其余位置记进 copies。"""
    kept: list[dict] = []
    seen: dict[tuple[str, str, str], dict] = {}
    for row in rows:
        key = _doc_key(row)
        if not any(key):
            kept.append(row)
            continue
        first = seen.get(key)
        if first is None:
            row["copies"] = [{"lib_name": row["lib_name"], "path": row["path"]}]
            seen[key] = row
            kept.append(row)
        else:
            first["copies"].append({"lib_name": row["lib_name"], "path": row["path"]})
    return kept


# 具体工程数值（至少两位小数），用于判断两个库的命中是否在讲同一套数据。
# 选两位小数是因为「152.00」「154.38」这类特征水位/高程极少巧合重复，
# 而整数（年份、页码、条数）重复率高，容易误判。
_NUM_RE = re.compile(r"\d+\.\d{2}")


def _distinct_numbers(text: str) -> set[str]:
    return set(_NUM_RE.findall(text or ""))


def annotate_cross_library_overlap(rows: list[dict], min_shared: int = 2) -> None:
    """跨库内容重合提示（不改排序、不合并）。

    背景：不同人的库里可能有同一份报告的副本，但标题/路径不同，
    按「标题+类型+文件名」是折不到一起的。这里退一步，
    只在两条结果「共享 N 个以上具体小数数值」时打一个提示，
    让人和 AI 知道「另一个库里有内容相近的东西」，而不是完全没提到。

    阈值取 2：单个数值重复可能是巧合（如「10.30 米」），
    两个以上带小数的数值同时命中，基本就是同一套工程数据。
    """
    for i, a in enumerate(rows):
        a_nums = _distinct_numbers(a.get("snippet", ""))
        if len(a_nums) < min_shared:
            continue
        hints = []
        for j, b in enumerate(rows):
            if i == j:
                continue
            # 只看「不同库」之间：同库重复由 _dedupe 处理
            if (a.get("lib_name") or "") == (b.get("lib_name") or ""):
                continue
            shared = a_nums & _distinct_numbers(b.get("snippet", ""))
            if len(shared) >= min_shared:
                hints.append(
                    {
                        "lib_name": b.get("lib_name") or "?",
                        "title": b.get("title") or "",
                        "path": b.get("path") or "",
                        "shared_numbers": sorted(shared)[:6],
                        "shared_count": len(shared),
                    }
                )
        if hints:
            # 分享数值最多的排前面，最多列 3 条，避免刷屏
            hints.sort(key=lambda h: -h["shared_count"])
            a["cross_library_overlap"] = hints[:3]


# ---------------------------------------------------------------- 输出
def _num(value, default: float = 0.0) -> float:
    """复审第十轮 E-4：对端返回 "score": "x" / null 时不能让整次查询崩掉。"""
    try:
        return float(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return default


# 终端转义序列：CSI（清屏/改颜色）、OSC（改标题、OSC 52 写剪贴板、OSC 8 伪链接）、其余控制字符
_ESCAPE_RE = re.compile("\x1b\\[[0-?]*[ -/]*[@-~]|\x1b\\][^\x07\x1b]*(?:\x07|\x1b\\\\)|[\x00-\x08\x0b-\x1f\x7f]")


def _clip(text: str, limit: int = 220) -> str:
    """复审第十轮 E-4：先剥掉终端转义序列。片段来自别人的文档，是不可信数据，不能让它操纵查询人的终端。"""
    text = " ".join(_ESCAPE_RE.sub("", str(text)).split())
    return text if len(text) <= limit else text[: limit - 1] + "…"


def print_libraries(libraries: list[dict], source: str) -> None:
    online = [lib for lib in libraries if lib.get("online", True)]
    if not libraries:
        if source == "none":
            print("没有拿到任何库的名单：登记中心连不上，本地也没有缓存。")
            print('可以把中心地址写进 config.json（{"registry": "http://10.91.1.206:8769"}），或设环境变量 LANLIB_REGISTRY。')
        else:
            print("中心没有返回任何对你开放的库。")
            print("可能原因：库主人还没升级到会报告授权范围的版本、你不在对方的授权名单里、或对方暂停了共享。")
        return
    print(f"在线 {len(online)} / {len(libraries)} 个库（名单来源：{source}）")
    for lib in libraries:
        mark = "●" if lib.get("online", True) else "○"
        age = lib.get("age_seconds")
        if lib.get("online", True):
            age_text = f"，{int(age)} 秒前心跳" if isinstance(age, (int, float)) else ""
        else:
            age_text = "，已离线"
        print(f"  {mark} {lib.get('name') or '未命名'} · {lib.get('lib_name', '')} · {lib.get('doc_count', 0)} 篇{age_text}")
        print(f"     {lib.get('url', '')}")
    note = upgrade_note(libraries)
    if note:
        print(note)


def print_results(query: str, merged: list[dict], found: list[dict], libraries: list[dict]) -> None:
    online = [lib for lib in libraries if lib.get("online", True)]
    responded = [item for item in found if item["ok"]]
    if not merged:
        print(f"没有找到包含「{query}」的内容。")
        if any(item.get("fallback") for item in responded):
            print("（有库是短查询兜底命中的，可以再试更短的词。）")
        print(f"在线 {len(responded)}/{len(online)} 个库返回结果。")
        return
    print(f"「{query}」在 {len({m['lib_name'] for m in merged})} 个库里命中 {len(merged)} 条：\n")
    current = None
    index = 1
    for row in merged:
        if row["lib_name"] != current:
            current = row["lib_name"]
            tag = "（我自己的库）" if row.get("is_self") else ""
            print(f"【{current}】{row['doc_count']} 篇{tag} · {row['lib_url']}")
        print(f"  {index}. {row['title']}  ({row['ext']})")
        print(f"     {row['path']}")
        copies = row.get("copies") or []
        if len(copies) > 1:
            cross_lib = len({c["lib_name"] for c in copies}) > 1
            label = "同一份文档也被以下库收录" if cross_lib else "同一库内重复收录"
            print(f"     · {label}（共 {len(copies)} 处）：")
            for c in copies:
                cname = c["lib_name"] or "?"
                cpath = c.get("path") or ""
                mark = "  ← 本条" if cname == row["lib_name"] and cpath == row["path"] else ""
                print(f"         - {cname} · {cpath}{mark}")
        for hint in row.get("cross_library_overlap") or []:
            nums = "、".join(hint["shared_numbers"])
            print(
                f"     ↳ 【{hint['lib_name']}】的「{_clip(hint['title'], 30)}」"
                f"数值高度重合（{hint['shared_count']} 个：{nums}）"
            )
            print(f"       {hint['path']}")
        print(f"     {_clip(row['snippet'])}")
        index += 1
    print()
    for item in found:
        if not item["ok"]:
            print(f"  （{item['lib'].get('name', '?')} 未响应：{item['error']}）")
    print(f"在线 {len(responded)}/{len(online)} 个库返回结果；同一库内按相关度，跨库做了归一化。")
    print("只给片段和路径，不含原文；要某篇里的表格用：tables --lib <库主人> --path <路径>")


def _shared_lib_names(lib: dict) -> list[str]:
    """第九轮 #8c：中心每台机器只发一条公告，lib_name 只带第一个共享库，lib_names 带全部（';' 分隔）。
    点名「--lib <库主>」是要查这个人的库，不能只剩第一个。"""
    names: list[str] = []
    for part in str(lib.get("lib_names") or "").split(";"):
        part = part.strip()
        if part and part not in names:
            names.append(part)
    first = (lib.get("lib_name") or lib.get("name") or "").strip()
    if first and first not in names:
        names.insert(0, first)
    return names


def _expand_named_libraries(libraries: list[dict]) -> list[dict]:
    out: list[dict] = []
    for lib in libraries:
        names = _shared_lib_names(lib)
        if len(names) <= 1:
            out.append(lib)
            continue
        for name in names:
            copy = dict(lib)
            copy["lib_name"] = name
            out.append(copy)
    return out


def _lib_param(lib: dict) -> str:
    """服务端 /api/search 的 lib 参数：优先库名（lib_name），其次主人名。

    服务端按 profile.Id 或 profile.Name 匹配；对不上就退化成查全部可读库，
    此时审计 scope 落空 → 库主看不到这条细节（fail-closed，宁可少暴露）。
    """
    return (lib.get("lib_name") or lib.get("name") or "").strip()


# ---------------------------------------------------------------- 命令
def cmd_libs(args) -> int:
    name = personal_name()
    libraries, source = fetch_libraries(name)
    local = local_libraries()
    if local:
        libraries = merge_local_first(local, libraries)
        source = source + "+local" if source != "none" else "local"
    if args.json:
        print(
            json.dumps(
                {
                    "source": source,
                    "viewer": name,
                    "latest_version": _LATEST.get("version", ""),
                    "libraries": libraries,
                },
                ensure_ascii=False,
                indent=2,
            )
        )
    else:
        print_libraries(libraries, source)
    return 0 if libraries else 3


def cmd_search(args) -> int:
    query = args.query.strip()
    if not query:
        print("请给一个查询词。", file=sys.stderr)
        return 2
    cfg = load_config()
    name = personal_name()
    libraries, source = fetch_libraries(name)
    # 本机自己的库排在前面（含"仅本机自用"）——这些库从不向中心登记，只在本人机器上可查
    local = local_libraries()
    if local:
        libraries = merge_local_first(local, libraries)
        source = source + "+local" if source != "none" else "local"
    if args.lib:
        libraries = [
            lib
            for lib in libraries
            if args.lib in (lib.get("name") or "") or args.lib in (lib.get("lib_name") or "")
        ]
        if not libraries:
            print(f"没找到叫「{args.lib}」的库（在线名单里没有）。", file=sys.stderr)
            return 3
    if args.lib:
        # 第九轮 #8c：点名的是「库主」，把他共享的每一个库都各查一次（每个库一次请求、各带各的 lib）
        libraries = _expand_named_libraries(libraries)
    explicit = bool(args.lib)
    if explicit and not args.json and not getattr(args, "quiet_notice", False):
        print(
            "（点名查询：库主会看到是你的姓名和这次查询词；不带 --lib 的泛搜库主看不到查询人）",
            file=sys.stderr,
        )
    found = search_all(libraries, query, name=name, per_lib=args.per_lib, explicit_lib=explicit)
    merged = merge(
        found,
        weights=cfg.get("weights") or {},
        take=args.take,
        self_name=name,
        self_priority=cfg.get("self_priority"),
        group_self_first=bool(cfg.get("group_self_first", False)),
    )
    if args.json:
        payload = {
            "query": query,
            "source": source,
            "libraries": len(libraries),
            "answered": sum(1 for item in found if item["ok"]),
            "results": merged,
            "failures": [{"lib": item["lib"].get("name"), "error": item["error"]} for item in found if not item["ok"]],
        }
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return 0 if merged else 4
    print_results(query, merged, found, libraries)
    return 0 if merged else 4


def cmd_tables(args) -> int:
    libraries, _source = fetch_libraries(personal_name())
    match = [
        lib for lib in libraries if args.lib in (lib.get("name") or "") or args.lib in (lib.get("lib_name") or "")
    ]
    if not match:
        print(f"没找到叫「{args.lib}」的库。", file=sys.stderr)
        return 3
    path = args.path

    def _fetch(path_arg: str) -> dict:
        params = {"path": path_arg}
        personal = personal_name()
        if personal:
            params["name"] = personal
        url = urllib.parse.urljoin(match[0]["url"], "api/tables") + "?" + urllib.parse.urlencode(params)
        return _get_json(url, timeout=5.0)

    try:
        try:
            payload = _fetch(path)
        except urllib.error.HTTPError as exc:
            # 最常见的手误：--path 漏了 .md 后缀（索引里的路径都带它）。补一次就够，别再让用户重跑。
            if exc.code != 404 or path.endswith(".md"):
                raise
            path += ".md"
            payload = _fetch(path)
    except urllib.error.HTTPError as exc:
        print(f"取表格失败：HTTP {exc.code}（路径不在这个库的索引里？）", file=sys.stderr)
        return 4
    except (OSError, ValueError, urllib.error.URLError) as exc:
        print(f"取表格失败：{exc.__class__.__name__}", file=sys.stderr)
        return 4
    if args.json:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return 0
    tables = payload.get("tables", [])
    print(f"{match[0].get('name')} 的库 · {path} · {len(tables)} 张表")
    for n, table in enumerate(tables, 1):
        context = table.get("context") or ""
        print(f"\n表 {n}：{context}" if context else f"\n表 {n}")
        print(table.get("markdown") or table.get("text") or "")
    return 0


def cmd_whoami(args) -> int:
    path = data_dir() / "identity.txt"
    if args.set is not None:
        path.write_text(args.set.strip(), encoding="utf-8")
        print(f"已记下：{args.set.strip() or '（空，将匿名查询）'} → {path}")
        return 0
    current = personal_name()
    print(f"当前身份：{current or '（未登记，查询时匿名）'}")
    print(f"文件：{path}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="query.py", description="查院内的共享资料库（只返回片段与表格）")
    sub = parser.add_subparsers(dest="command", required=True)

    libs = sub.add_parser("libs", help="列出在线的库")
    libs.add_argument("--json", action="store_true")
    libs.set_defaults(func=cmd_libs)

    search = sub.add_parser("search", help="全院一起查")
    search.add_argument("query")
    search.add_argument("--lib", help="只查某个人的库（名字的一部分也行）")
    search.add_argument("--per-lib", type=int, default=PER_LIB_LIMIT, dest="per_lib")
    search.add_argument("--take", type=int, default=TAKE)
    search.add_argument("--json", action="store_true")
    search.set_defaults(func=cmd_search)

    tables = sub.add_parser("tables", help="取某篇文档里的表格")
    tables.add_argument("--lib", required=True)
    tables.add_argument("--path", required=True, help="搜索结果里那条相对路径")
    tables.add_argument("--json", action="store_true")
    tables.set_defaults(func=cmd_tables)

    whoami = sub.add_parser("whoami", help="登记/查看自己的名字（可选）")
    whoami.add_argument("--set", default=None)
    whoami.set_defaults(func=cmd_whoami)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
