#!/usr/bin/env python
"""lan-lib-search：查院里的共享资料库（只回片段与表格，绝不给原文）。

只依赖标准库（设计 §8 / D6）：同事机器上不一定有第三方包，pip 也不一定通。

用法：
    python query.py search 马斯京根                  # 先自己的库，再同事的库
    python query.py search 马斯京根 --scope self     # 只查本机自己的库
    python query.py search 马斯京根 --scope others   # 只查同事共享的库
    python query.py search 马斯京根 --dir 2026年项目 # 只在本机自己的库里按子目录过滤
    python query.py search 马斯京根 --lib 张三       # 只查某位同事的库
    python query.py tables --doc <doc_ref>           # 按不透明句柄取表（推荐）
    python query.py tables --lib 张三 --doc <doc_ref>
    python query.py tables --path "某文档.docx.md"    # 兼容旧写法（仅本人/管理员可用）
    python query.py bind --name 张三 --code 123456   # 办公 Wi-Fi：用 6 位激活码换只读凭据
    python query.py libs                             # 看有哪些库在线（排障用）
    python query.py whoami                           # 看脚本认到的是谁、怎么认的（首行对比中心最新版本）
    python query.py selfupdate                       # 从登记中心自助更新本 skill（--check 只看不下更）

版本检查（v3.3）：每次运行在后台静默向中心核对 skill 版本（GET /api/v2/hub/skill/version，
结果缓存 1 小时，最多拖慢 1.5 秒，正常路径不发请求），只在**落后**或**内容不一致**时于结果末尾
（stderr）提醒一行；LANLIB_NO_VERSION_CHECK=1 或 config.json 的 version_check:false 可关闭，
LANLIB_VERSION_CHECK=1 强制开启。判定用「版本号 + 内容指纹」：指纹 = UTF-8 解码（非法字节按 U+FFFD）
→ 去掉开头一个 BOM → CRLF/CR 统一成 LF → SHA-256，与中心逐字一致。

两条通道（自动选择，不用配置）：
1) **本机装了 LanDocShare 且正在运行** → 走本机回环通道（127.0.0.1 上的窗口服务）。
   自动继承本机登录身份、本机私有库（含「仅本机自用」）、ECDSA 签名与全部脱敏规则；
   查到的自己库强制标记为「我的」。本机私有库可以带目录路径看。
2) **本机没有 LanDocShare（纯 Skill 用户）** → 走登记中心的单跳只读代理
   （/api/v2/hub/skill/whoami|libs|search|tables）。中心代你去问各同事库，
   回给你的只有「库主人 + 纯文件名 + doc_ref」，**绝不下发任何同事的内网 IP/端口/目录**。
   身份：单位办公有线固定 IP 自动认人（零输入）；办公 Wi-Fi 用 `bind` 换一把只读令牌。
   老中心（不认识 /api/v2/hub/skill/*）会自动回退到旧的直连模式。

隐私与安全约定：
- 泛搜（不带 --lib）只告诉服务端查询词，库主看不到查询人；点名查询库主能看到姓名与查询词。
- 所有请求都**绕过系统代理**（ProxyHandler({})）：Clash 之类的代理会劫持内网/回环请求并可能拿走令牌。
- 本机管理令牌只会发往由本机 .landoc-ready / workspace.json 确认的 127.0.0.1:<port>，
  绝不因为「中心名单里某条写了 local:true」就带令牌——那是外部可控数据。
- selfupdate 只接受 zip 内 lan-lib-search/ 下的普通文件（拒绝 .. 段 / 绝对路径 / 反斜杠 / 盘符），
  绝不覆盖 scripts/config.json；新 query.py 只做 UTF-8 严格解码与 compile() 语法检查，**绝不执行**；
  证书失败绝不降级（退出码 5），中心是明文 http 且非回环地址时必须加 --allow-http。
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import ipaddress
import io
import json
import os
import re
import subprocess
import sys
import threading
import time
import ssl
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

# 默认登记中心：**不写死任何真实院内地址**。按以下优先级取：
#   LANLIB_REGISTRY 环境变量 > %LOCALAPPDATA%\lan-lib-search\config.json 的 registry >
#   scripts/config.json（中心 /skill.zip 下发时写入）
DEFAULT_REGISTRY = ""
# v1.3.2 #5：Skill 自身版本号。whoami 会打印它，同事一眼就能确认自己手上的脚本是不是最新的。
# v3.3 规矩：改 scripts/query.py 或 SKILL.md 必须同步升它——中心按「版本号 + 内容指纹」判定是否落后，
# 只改内容不升版本号会被判成「内容不一致」并提醒 selfupdate。
SKILL_VERSION = "3.6"
# ---- 版本检查 / selfupdate（v3.3）----
SKILL_RELEASE_ENDPOINT = "/api/v2/hub/skill/version"   # 中心新增：无需身份，返回 skillVersion / skillDigest
SKILL_ZIP_PATH = "/skill.zip"
RELEASE_CACHE_FILE = "skill_release.json"
RELEASE_TTL_OK_S = 3600.0        # ok / unsupported：1 小时内不再问
RELEASE_TTL_FAIL_S = 600.0       # unreachable / ssl：10 分钟后再试
VERSION_CHECK_BUDGET_S = 1.5     # main() 结束时最多等后台线程这么久（从 main 启动算起），超时不提醒
VERSION_FETCH_TIMEOUT_S = 1.2    # 后台版本检查的请求超时
WHOAMI_VERSION_TIMEOUT_S = 3.0   # whoami 是诊断命令：实时查、说清楚
SELFUPDATE_TIMEOUT_S = 15.0      # 下载 skill.zip
SKILL_ZIP_MAX_BYTES = 16 * 1024 * 1024
SKILL_ZIP_ENTRY_MAX_BYTES = 4 * 1024 * 1024
SKILL_SCRIPT_MAX_BYTES = 2 * 1024 * 1024
SKILL_PACKAGE_PREFIX = "lan-lib-search/"
SKILL_CONFIG_ENTRY = "lan-lib-search/scripts/config.json"   # 绝不覆盖
SKILL_SCRIPT_ENTRY = "lan-lib-search/scripts/query.py"
SKILL_DOC_ENTRY = "lan-lib-search/SKILL.md"
# 与中心端 RegistryHubService.SkillVersionPattern 逐字一致（行首、区分大小写、只认双引号）：
# 两端对同一个文件解析出的版本号必须相同，否则「版本号 + 指纹」的判定在两端会得出不同结论。
_SKILL_VERSION_RE = re.compile(r'^SKILL_VERSION\s*=\s*"([^"]+)"', re.M)
PER_LIB_LIMIT = 8
TAKE = 20
TIMEOUT = 3.0
TIMEOUT_MIN = 2.0
TIMEOUT_MAX = 6.0
PROBE_SECONDS = 120.0
# 并发扇出的库数。库多了要抬高（12 并发时 60 个库要跑 5 批，实测 747 ms；
# 32 并发同样 60 个库 268 ms）。可用环境变量 LANLIB_WORKERS 覆盖，上限 64。
WORKERS = max(1, min(64, int(os.environ.get("LANLIB_WORKERS") or 32)))

SKILL_TOKEN_HEADER = "X-LanDoc-Skill-Token"
ADMIN_TOKEN_HEADER = "X-LanDoc-Admin"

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
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
        except (OSError, ValueError):
            continue
    return {}


def save_config_patch(patch: dict) -> Path:
    """把少量键合并进用户级 config.json（不动中心下发的 scripts/config.json）。"""
    path = data_dir() / "config.json"
    current: dict = {}
    try:
        loaded = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(loaded, dict):
            current = loaded
    except (OSError, ValueError):
        current = {}
    current.update(patch)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(current, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp, path)
    return path


def _registry_url_problem(url: str) -> str:
    """P2-6：登记中心地址白名单（http/https + 主机非空）。返回空串表示没问题。"""
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        return "登记中心地址无法解析"
    if parts.scheme not in ("http", "https"):
        return "登记中心地址协议只允许 http/https（当前：%s）" % (parts.scheme or "空")
    if not (parts.hostname or "").strip():
        return "登记中心地址缺少主机"
    return ""


def registry_url(cfg: dict | None = None) -> str:
    cfg = cfg if cfg is not None else load_config()
    value = os.environ.get("LANLIB_REGISTRY") or cfg.get("registry") or DEFAULT_REGISTRY
    value = str(value).rstrip("/")
    if not value:
        return ""
    # P2-6：中心地址只接受 http/https 且主机非空。ftp://、「host:port 忘写 scheme」之类的
    # 配置直接报错退出——绝不带着一个会被拼出意外请求的地址去发查询词与姓名。
    problem = _registry_url_problem(value)
    if problem:
        print(f"{problem}（LANLIB_REGISTRY / config.json 的 registry）：{value}", file=sys.stderr)
        raise SystemExit(2)
    # 复审第十轮 E-4：中心已是 HTTPS（v1.2.0 起），仍配明文 http:// 时查询词与姓名在网内裸奔——只警告，不替用户改配置
    if value.lower().startswith("http://") and not _PLAIN_HTTP_WARNED:
        _PLAIN_HTTP_WARNED.append(True)
        print(
            "警告：登记中心走的是明文 HTTP（%s），查询词与姓名未加密；建议改成 https:// 并在 config.json 填 hub_cert_sha256。" % value,
            file=sys.stderr,
        )
    return value


_PLAIN_HTTP_WARNED: list[bool] = []


# ---------------------------------------------------------------- HTTP（全部绕过系统代理）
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
        # P2-6：按 (hostname, port) 比对，不再只比主机名——同一主机的其它端口可能是
        # 另一个服务（比如各知识库节点），不该套用中心的证书指纹。
        try:
            hub_hp = _host_port(registry_url(cfg))
            url_hp = _host_port(url)
        except (ValueError, TypeError):
            hub_hp = url_hp = ("", 0)
        if url_hp[0] and hub_hp[0] and url_hp != hub_hp:
            return None
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    def _pin(host: str, der: bytes) -> bool:
        return hashlib.sha256(der).hexdigest() == pinned

    ctx.verify_mode = ssl.CERT_NONE
    ctx.verify_flags = 0

    # Python 的 ssl 没有 OpenSSL 那样的 verify callback，这里手工完成：
    # 先不校验拿到对端证书，比对指纹，再自行判断。urllib 不做第二次握手，
    # 所以这个 ctx 的校验结果就是最终结果。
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


def _host_port(url: str) -> tuple[str, int]:
    """P2-6：取 (主机名小写, 有效端口)——端口缺省时按 scheme 默认值（http=80 / https=443）补齐。

    端口写法非法时 urlsplit.port 会抛 ValueError，由调用方负责捕获。
    """
    parts = urllib.parse.urlsplit(str(url or ""))
    host = (parts.hostname or "").strip().lower().strip("[]")
    port = parts.port
    if port is None:
        port = 443 if parts.scheme == "https" else 80
    return host, int(port)


class _SameOriginRedirect(urllib.request.HTTPRedirectHandler):
    """复审第十轮 E-4 / P2-6：重定向只允许同 (主机, 端口)、同协议（或 http→https）升级；
    带 X-LanDoc-Admin / X-LanDoc-Skill-Token 的请求**一律不跟随** 3xx——令牌跟着重定向走会被带到别处。"""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001, D401
        # P2-6：带令牌头的请求禁止自动重定向。返回 None 时 urllib 会把该 3xx 响应原样
        # 以 HTTPError 抛给调用方（不发起对新地址的请求），所有调用方都已按 HTTP 错误处理。
        sent = {k.lower() for k in {**getattr(req, "unredirected_hdrs", {}), **getattr(req, "headers", {})}}
        if ADMIN_TOKEN_HEADER.lower() in sent or SKILL_TOKEN_HEADER.lower() in sent:
            return None
        old, new = urllib.parse.urlsplit(req.full_url), urllib.parse.urlsplit(newurl)
        try:
            same_origin = _host_port(req.full_url) == _host_port(newurl)
        except (ValueError, TypeError):
            raise urllib.error.URLError("重定向地址无法解析：" + newurl)
        scheme_ok = new.scheme in ("http", "https") and (new.scheme == "https" or new.scheme == old.scheme)
        if not same_origin or not scheme_ok:
            raise urllib.error.URLError("拒绝跨主机/跨端口/降级重定向：" + newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


# P1-13：**所有** opener 都必须显式挂一个空 ProxyHandler。
# 否则 Clash / 系统代理会把 127.0.0.1 与内网 10.x 请求也劫持走（实测回环不生效、令牌被第三方看见）。
_NO_PROXY = urllib.request.ProxyHandler({})
_OPENER = urllib.request.build_opener(_NO_PROXY, _SameOriginRedirect)


def _make_opener(ctx=None) -> urllib.request.OpenerDirector:
    handlers: list = [_NO_PROXY, _SameOriginRedirect]
    if ctx is not None:
        handlers.append(urllib.request.HTTPSHandler(context=ctx))
    return urllib.request.build_opener(*handlers)


def _is_ssl_error(exc: BaseException) -> bool:
    """是不是「SSL 证书校验失败」：裸 ssl.SSLError，或 reason 为 ssl.SSLError 的 urllib.error.URLError。"""
    reason = getattr(exc, "reason", None)
    return isinstance(exc, ssl.SSLError) or isinstance(reason, ssl.SSLError)


def _abort_on_ssl_error(exc: BaseException) -> None:
    """P2-6：识别「SSL 证书校验失败」并立即报错退出（非 0），绝不静默降级。

    要拦两类：裸 ssl.SSLError，以及 reason 为 ssl.SSLError 的 urllib.error.URLError。
    证书对不上往往意味着有人在中间冒充中心/库；此时把查询词与姓名发往「降级后的
    24h 缓存名单或旧直连地址」等于把身份送给冒充者，所以宁可终止也不降级。
    调用方必须把本函数放在 except 的**最前面**（在任何「失败降级到缓存」之前）。
    """
    if not _is_ssl_error(exc):
        return
    print(
        f"与登记中心/库的 HTTPS 连接证书校验失败（{_clean(str(getattr(exc, 'reason', None) or exc), 160)}）。"
        "为防中间人窃听查询词与姓名，本次拒绝降级到缓存/旧直连模式，直接终止。",
        file=sys.stderr,
    )
    raise SystemExit(5)


def _get_json(url: str, timeout: float = TIMEOUT, headers: dict | None = None) -> dict:
    """任意来源的 GET（中心/同事库）。永远不走系统代理。"""
    opener = _OPENER
    if url.lower().startswith("https://"):
        ctx = _ssl_context(url)
        if ctx is not None:
            opener = _make_opener(ctx)
    req = urllib.request.Request(url, headers=headers or {})
    with opener.open(req, timeout=timeout) as resp:  # noqa: S310 - 内网地址
        return json.loads(resp.read(MAX_RESPONSE_BYTES + 1).decode("utf-8") or "{}")


def _local_get_json(path_and_query: str, timeout: float = 2.0, with_admin: bool = True) -> dict:
    """**只**用于本机回环服务：地址由本机 .landoc-ready / workspace.json 决定，绝不来自外部数据。

    这样 X-LanDoc-Admin 令牌只可能发给 127.0.0.1:<本机真实端口>，
    外部条目即便伪造 local:true 也拿不到令牌（P1-6）。
    """
    node = local_node(with_secret=with_admin)
    if not node:
        raise OSError("本机没有可用的 LanDocShare 回环服务")
    url = f"http://127.0.0.1:{node['port']}{path_and_query}"
    headers = {}
    if with_admin and node.get("token"):
        headers[ADMIN_TOKEN_HEADER] = node["token"]
    opened = _get_json(url, timeout=timeout, headers=headers)
    if not isinstance(opened, dict):
        raise ValueError("本机服务返回的不是 JSON 对象")
    return opened


def _cache_path(name: str) -> Path:
    """按身份分缓存：换了姓名不能拿别人的可见库清单。

    姓名的哈希只用来分文件，不把姓名写进文件名（避免中文/特殊字符）。
    """
    if not name:
        return data_dir() / "cache_libraries.json"
    digest = hashlib.sha256(name.encode("utf-8")).hexdigest()[:12]
    return data_dir() / f"cache_libraries_{digest}.json"


# P3-1：最近一次搜索的 doc_ref → 库 缓存（本机数据目录）。只给 --doc 不给 --lib 时，
# tables 用它反查所属库，让 hub 通道也能无缝取表，不用翻回搜索结果抄库名。
LAST_REFS_FILE = "last_search_refs.json"
LAST_REFS_MAX = 500
LAST_REFS_TTL = 30 * 86400


def _ref_time(value) -> float:
    """缓存文件可能被手改/截断，saved_at 解析失败按 0（过期）处理，绝不让查询崩掉。"""
    try:
        return float(value)
    except (TypeError, ValueError):
        return 0.0


def remember_search_refs(rows: list[dict]) -> None:
    """把一次搜索命中的 doc_ref→(lib_name/lib_key/lib_id/path) 映射记进本机缓存（失败不影响查询）。"""
    if not rows:
        return
    path = data_dir() / LAST_REFS_FILE
    refs: dict = {}
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(raw, dict) and isinstance(raw.get("refs"), dict):
            refs = raw["refs"]
    except (OSError, ValueError):
        refs = {}
    now = time.time()
    for row in rows:
        ref = str(row.get("doc_ref") or "").strip()
        if not ref:
            continue
        refs[ref] = {
            "lib_name": str(row.get("lib_name") or ""),
            "lib_key": str(row.get("lib_key") or ""),
            "lib_id": str(row.get("lib_id") or row.get("lib_key") or ""),
            "path": str(row.get("path") or ""),
            "title": str(row.get("title") or ""),
            "is_self": bool(row.get("is_self")),
            "saved_at": now,
        }
    # 只留最近 N 条（清掉过期项），避免经年累月无限膨胀
    keep = [(k, v) for k, v in refs.items()
            if isinstance(v, dict) and now - _ref_time(v.get("saved_at")) < LAST_REFS_TTL]
    keep.sort(key=lambda kv: _ref_time(kv[1].get("saved_at")), reverse=True)
    try:
        tmp = path.with_suffix(".tmp")
        tmp.write_text(
            json.dumps({"saved_at": now, "refs": dict(keep[:LAST_REFS_MAX])},
                       ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        os.replace(tmp, path)
    except OSError:
        pass  # 记不下来不影响本次查询


def lookup_search_ref(doc_ref: str) -> dict:
    """反查 doc_ref 属于哪个库（lib_name/lib_key/lib_id/path）。没有/过期/解析失败返回空 dict。"""
    ref = str(doc_ref or "").strip()
    if not ref:
        return {}
    try:
        raw = json.loads((data_dir() / LAST_REFS_FILE).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if not isinstance(raw, dict) or not isinstance(raw.get("refs"), dict):
        return {}
    entry = raw["refs"].get(ref)
    if not isinstance(entry, dict):
        return {}
    if time.time() - _ref_time(entry.get("saved_at")) > LAST_REFS_TTL:
        return {}
    return entry


def fetch_libraries(name: str = "") -> tuple[list[dict], str]:
    """取在线库清单（旧直连模式）。返回 (libraries, 来源)，来源是 registry / cache+health / none。

    带上 name 后，中心只返回"这个姓名/IP 有权限访问"的库；匿名则只按来源 IP。
    """
    cache_path = _cache_path(name)
    params = {"name": name} if name else {}
    base = registry_url()
    if not base:
        return [], "none"
    url = base + "/libraries" + ("?" + urllib.parse.urlencode(params) if params else "")
    try:
        payload = _get_json(url, timeout=3.0)
        libraries = payload.get("libraries", [])
        _LATEST["version"] = str(payload.get("latest_version") or "")
        payload["_fetched_at"] = time.time()
        cache_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        return libraries, "registry"
    except Exception as exc:  # noqa: BLE001
        # P2-6：证书类失败要在任何「失败降级到缓存」逻辑之前拦截——
        # 静默落回 24h 缓存等于把查询词导向一份可能被投毒的名单。
        _abort_on_ssl_error(exc)
        if not isinstance(exc, (OSError, ValueError, urllib.error.URLError)):
            raise
        if isinstance(exc, urllib.error.HTTPError) and 400 <= exc.code < 500:
            # 服务器明确拒绝时不探活缓存名单，也不向旧地址发送检索。
            return [], f"registry-{exc.code}"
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
    if not libraries:
        return libraries
    with ThreadPoolExecutor(max_workers=min(WORKERS, len(libraries))) as pool:
        states = list(pool.map(lambda lib: _health_state(lib.get("url", "")), libraries))
    for lib, state in zip(libraries, states):
        lib["health"] = state
        # HTTP 拒绝证明服务有响应。探活超时或协议错误只代表状态未知。
        lib["online"] = True if state in ("ok", "auth", "forbidden", "rate_limited") else None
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


def _error_type(exc) -> str:
    if isinstance(exc, urllib.error.HTTPError):
        return {401: "auth", 403: "forbidden", 409: "ambiguous", 429: "rate_limited"}.get(exc.code, "http")
    reason = getattr(exc, "reason", exc)
    if isinstance(reason, TimeoutError):
        return "timeout"
    if isinstance(reason, (ConnectionError, OSError)):
        return "connection"
    return "invalid_response"


def _health_state(url: str, timeout: float = 1.5) -> str:
    if not url or _library_url_problem(url):
        return "unknown"
    try:
        _get_json(urllib.parse.urljoin(url, "api/health"), timeout=timeout)
        return "ok"
    except (OSError, ValueError, urllib.error.URLError) as exc:
        _abort_on_ssl_error(exc)
        return _error_type(exc)


def _health_ok(url: str, timeout: float = 1.5) -> bool:
    return _health_state(url, timeout) == "ok"


# ---------------------------------------------------------------- 本机节点
def _lan_share_home() -> Path:
    # LANDOC_HOME 可覆盖：测试/多实例排查时指向别处，免得读到真实安装的那一份
    override = os.environ.get("LANDOC_HOME")
    if override:
        return Path(override)
    return Path(os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")) / "LanDocShare"


def _read_json_file(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _int_or_zero(value) -> int:
    """宽松转 int；转不了给 0（P1-5b 的 pid 核对用，0 表示「没有/不可信」）。"""
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return 0


def _port_from_url(value) -> int:
    try:
        parsed = urllib.parse.urlsplit(str(value or ""))
        if parsed.port:
            return int(parsed.port)
    except (ValueError, TypeError):
        pass
    return 0


def local_node(with_secret: bool = True) -> dict:
    """本机 LanDocShare 的回环服务信息：端口、本机管理令牌、库主姓名。

    端口优先取 `.landoc-ready`（程序启动后写的就绪标记，含真实回环端口——
    HTTPS 共享模式会顺延到 8765，光读 workspace.json 会连错端口）；
    回退 workspace.json 的 port。
    读不到（没装程序 / 从没启动过 / 不是本用户）就返回空 dict。
    令牌只在内存里用于向 127.0.0.1 发请求，不落盘、不打印。
    """
    home = _lan_share_home()
    ready = _read_json_file(home / ".landoc-ready")
    ws = _read_json_file(home / "workspace.json")

    port = 0
    for key in ("localPort", "local_port", "port"):
        try:
            port = int(ready.get(key) or 0)
        except (TypeError, ValueError):
            port = 0
        if port > 0:
            break
    if port <= 0:
        port = _port_from_url(ready.get("localUrl") or ready.get("url"))
    if port <= 0:
        try:
            port = int(ws.get("port") or 0)
        except (TypeError, ValueError):
            port = 0
    if port <= 0:
        port = 8766

    owner = str(ws.get("ownerName") or "").strip() or str(ready.get("ownerName") or "").strip()
    node: dict = {"port": port, "owner": owner, "token": ""}
    if with_secret:
        ident = _read_json_file(home / "node_identity.json")
        token = str(ident.get("LocalAdminToken") or "").strip()
        if not token:
            return {}
        node["token"] = token
    elif not with_secret:
        # 不读令牌时也必须确认「本机确实装了程序」：没有身份文件就当没有本机节点
        if not (home / "node_identity.json").exists():
            return {}
    return node


def _local_installed() -> bool:
    """本机装过 LanDocShare 吗？身份文件或就绪标记任一存在即算。

    P1-5b 用它区分「装了但没在跑」（--scope self 要硬报错）与「压根没装」（纯 Skill，软提示）。
    """
    home = _lan_share_home()
    return (home / "node_identity.json").exists() or (home / ".landoc-ready").exists()


def local_available(timeout: float = 0.3) -> bool:
    """本机桌面端是否**真的**在跑（P1-5b）。探活超时可注入（默认 0.3 秒），便于测试。

    以前只看 `.landoc-ready` 文件在不在——那是上次启动留下的，程序崩了它照样在，
    检索会打到死端口上静默失败。现在要求：
      1) 本机身份齐全（node_identity.json → 管理令牌；端口来自 .landoc-ready / workspace.json）；
      2) 对 http://127.0.0.1:<localPort>/api/health 做**无令牌** GET 探活（绝不带管理令牌出去），
         返回 JSON 的 service 必须等于 "landoc"；
      3) 就绪文件带 pid 且探活响应也带 pid 时两者必须一致（端口被别的进程占用时能识破）；
         探活响应不带 pid（老版本桌面端）时无从核对，以「探活成功 + service==landoc」为准。
    连接拒绝 / 超时 / 非 200 / JSON 解析失败 / service 不符 → False，调用方自动回退 hub 通道。
    所有异常统一吞掉，探活绝不把整个脚本带崩。
    """
    node = local_node(with_secret=True)
    if not node:
        return False
    try:
        health = _get_json(f"http://127.0.0.1:{node['port']}/api/health", timeout=timeout)
    except Exception:  # noqa: BLE001  URLError/TimeoutError/OSError/ValueError 一律按「不在跑」处理
        return False
    if not isinstance(health, dict) or str(health.get("service") or "") != "landoc":
        return False
    ready = _read_json_file(_lan_share_home() / ".landoc-ready")
    ready_pid = _int_or_zero(ready.get("pid"))
    health_pid = _int_or_zero(health.get("pid"))
    if ready_pid and health_pid and ready_pid != health_pid:
        return False
    return True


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
        payload = _local_get_json("/api/v2/admin/dashboard", timeout=1.5)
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


# ---------------------------------------------------------------- Skill 只读凭据（纯 Skill 通道）
_SKILL_TOKEN_FILE = "skill_token.json"


def _dpapi_protect(text: str) -> str | None:
    """Windows 上用 DPAPI 加密（绑当前用户）。失败返回 None，由调用方退回明文文件。

    P2-5：中文原文（姓名「张三丰」等）直接过 stdin，会在 cp1252/GBK 控制台编码下崩
    UnicodeEncodeError/UnicodeDecodeError。现在两侧只传**纯 ASCII 的 Base64**：
    Python 编 UTF-8 → Base64 → stdin；PowerShell 解 Base64 → bytes → UTF8 解码 →
    ProtectedData.Protect → 结果 bytes → Base64 → stdout（纯 ASCII）；Python 收后直接存。
    脚本作为单个 argv 元素传给 powershell（不经 shell），单引号无需再转义。
    """
    if os.name != "nt":
        return None
    script = (
        "Add-Type -AssemblyName System.Security;"
        "$t=[Console]::In.ReadToEnd().Trim();"
        "$b=[Convert]::FromBase64String($t);"
        "$s=[Text.Encoding]::UTF8.GetString($b);"
        "$p=[Security.Cryptography.ProtectedData]::Protect([Text.Encoding]::UTF8.GetBytes($s),$null,'CurrentUser');"
        "[Console]::Out.Write([Convert]::ToBase64String($p))"
    )
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
             "-Command", script],
            input=base64.b64encode(text.encode("utf-8")).decode("ascii"),
            capture_output=True, text=True, encoding="ascii", errors="strict", timeout=15,
        )
        if proc.returncode != 0:
            return None
        out = (proc.stdout or "").strip()
        if not out or not out.isascii():  # P2-5：输出混进非 ASCII 一律视为失败，绝不外抛
            return None
        return out
    except Exception:  # noqa: BLE001  P2-5：OSError/SubprocessError/UnicodeError 统一吞掉，绝不外抛
        return None


def _dpapi_unprotect(b64: str) -> str | None:
    """读回 DPAPI 凭据（P2-5：与 _dpapi_protect 对称，全程纯 ASCII Base64）。"""
    if os.name != "nt":
        return None
    script = (
        "Add-Type -AssemblyName System.Security;"
        "$t=[Console]::In.ReadToEnd().Trim();"
        "$p=[Security.Cryptography.ProtectedData]::Unprotect([Convert]::FromBase64String($t),$null,'CurrentUser');"
        "$s=[Text.Encoding]::UTF8.GetString($p);"
        "[Console]::Out.Write([Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($s)))"
    )
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
             "-Command", script],
            input=str(b64 or ""),
            capture_output=True, text=True, encoding="ascii", errors="strict", timeout=15,
        )
        if proc.returncode != 0:
            return None
        out = (proc.stdout or "").strip()
        if not out or not out.isascii():  # P2-5：输出混进非 ASCII 一律视为失败
            return None
        return base64.b64decode(out).decode("utf-8")
    except Exception:  # noqa: BLE001  P2-5：统一吞掉（含 UnicodeError/BinasciiError）
        return None


def _harden_file_acl_windows(path: Path) -> None:
    """P3-7：Windows 下尽力把文件 ACL 收紧为仅当前用户可读（禁继承、只留本人完全控制）。

    os.chmod 在 Windows 上只能切只读位，真正要靠 icacls。这步**非致命**：精简系统里
    icacls 可能缺失、域环境可能拒绝改 ACL，任何失败都静默放过，绝不影响绑定流程。
    """
    if os.name != "nt":
        return
    user = (os.environ.get("USERNAME") or "").strip()
    if not user:
        return
    try:
        subprocess.run(
            ["icacls", str(path), "/inheritance:r", "/grant:r", f"{user}:F"],
            capture_output=True, timeout=10, check=False,
        )
    except Exception:  # noqa: BLE001  非致命：收紧失败就保留默认 ACL
        pass


def save_skill_token(token: str, username: str = "", department: str = "") -> Path:
    """保存只读凭据。Windows 下优先 DPAPI 加密；拿不到 DPAPI 就退化成用户目录明文文件（0600）。"""
    path = data_dir() / _SKILL_TOKEN_FILE
    payload = {"token": token.strip(), "username": username, "department": department,
               "saved_at": time.strftime("%Y-%m-%d %H:%M:%S")}
    try:
        protected = _dpapi_protect(json.dumps(payload, ensure_ascii=False))
    except Exception:  # noqa: BLE001  P2-5：任何编码/子进程异常都不外抛
        protected = None
    plaintext_fallback = False
    if protected:
        record = {"dpapi": protected}
    else:
        record = payload
        plaintext_fallback = True
        # P2-5：DPAPI 不可用（多半是控制台编码环境不兼容）时退回明文文件，要讲清楚后果
        if os.name == "nt":
            print(
                "提示：DPAPI 凭据加密不可用（可能是编码环境不兼容），"
                "本次以仅当前用户可读的明文文件兜底保存；重新 bind 重试将消耗一次性激活码。",
                file=sys.stderr,
            )
    try:
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(record, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(tmp, path)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        if plaintext_fallback and os.name == "nt":
            # P3-7：明文兜底时尽力把 ACL 收紧为仅当前用户可读（icacls 缺失/被拒则静默放过）
            _harden_file_acl_windows(path)
    except OSError:
        # P2-5：整个保存都失败也不能崩——本次以未保存状态继续，重试要再花一枚激活码
        print(
            "凭据保存失败（磁盘不可写或编码环境不兼容），本次将以未保存状态继续；"
            "重新 bind 重试将消耗一次性激活码。",
            file=sys.stderr,
        )
    return path


def load_skill_token() -> dict:
    """读回只读凭据（令牌、姓名、部门）。没有/解不开就返回空 dict。"""
    path = data_dir() / _SKILL_TOKEN_FILE
    try:
        record = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if not isinstance(record, dict):
        return {}
    if record.get("dpapi"):
        plain = _dpapi_unprotect(str(record["dpapi"]))
        if not plain:
            return {}
        try:
            inner = json.loads(plain)
        except ValueError:
            return {}
        return inner if isinstance(inner, dict) else {}
    if record.get("token"):
        return record
    return {}


# ---------------------------------------------------------------- 中心单跳代理（纯 Skill 通道）
def hub_skill_url(path: str, params: dict | None = None) -> str:
    base = registry_url()
    if not base:
        return ""
    url = base + path
    if params:
        url += "?" + urllib.parse.urlencode({k: v for k, v in params.items() if v not in (None, "")})
    return url


def _skill_headers() -> dict:
    token = str(load_skill_token().get("token") or "").strip()
    return {SKILL_TOKEN_HEADER: token} if token else {}


def hub_skill_available() -> bool:
    """中心是否支持新的纯 Skill 只读代理（老中心返回 404/405）。"""
    url = hub_skill_url("/api/v2/hub/skill/whoami")
    if not url:
        return False
    try:
        _get_json(url, timeout=3.0, headers=_skill_headers())
        return True
    except urllib.error.HTTPError as exc:
        # 401 = 端点存在但本次身份没认出来（正常情况：还没 bind，或不在固定 IP 上）
        return exc.code in (200, 400, 401, 409, 429)
    except Exception as exc:  # noqa: BLE001
        _abort_on_ssl_error(exc)  # P2-6：证书失败绝不静默当「中心不支持新端点」
        if not isinstance(exc, (OSError, ValueError, urllib.error.URLError)):
            raise
        return False


def skill_whoami() -> dict | None:
    url = hub_skill_url("/api/v2/hub/skill/whoami")
    if not url:
        return None
    try:
        payload = _get_json(url, timeout=4.0, headers=_skill_headers())
        return payload if isinstance(payload, dict) else None
    except urllib.error.HTTPError as exc:
        try:
            body = json.loads(exc.read(65536).decode("utf-8"))  # P3-1：错误体最多读 64 KB，防对端无限吐
        except Exception:  # noqa: BLE001
            body = {}
        if isinstance(body, dict):
            body["ok"] = False
            body["_status"] = exc.code
            return body
        return {"ok": False, "_status": exc.code}
    except Exception as exc:  # noqa: BLE001
        _abort_on_ssl_error(exc)  # P2-6：证书失败绝不静默降级 legacy 直连
        if not isinstance(exc, (OSError, ValueError, urllib.error.URLError)):
            raise
        return None


def _failure(stage, exc):
    return {"stage": stage, "error_type": _error_type(exc), "http_status": getattr(exc, "code", None)}


def _extract_sharing_health_block(exc) -> dict | None:
    """v1.3.9：识别本机回环或中心代理返回的 403 单向共享异常拦截响应。"""
    if not isinstance(exc, urllib.error.HTTPError) or exc.code != 403:
        return None
    try:
        raw = exc.read(65536).decode("utf-8", errors="replace")
        data = json.loads(raw)
    except Exception:  # noqa: BLE001
        return None
    if isinstance(data, dict) and data.get("sharing_health_blocked"):
        return {
            "blocked": True,
            "error": str(data.get("error") or "您的资料库存在单向通信异常，已暂时暂停跨库检索。"),
            "sharing_health": data.get("sharing_health") or data.get("sharingHealth") or {},
        }
    return None


def _capture_coverage(meta, payload):
    """检索批次独立于命中行。旧服务缺少统计时保留未知。"""
    if meta is None:
        return
    total, answered = payload.get("librariesQueried"), payload.get("librariesAnswered")
    if type(total) is int and type(answered) is int and 0 <= answered <= total:
        meta.update(libraries=total, answered=answered)
    if payload.get("requestId"):
        meta["request_id"] = payload["requestId"]
    for item in payload.get("failures") or []:
        if isinstance(item, dict):
            meta["failures"].append({"stage": "peer", "lib": item.get("libKey"),
                                     "error_type": item.get("errorType") or "unknown"})
    if not meta["failures"]:
        # 老版本返回的不可达名单可能混有姓名和错误文本，不从中猜测原因。
        missing = payload.get("unreachable") or payload.get("unreachableLibraries") or []
        timed = payload.get("timedOutTargets") or []
        for _ in timed:
            meta["failures"].append({"stage": "peer", "error_type": "timeout"})
        for _ in range(len(missing) - len(timed)):
            meta["failures"].append({"stage": "peer", "error_type": "unknown"})


def hub_skill_libraries(meta=None) -> list[dict]:
    url = hub_skill_url("/api/v2/hub/skill/libs")
    if not url:
        return []
    try:
        payload = _get_json(url, timeout=5.0, headers=_skill_headers())
    except Exception as exc:  # noqa: BLE001
        _abort_on_ssl_error(exc)  # P2-6：证书失败立即报错退出，绝不静默变空名单
        if not isinstance(exc, (OSError, ValueError, urllib.error.URLError)):
            raise
        if meta is not None:
            meta["failures"].append(_failure("libraries", exc))
        return []
    sh = payload.get("sharing_health") or payload.get("sharingHealth")
    if isinstance(sh, dict) and str(sh.get("status") or "ok") != "ok":
        msg = _clean(str(sh.get("message") or ""), 300)
        if msg:
            print(f"【共享连接提醒】{msg}", file=sys.stderr)
        if meta is not None:
            meta["sharing_health"] = sh
            if sh.get("crossLibraryPaused") or sh.get("cross_library_paused"):
                meta["sharing_health_blocked"] = True
    out = []
    for item in payload.get("libraries") or []:
        if not isinstance(item, dict):
            continue
        # 中心只给脱敏字段：lib_key / name / lib_name / doc_count / online / age_seconds / is_self
        out.append(
            {
                "name": item.get("name") or "",
                "lib_name": item.get("lib_name") or "",
                "lib_key": item.get("lib_key") or "",
                "shared_libraries": item.get("shared_libraries") or [],
                "doc_count": int(item.get("doc_count") or 0),
                "online": bool(item.get("online", True)),
                "age_seconds": item.get("age_seconds"),
                # v1.3.2 #5：服务端按**已验真身份**判定这条库是不是我的（旧中心不下发 → False）
                "is_self": bool(item.get("is_self", False)),
                "url": "",          # 中心不下发；这里永远留空
                "hub_proxy": True,  # 取表/检索都回中心代取
            }
        )
    return out


def hub_skill_search(query: str, lib: str = "", ext: str = "", limit: int = PER_LIB_LIMIT,
                     field: str = "all", meta=None, exclude_self=False) -> list[dict]:
    """中心单跳代理检索。

    v1.3.4 #6：把 ``field`` 一并透传给中心（旧中心不认识这个参数，会按全文返回）。
    中心响应里有 ``title_mode_supported: true`` 说明它自己实现了仅标题检索；
    没有这个字段且 ``field == "title"`` 时，客户端在这里做**标题二次过滤**（只匹配 title），
    并在 stderr 说明一句，免得用户以为「点了仅标题还在返回正文命中」是 bug。
    """
    params = {"q": query, "lib": lib, "ext": ext, "limit": limit}
    if field and field != "all":
        params["field"] = field
    if exclude_self:
        params["excludeSelf"] = "1"
    url = hub_skill_url("/api/v2/hub/skill/search", params)
    if not url:
        return []
    try:
        payload = _get_json(url, timeout=10.0, headers=_skill_headers())
    except Exception as exc:  # noqa: BLE001
        _abort_on_ssl_error(exc)  # P2-6：证书失败立即报错退出，绝不静默变 0 条
        if not isinstance(exc, (OSError, ValueError, urllib.error.URLError)):
            raise
        blocked = _extract_sharing_health_block(exc)
        if blocked is not None:
            print(f"【单向共享异常·已暂停跨库检索】{_clean(blocked['error'], 320)}", file=sys.stderr)
            print("提示：可先用 --scope self 查本机库；或在 LanDocShare 桌面端点击「修复共享连接」/「暂时关闭共享」立即恢复。", file=sys.stderr)
            if meta is not None:
                meta["sharing_health_blocked"] = True
                meta["sharing_health"] = blocked["sharing_health"]
                meta["failures"].append({"stage": "hub_search", "error_type": "sharing_health_blocked", "http_status": 403})
            return []
        if meta is not None:
            meta["failures"].append(_failure("hub_search", exc))
        return []
    if not isinstance(payload, dict) or not isinstance(payload.get("results"), list):
        if meta is not None:
            meta["failures"].append({"stage": "hub_search", "error_type": "invalid_response"})
        return []
    _capture_coverage(meta, payload)
    rows = []
    for item in payload.get("results") or []:
        if not isinstance(item, dict):
            continue
        rows.append(
            {
                "name": item.get("lib_owner") or item.get("name") or "",
                "lib_name": item.get("lib_name") or "",
                "lib_key": item.get("lib_key") or "",
                "title": item.get("title") or "",
                "path": item.get("file") or item.get("path") or "",
                "doc_ref": item.get("doc_ref") or "",
                "ext": item.get("ext") or "",
                "snippet": item.get("snippet") or "",
                "table_count": int(item.get("table_count") or 0),
                "score": -1.0,
                "hub_proxy": True,
                # v1.3.2 #5：中心按已验真身份标的 is_self（旧中心不下发 → False，退化为全部当同事库）
                "is_self": bool(item.get("is_self", False)),
            }
        )
    # v1.3.4 #6：旧中心没有声明 title_mode_supported → 客户端按标题二次过滤
    if field == "title" and isinstance(payload, dict) and not payload.get("title_mode_supported"):
        terms = _parse_query_terms_for_title(query)
        if terms is not None:
            inc, exc = terms
            rows = [r for r in rows if _title_matches(r.get("title") or "", inc, exc)]
            print(
                "中心版本较旧（未声明 title_mode_supported），已在本机按标题二次过滤"
                f"：{len(rows)} 条命中仅标题。建议把中心升级到 v1.3.4 以上，让各库自行按标题检索。",
                file=sys.stderr,
            )
    return rows


def _parse_query_terms_for_title(query: str):
    """极简 include/exclude 解析（与库端 ParseSearchQuery 同口径：``-词`` 为排除）。

    解析不出任何词时返回 None，表示「不做二次过滤」（宁可多给几条，也不要静默清空）。
    """
    include: list[str] = []
    exclude: list[str] = []
    for raw in re.split(r"\s+", query or ""):
        tok = raw.strip()
        if not tok:
            continue
        if tok.startswith("-") and len(tok) > 1:
            exclude.append(tok[1:].strip('"'))
        else:
            include.append(tok.strip('"'))
    if not include and not exclude:
        return None
    return include, exclude


def _title_matches(title: str, include: list[str], exclude: list[str]) -> bool:
    """仅标题匹配：require 词须全部出现在 title 中，exclude 词一律不得出现（忽略大小写）。"""
    t = title or ""
    low = t.lower()
    if any(ex and ex.lower() in low for ex in exclude):
        return False
    if not include:
        return False
    return all(inc and inc.lower() in low for inc in include)


def hub_skill_tables(lib: str, doc_ref: str = "", path: str = "") -> dict:
    url = hub_skill_url("/api/v2/hub/skill/tables", {"lib": lib, "doc_ref": doc_ref, "path": path})
    if not url:
        return {}
    try:
        payload = _get_json(url, timeout=12.0, headers=_skill_headers())
        return payload if isinstance(payload, dict) else {}
    except Exception as exc:  # noqa: BLE001
        _abort_on_ssl_error(exc)  # P2-6：证书失败立即报错退出
        if not isinstance(exc, (OSError, ValueError, urllib.error.URLError)):
            raise
        blocked = _extract_sharing_health_block(exc)
        if blocked is not None:
            print(f"【单向共享异常·已暂停跨库取表】{_clean(blocked['error'], 320)}", file=sys.stderr)
        return {}


# ---------------------------------------------------------------- 地址白名单
def _library_url_problem(url: str) -> str:
    """复审第十轮 E-4 / P1-6：库地址来自中心/缓存，不由本机控制。只接受 http/https 且主机是内网 IP 或 localhost；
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


class LatencyBook:
    """按节点记录成功耗时、响应超时和连续连接失败。身份与权限拒绝不参与估计。"""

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
        ewma = float(entry.get("ewma_ms") or 0)
        normal = max(TIMEOUT_MIN, min(TIMEOUT_MAX, ewma * 3 / 1000)) if ewma > 0 else TIMEOUT
        if time.time() - float(entry.get("last_fail") or 0) < PROBE_SECONDS:
            if entry.get("connect_fails", 0) >= 2:
                return TIMEOUT_MIN
            if entry.get("timeouts", 0):
                return min(TIMEOUT_MAX, max(normal, TIMEOUT) * 1.25 ** min(4, entry["timeouts"]))
        return normal

    def record(self, url: str, elapsed_ms: float, ok: bool, error_type: str = "timeout") -> None:
        if not ok and error_type not in ("timeout", "connection"):
            return
        entry = self.entries.setdefault(url, {})
        now = time.time()
        entry["seen"] = now
        if ok:
            previous = float(entry.get("ewma_ms") or 0)
            entry["ewma_ms"] = elapsed_ms if previous <= 0 else previous * 0.7 + elapsed_ms * 0.3
            entry.update(timeouts=0, connect_fails=0, last_ok=now, last_fail=0)
        else:
            recent = now - float(entry.get("last_fail") or 0) < PROBE_SECONDS
            key = "timeouts" if error_type == "timeout" else "connect_fails"
            count = entry.get(key, 0) if recent else 0
            entry.update(timeouts=0, connect_fails=0, last_fail=now)
            entry[key] = count + 1
        self.dirty = True


# ---------------------------------------------------------------- 检索：本机回环通道
def _local_federated_search(query: str, ext: str = "", strict: bool = False, limit: int = TAKE,
                            owners: str = "", scope: str = "all", field: str = "all") -> dict:
    """通过本机回环的 /api/v2/federated/search 检索（自动带本机身份与私有库）。

    P1-4：owners=（库主人名单，逗号分隔）由本机服务端做定向过滤——带 --lib 时
    只向目标库转发查询词，不再「先广播全院、再在客户端丢弃别人的结果」。

    v1.3.2 #5：scope=department → 本机只纳入「已启用的部门共享库」（不含本机私库），同事库照旧。
    v1.3.2 #2：field=title → 仅标题检索（旧节点由本机二次过滤）。
    """
    params = {
        "q": query,
        "ext": ext,
        "strict": "1" if strict else "0",
    }
    if owners:
        params["owners"] = owners
    if scope and scope != "all":
        params["scope"] = scope
    if field and field != "all":
        params["field"] = field
    try:
        payload = _local_get_json("/api/v2/federated/search?" + urllib.parse.urlencode(params), timeout=12.0)
    except (OSError, ValueError, urllib.error.URLError) as exc:
        blocked = _extract_sharing_health_block(exc)
        if blocked is not None:
            return {
                "sharing_health_blocked": True,
                "error": blocked["error"],
                "sharingHealth": blocked["sharing_health"],
                "failure": {"stage": "local_search", "error_type": "sharing_health_blocked", "http_status": 403},
            }
        return {"failure": _failure("local_search", exc)}
    return payload if isinstance(payload, dict) else {}


def _local_dir_search(query: str, sub_dir: str = "", ext: str = "", strict: bool = False,
                      limit: int = TAKE, lib: str = "", field: str = "all", meta=None) -> list[dict]:
    """本机私有库检索（--dir 子目录过滤；P1-4 起 --scope self 也只走这里，绝不 federated）。"""
    params = {"q": query, "ext": ext, "limit": str(limit), "strict": "1" if strict else "0"}
    if sub_dir:
        params["dir"] = sub_dir
    if lib:
        # P1-4：点名时把目标作为 lib= 传给本机服务精准过滤（「精准查本机库」）
        params["lib"] = lib
    if field and field != "all":
        params["field"] = field
    try:
        payload = _local_get_json("/api/search?" + urllib.parse.urlencode(params), timeout=12.0)
    except (OSError, ValueError, urllib.error.URLError) as exc:
        if meta is not None:
            meta["failures"].append(_failure("local_search", exc))
        return []
    if meta is not None and isinstance(payload.get("results"), list):
        meta.update(libraries=1, answered=1)
    rows = []
    for item in payload.get("results") or []:
        if not isinstance(item, dict):
            continue
        rows.append(
            {
                "lib_name": item.get("lib_name") or "",
                "lib_id": item.get("lib_id") or "",
                "title": item.get("title") or "",
                "path": item.get("path") or "",
                "raw_path": item.get("raw_path") or item.get("path") or "",
                "doc_ref": item.get("doc_ref") or "",
                "ext": item.get("ext") or "",
                "snippet": item.get("snippet") or "",
                "table_count": int(item.get("table_count") or 0),
                "score": float(item.get("score") or 0),
                "is_self": True,
                "local_dir": sub_dir,
            }
        )
    return rows


# ---------------------------------------------------------------- 检索：旧直连通道（老中心 / 兜底）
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
    # **绝不**因为条目里写了 local:true 就带本机管理令牌：那是中心/缓存里的外部数据（P1-6）。
    # 本机自己的库走的是 _local_get_json 的独立通道，地址由 .landoc-ready 决定。
    try:
        try:
            payload = _get_json(url, timeout=timeout, headers=None)
        except (ConnectionError, urllib.error.URLError) as first:
            # 只重试已中断的连接，不重复发出可能还在运行的耗时检索。
            if not isinstance(getattr(first, "reason", first), ConnectionError):
                raise
            remaining = timeout - (time.perf_counter() - started)
            if remaining < 0.75:
                raise
            time.sleep(0.1)
            payload = _get_json(url, timeout=remaining - 0.1, headers=None)
        if not isinstance(payload, dict) or not isinstance(payload.get("results"), list):
            raise ValueError("invalid results")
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
            detail = json.loads(exc.read(65536).decode("utf-8")).get("error", "")  # P3-1：最多读 64 KB
        except Exception:  # noqa: BLE001 - 读不到错误体就只报状态码
            pass
        return {
            "lib": lib,
            "ok": False,
            "error": _clean(str(detail or f"HTTP {exc.code}"), 120),
            "http_status": exc.code,
            "error_type": _error_type(exc),
            "results": [],
            "elapsed_ms": round(elapsed, 1),
        }
    except (OSError, ValueError, urllib.error.URLError) as exc:
        elapsed = (time.perf_counter() - started) * 1000
        return {
            "lib": lib,
            "ok": False,
            "error": exc.__class__.__name__,
            "error_type": _error_type(exc),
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
    online = [lib for lib in libraries if lib.get("online", True) and lib.get("health", "ok") == "ok"]
    if not online:
        return []
    book = book if book is not None else LatencyBook()
    out: list[dict] = []
    deadline = time.monotonic() + 8.0

    def query_target(lib, budget):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return {"lib": lib, "ok": False, "error_type": "queue_timeout", "error": "总等待时间已用完", "results": []}
        return search_one(lib, query, name, per_lib, min(remaining, budget), _lib_param(lib) if explicit_lib else "")

    with ThreadPoolExecutor(max_workers=min(WORKERS, len(online))) as pool:
        futures = [
            pool.submit(query_target, lib, book.timeout_for(lib.get("url", "")))
            for lib in online
        ]
        for future in as_completed(futures):
            item = future.result()
            out.append(item)
            book.record(item["lib"].get("url", ""), float(item.get("elapsed_ms") or 0),
                        item["ok"], item.get("error_type", "unknown"))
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
        if not item.get("ok", True) or not item["results"]:
            continue
        lib = item["lib"]
        lib_name = lib.get("name") or lib.get("lib_name", "")
        weight = _num(weights.get(lib_name), 1.0)
        # 本通道整批来自本机（lib.local=True）时，仍要按行上的 is_self 区分「我的库」与「同事库」
        batch_is_self = bool(lib.get("local")) and not any("is_self" in row for row in item["results"])
        is_self_batch = batch_is_self or (bool(self_key) and lib_name.strip().lower() == self_key)
        best = min(_num(row.get("score")) for row in item["results"])
        for order, row in enumerate(item["results"]):
            score = _num(row.get("score"))
            ratio = (score / best) if best else 0.0
            row_is_self = bool(row.get("is_self")) if "is_self" in row else is_self_batch
            boosted = ratio * (priority if row_is_self else 1.0) * weight
            merged.append(
                {
                    # 联合检索里每条命中可能来自不同的库：行上有就用行的
                    "lib_name": (row.get("lib_name") or lib_name),
                    # P3-1：行上带 lib_key（hub/本机联合检索都有）就优先用——last_search_refs
                    # 缓存要靠它反查到精确的库，不能被批次级空值抹掉。
                    "lib_key": (row.get("lib_key") or lib.get("lib_key") or ""),
                    "lib_url": lib.get("url", ""),
                    "doc_count": lib.get("doc_count", 0),
                    "title": row.get("title", ""),
                    "path": row.get("path", ""),
                    "raw_path": row.get("raw_path") or row.get("path", ""),
                    "doc_ref": row.get("doc_ref", ""),
                    "ext": row.get("ext", ""),
                    "snippet": row.get("snippet", ""),
                    "score": score,
                    "is_self": row_is_self,
                    "hub_proxy": bool(row.get("hub_proxy")),
                    "coverage": _term_coverage(row),
                    "rank": round(boosted, 4),
                    "order": order,
                }
            )
    # 排序：
    #   默认（group_self_first=false）：按 rank（已含自己库系数）→ coverage → 库名 → 库内次序，
    #     这样别人库的精准命中仍能压过自己库的弱命中。
    #   开启 group_self_first：自己的库整体排前面，组内再按 rank，
    #     适合「先看自己有没有，没有再看同事」的使用习惯（默认行为）。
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
            row["copies"] = [{"lib_name": row["lib_name"], "path": row["path"],
                              "doc_ref": row.get("doc_ref", "")}]
            seen[key] = row
            kept.append(row)
        else:
            first["copies"].append({"lib_name": row["lib_name"], "path": row["path"],
                                    "doc_ref": row.get("doc_ref", "")})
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
                        "doc_ref": b.get("doc_ref") or "",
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


def _clean(value, limit: int = 200) -> str:
    """所有不可信字段（title/path/filename/lib_name/copies/tables）出终端前统一清洗。"""
    return _clip(value, limit)


def _clean_verbatim(text) -> str:
    """P3-1：表格 markdown 正文出终端前剥掉转义序列，但**保留换行**——
    markdown 表格靠换行分行渲染，不能像 _clip 那样把空白折成单行。"""
    return _ESCAPE_RE.sub("", str(text or ""))


def print_libraries(libraries: list[dict], source: str) -> None:
    online = [lib for lib in libraries if lib.get("online", True)]
    if not libraries:
        if source == "none":
            print("没有拿到任何库的名单：登记中心连不上，本地也没有缓存。")
            print('可以把中心地址写进 config.json（{"registry": "https://<中心主机>:<端口>"}），或设环境变量 LANLIB_REGISTRY。')
        else:
            print("中心没有返回任何对你开放的库。")
            print("可能原因：库主人还没升级到会报告授权范围的版本、你不在对方的授权名单里、或对方暂停了共享。")
        return
    # v1.3.7：有多座共享库时，头部总数按**真实库数**统计（一库主两条日志会让「在线 N 个库」偏少）
    multi = sum(len(_shared_lib_infos(lib)) for lib in libraries if _shared_lib_infos(lib))
    single_nodes = sum(1 for lib in libraries if not _shared_lib_infos(lib))
    display_total = (multi + single_nodes) if multi else len(libraries)
    display_online = (
        sum(len(_shared_lib_infos(lib)) for lib in online if _shared_lib_infos(lib))
        + sum(1 for lib in online if not _shared_lib_infos(lib))
    ) if multi else len(online)
    if "cache+health" in source:
        print(f"缓存中共 {display_total} 个库（名单来源：{source}），逐项列出探活状态。")
    else:
        print(f"在线 {display_online} / {display_total} 个库（名单来源：{source}）")
    for lib in libraries:
        mark = "●" if lib.get("online", True) else "○"
        age = lib.get("age_seconds")
        if lib.get("online", True):
            age_text = f"，{int(age)} 秒前心跳" if isinstance(age, (int, float)) else ""
        else:
            age_text = "，心跳已过期"
        if "health" in lib:
            age_text = "，" + {"ok": "服务有响应", "auth": "查询身份未通过验证",
                              "forbidden": "当前访问受限", "rate_limited": "请求频繁",
                              "timeout": "探活超时，状态未知"}.get(lib["health"], "状态未知")
            mark = "●" if lib["health"] == "ok" else "△"
        infos = _shared_lib_infos(lib)
        if len(infos) > 1:
            # 多库节点：主行给「共 N 个共享库 + 总篇数」，随后逐库缩进列出分库名与篇数
            total = lib.get("doc_count", 0)
            print(f"  {mark} {_clean(lib.get('name') or '未命名', 40)} · 共 {len(infos)} 个共享库 · {total} 篇{age_text}")
            for info in infos:
                part = info["doc_count"]
                part_text = f"{part} 篇" if part is not None else "篇数待升级"
                print(f"    └ {_clean(info['name'], 60)} · {part_text}")
        else:
            print(f"  {mark} {_clean(lib.get('name') or '未命名', 40)} · {_clean(lib.get('lib_name', ''), 60)} · {lib.get('doc_count', 0)} 篇{age_text}")
        # 本机自己的库可以显示回环地址；同事库的地址中心不下发（纯 Skill 通道连 url 都没有）
        if lib.get("local") and lib.get("url"):
            print(f"     {lib.get('url', '')}")
    note = upgrade_note(libraries)
    if note:
        print(note)


def print_results(query: str, merged: list[dict], found: list[dict], libraries: list[dict],
                  group_self_first: bool = True, coverage=None) -> None:
    coverage = coverage or {}
    if coverage.get("complete"):
        note = f"已查完本次选定的 {coverage['answered']} 个节点。"
    else:
        note = "本次未能确认所有来源的检索结果，资料可能不完整。"
        errors = {it.get("error_type") for it in coverage.get("failures", [])}
        if errors.intersection({"auth", "ambiguous"}):
            note += "部分请求未通过身份验证，请用 whoami 核对查询身份。"
        elif "forbidden" in errors:
            note += "部分来源访问受限。"
        elif "rate_limited" in errors:
            note += "请求频繁，请稍后再试。"
        elif errors.intersection({"timeout", "queue_timeout"}):
            note += "部分来源未及时响应。"
    if not merged:
        if coverage.get("complete"):
            print(f"没有找到包含「{query}」的内容。")
        print(note)
        return

    mine = [row for row in merged if row.get("is_self")]
    others = [row for row in merged if not row.get("is_self")]
    print(f"「{query}」命中 {len(merged)} 条：我的库 {len(mine)} 条，同事库 {len(others)} 条。\n")

    def _print_row(index: int, row: dict, show_path: bool) -> None:
        print(f"  {index}. {_clean(row['title'])}  ({_clean(row['ext'], 12)})")
        if show_path:
            # 自己的库：显示完整相对路径（自己的目录结构，不涉及别人隐私）
            print(f"     路径：{_clean(row.get('raw_path') or row['path'], 240)}")
        else:
            # 同事库：只给纯文件名 + doc_ref，绝不打印目录/内网地址
            print(f"     文件：{_clean(Path(str(row.get('path') or '')).name, 200)}")
            if row.get("doc_ref"):
                print(f"     doc_ref：{row['doc_ref']}")
        copies = row.get("copies") or []
        if len(copies) > 1:
            cross_lib = len({c["lib_name"] for c in copies}) > 1
            label = "同一份文档也被以下库收录" if cross_lib else "同一库内重复收录"
            print(f"     · {label}（共 {len(copies)} 处）：")
            for c in copies:
                cname = _clean(c["lib_name"] or "?", 40)
                ref = c.get("doc_ref") or ""
                print(f"         - {cname} · {_clean(Path(str(c.get('path') or '')).name, 160)}" +
                      (f"（doc_ref {ref}）" if ref else ""))
        for hint in row.get("cross_library_overlap") or []:
            nums = "、".join(_clean(n, 12) for n in hint["shared_numbers"])
            print(
                f"     ↳ 【{_clean(hint['lib_name'], 40)}】的「{_clean(hint['title'], 30)}」"
                f"数值高度重合（{hint['shared_count']} 个：{nums}）"
            )
        print(f"     {_clip(row['snippet'])}")

    index = 1
    if mine:
        print("=== 我的知识库 ===")
        for row in mine:
            _print_row(index, row, show_path=True)
            index += 1
        print()
    if others:
        print("=== 同事共享知识库 ===")
        current = None
        for row in others:
            lib_name = _clean(row.get("lib_name") or row.get("lib_name") or "?", 60)
            if lib_name != current:
                current = lib_name
                print(f"【{_clean(row['lib_name'], 60)}】{row.get('doc_count', 0)} 篇")
            _print_row(index, row, show_path=False)
            index += 1
        print()

    if not group_self_first and merged:
        print("（注意：group_self_first=false，结果按相关度混排，上面的分组只是标识）")

    print(note)
    print("只给片段和定位，不含原文。要某篇里的表格：")
    print("  python query.py tables --lib <库主人> --doc <doc_ref>")
    print("（自己本机的库也可以：python query.py tables --path \"<相对路径>\"）")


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


def _shared_lib_infos(lib: dict) -> list[dict]:
    """v1.3.7：条目里的分库明细（shared_libraries = [{id, name, doc_count}, …]）。

    老中心 / 未升级节点不下发该字段 → 返回空列表，调用方继续走 lib_names 老逻辑。
    每条只认名字非空；篇数优先 doc_count、其次 docCount，负数归 0，非数字视为未知（None）。
    """
    raw = lib.get("shared_libraries")
    if not isinstance(raw, list):
        raw = lib.get("sharedLibraries")
    if not isinstance(raw, list):
        return []
    out: list[dict] = []
    for item in raw[:64]:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or "").strip()
        if not name:
            continue
        doc_count = item.get("doc_count", item.get("docCount"))
        if isinstance(doc_count, bool) or not isinstance(doc_count, (int, float)):
            doc_count = None
        else:
            doc_count = max(0, int(doc_count))
        out.append({
            "id": str(item.get("id") or "").strip(),
            "name": name,
            "doc_count": doc_count,
        })
    return out


def _expand_named_libraries(libraries: list[dict]) -> list[dict]:
    """把「一库主一条」的公告展开成「一库一条」。

    v1.3.7 首选 shared_libraries：中心下发了真实分库名与分库篇数时，副本直接填上
    name / doc_count / lib_id（用于 --lib 点名到具体一座库）。
    没有 shared_libraries（老中心 / 老节点）就完全走原来的 lib_names 逻辑，保持 100% 兼容。
    """
    out: list[dict] = []
    for lib in libraries:
        infos = _shared_lib_infos(lib)
        if len(infos) >= 1:
            for info in infos:
                copy = dict(lib)
                copy["lib_name"] = info["name"]
                if info["doc_count"] is not None:
                    copy["doc_count"] = info["doc_count"]
                if info["id"]:
                    copy["lib_id"] = info["id"]
                out.append(copy)
            continue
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


def _match_lib(libs: list[dict], lib_filter: str) -> list[dict]:
    """P3-1：--lib 的目标解析——**先精确匹配**（与 name/lib_name/lib_key 全等），
    没有精确命中再回退**子串模糊匹配**（与帮助文案「名字的一部分也行」一致）。

    这样「张三」不会误中「张三丰」（精确优先），而「陈」也能命中「陈鋆」（模糊兑底）。
    大小写不敏感（英文名/拚音常见）；返回列表保持原名单顺序。
    """
    needle = str(lib_filter or "").strip().lower()
    if not needle:
        return []
    exact: list[dict] = []
    fuzzy: list[dict] = []
    for lib in libs:
        hay = {
            str(lib.get("name") or "").strip().lower(),
            str(lib.get("lib_name") or "").strip().lower(),
            str(lib.get("lib_key") or "").strip().lower(),
        }
        hay.discard("")
        if needle in hay:
            exact.append(lib)
        elif any(needle in h for h in hay):
            fuzzy.append(lib)
    return exact if exact else fuzzy


def _resolve_lib_targets(libs: list[dict], lib_filter: str) -> list[dict]:
    """P3-1：把 --lib 解析成目标库清单；解析失败（0 命中 / 模糊命中多个候选）抛 ValueError。

    libs 需是「一库一条」的清单（legacy 名单要先经 _expand_named_libraries 展开，
    hub 的 /api/v2/hub/skill/libs 本来就一库一条）。候选按**库主人**（name）去重：
    同一同事名下的多个共享库算一个候选——点名同事要限定到他的全部共享库，
    而不是只留第一个；只有跨了多个人的才算模糊不明确，报错让用户收敛。
    """
    matched = _match_lib(libs, lib_filter)
    if not matched:
        known = "、".join(list(dict.fromkeys(
            str(lib.get("name") or lib.get("lib_name") or "").strip()
            for lib in libs
            if str(lib.get("name") or lib.get("lib_name") or "").strip()))[:8])
        raise ValueError(
            f"--lib 目标「{lib_filter}」没有命中任何库（精确/模糊均未匹配）。"
            f"可用的库：{known or '（名单为空）'}")
    owners = list(dict.fromkeys(
        str(lib.get("name") or "").strip() for lib in matched
        if str(lib.get("name") or "").strip()))
    if len(owners) > 1:
        raise ValueError(
            f"--lib 目标「{lib_filter}」模糊命中多个候选：{'、'.join(owners)}。"
            "请给出更完整的姓名或 lib_key 再试。")
    owner = owners[0] if owners else ""
    # 点名同事：取他的**全部**共享库（一人多库不能缩成第一个）；没有主人名的按命中原样返回
    targets = [lib for lib in libs if str(lib.get("name") or "").strip() == owner] if owner else matched
    return targets


# ---------------------------------------------------------------- 通道选择
def choose_channel(prefer: str = "auto", identity=None) -> str:
    """返回 "local"（本机回环）或 "hub"（中心单跳代理）或 "legacy"（老直连）。

    判定顺序：
      1) 本机有 LanDocShare 在跑 → local（能查本机私有库，最全）。
      2) 中心认得出我（固定 IP / 有效凭据）→ hub（单跳代理，最省心、最不暴露同事地址）。
      3) 中心不可达或旧版缺少身份接口 → legacy。明确拒绝不降级。
    """
    if prefer == "local":
        return "local" if local_available() else "legacy"
    if prefer == "hub":
        return "hub"
    if local_available():
        return "local"
    info = skill_whoami()
    if identity is not None and info:
        identity.update(info)
    if info is None or info.get("_status") in (404, 405):
        return "legacy"
    return "hub"


def _collect_rows(query: str, scope: str, sub_dir: str, ext: str, strict: bool, per_lib: int,
                   lib_filter: str, channel: str, take: int = TAKE,
                   group_self_first: bool = True, field: str = "all", coverage=None, identity=None) -> tuple[list[dict], list[dict], str, list[dict]]:
    """统一检索入口。返回 (merged, found, source, libraries)。

    P3-1：take / group_self_first 由命令行 --take 与 config.json 注入（原来 take 被丢弃、
    分组硬编码 True）；--lib 解析失败（0 命中 / 跨人模糊）抛 ValueError，由 cmd_search
    转成非 0 退出。

    v1.3.2 #5：scope 新增 department。本机通道调 /api/v2/federated/search?scope=department
    （只要本人已共享库 + 同事共享库，不含本机私库）；中枢通道按服务端验真返回的 is_self
    正确分入「我的知识库」/「同事共享知识库」，others 严格排除 is_self。
    v1.3.2 #2：field=all|title（仅标题）。
    """
    name = personal_name()
    if coverage is None:
        coverage = {}
    coverage.update(libraries=None, answered=None, failures=[])
    book = LatencyBook()
    found: list[dict] = []
    libraries: list[dict] = []
    source = channel

    if channel == "local":
        # 先取本机库清单（含仅本机自用），再决定要不要问同事库
        local = local_libraries()
        libraries = list(local)
        # v1.3.2 #5：department = 我**已共享**的库 + 同事共享库（不含本机仅自用私库）。
        # 本机侧由服务端 scope=department 过滤本机库（已验真口径），所以这里 want_self 仍为真。
        want_self = scope in ("all", "self", "department")
        want_others = scope in ("all", "others", "department")

        # P1-4：--scope self（无论是否带 --dir）只打本机 /api/search——
        # 绝不走 /api/v2/federated/search：那会把查询词向全院同事的库广播，
        # 「只看自己有没有」不值得付这个隐私代价。带 --lib 时按 lib= 精准过滤本机库。
        if scope == "self" or (want_self and sub_dir):
            rows = _local_dir_search(query, sub_dir, ext=ext, strict=strict, limit=per_lib * 2,
                                     lib=lib_filter, field=field, meta=coverage)
            found.append({"lib": {"name": local[0]["name"] if local else "本机", "local": True},
                          "ok": True, "error": "", "results": rows, "elapsed_ms": 0.0})
        elif want_self or want_others:
            # P1-4：带 --lib 时把目标作为 owners= 传给本机服务，由它只向目标库转发查询词，
            # 不再「先广播全院、再在客户端把别人的结果丢掉」（客户端过滤保留作兜底）。
            payload = _local_federated_search(query, ext=ext, strict=strict, owners=lib_filter,
                                              scope=scope, field=field)
            if payload.get("sharing_health_blocked") or payload.get("crossLibraryPaused"):
                sh = payload.get("sharingHealth") or payload.get("sharing_health") or {}
                sh_msg = _clean(str(payload.get("error") or (sh.get("message") if isinstance(sh, dict) else "") or
                                    "您的资料库存在单向通信异常，已暂时暂停跨库检索。"), 320)
                print(f"【单向共享异常·已暂停跨库检索】{sh_msg}", file=sys.stderr)
                print("提示：本机检索（--scope self）不受影响；可在 LanDocShare 桌面端点击「修复共享连接」或「暂时关闭共享」恢复。", file=sys.stderr)
                coverage["sharing_health_blocked"] = True
                if isinstance(sh, dict) and sh:
                    coverage["sharing_health"] = sh
            # v1.3.4 #6：旧版本机桌面端（v1.3.1 及更早）会忽略 scope=department，把「仅本机自用」私库也一起返回。
            # 服务端没回 scopeApplied == "department" 时，这里按 local_libraries() 里的库范围信息
            # 直接跳过 LocalOnly 私有库的命中（本机库名就是 libName，命中行映射后 lib_name 会变成库主姓名，
            # 所以必须在映射前按 libName 判定）。
            if payload.get("failure"):
                coverage["failures"].append(payload["failure"])
            elif isinstance(payload.get("results"), list):
                _capture_coverage(coverage, payload)
            departmentFallbackExcluded = 0
            departmentFallbackWarn = ""
            private_lib_names: set[str] = set()
            if scope == "department" and str(payload.get("scopeApplied") or "").strip().lower() != "department":
                private_lib_names = {
                    str(lib.get("lib_name") or "").strip().lower()
                    for lib in local
                    if str(lib.get("scope") or "").strip().lower() == "localonly"
                }
                departmentFallbackWarn = (
                    "本机桌面端版本较旧（未按 scope=department 过滤或未返回 scopeApplied），"
                    "已在本机的 Skill 侧自行排除「仅本机自用」库的命中；建议把桌面端升级到 v1.3.4 以上。"
                )

            all_rows = []
            for item in (payload.get("results") or []):
                if not isinstance(item, dict):
                    continue
                is_self = bool(item.get("isSelf"))
                if is_self and not want_self:
                    continue
                if not is_self and not want_others:
                    continue
                owner = str(item.get("libOwner") or "").strip()
                lib_name = str(item.get("libName") or "").strip()
                if private_lib_names and is_self and lib_name.strip().lower() in private_lib_names:
                    departmentFallbackExcluded += 1
                    continue
                if lib_filter and lib_filter not in (owner, lib_name):
                    continue
                all_rows.append(
                    {
                        "lib_name": owner if is_self else lib_name,
                        "lib_key": item.get("libKey") or "",
                        "title": item.get("title") or "",
                        "path": item.get("path") or "",
                        "raw_path": item.get("rawPath") or item.get("path") or "",
                        "doc_ref": item.get("docRef") or "",
                        "ext": item.get("ext") or "",
                        "snippet": item.get("snippet") or "",
                        "table_count": int(item.get("tableCount") or 0),
                        "score": -abs(_num(item.get("rawScore"), -1.0)) or -1.0,
                        "is_self": is_self,
                        "hub_proxy": not is_self,
                    }
                )
            if departmentFallbackWarn:
                print(departmentFallbackWarn + (f"（本次排除 {departmentFallbackExcluded} 条）"
                                                if departmentFallbackExcluded else ""), file=sys.stderr)
            if all_rows:
                found.append({"lib": {"name": local[0]["name"] if local else "本机", "local": True},
                              "ok": True, "error": "", "results": all_rows, "elapsed_ms": 0.0})
            # 同事库也列进 libraries，让脚注里的在线数有意义
            for lib in payload.get("libraries") or []:
                if isinstance(lib, dict):
                    libraries.append({"name": lib.get("ownerName") or lib.get("name") or "",
                                      "lib_name": lib.get("libName") or lib.get("lib_name") or "",
                                      "doc_count": lib.get("docCount") or 0,
                                      "online": bool(lib.get("online", True)), "url": ""})
            # v1.3.2 #5：--scope others 严格排除本机库；--scope self 的 libraries 保留本机库
            # （合并排序需要它算 doc_count），但结果里已经不可能有同事行（want_others 为假）。
        if scope == "self":
            libraries = [lib for lib in libraries if lib.get("local")]
        if scope == "others":
            libraries = [lib for lib in libraries if not lib.get("local")]
        merged = merge(found, weights=load_config().get("weights") or {}, take=take, self_name=name,
                       self_priority=load_config().get("self_priority"), group_self_first=group_self_first)
        # v1.3.2 #5：--scope others 严格排除“我的库”（即使本机服务端多给了）
        if scope == "others":
            merged = [row for row in merged if not row.get("is_self")]
        return merged, found, source, libraries

    if channel == "hub":
        # P1-4：原来条件写反了（if scope == "others" 直接空返回，--scope self 反而去查全院）。
        # 纯 Skill 没有本机桌面端：--scope self 无本机库可查 → 打印提示后返回空结果集，
        # 且**不向中心发任何查询请求**；--scope others / department / all 正常代理查同事共享库。
        if scope == "self":
            print("本机未检测到 LanDocShare 桌面端，--scope self 无本机库可查", file=sys.stderr)
            return [], [], source, []
        meta = identity if identity is not None else (skill_whoami() or {})
        if meta.get("_status"):
            status = meta["_status"]
            coverage["failures"].append({"stage": "whoami", "http_status": status,
                                         "error_type": {401: "auth", 403: "forbidden", 409: "ambiguous",
                                                        429: "rate_limited"}.get(status, "http")})
            return [], [], source, []
        libs = hub_skill_libraries(coverage)
        if not libs:
            return [], [], source, []
        libraries = libs
        # v1.3.2 #5：服务中心登记的全部部门共享库；「我的」 vs 「同事」完全按服务端验真返回的
        # is_self 划分（旧中心不下发 is_self → 全部 false，即全部当同事库）。
        #   all        → 本人库 + 同事库
        #   department → 同 all（中心里只有部门共享库；本机私库本来就不向中心登记）
        #   others     → 严格排除 is_self
        if scope == "others":
            libs = [lib for lib in libs if not lib.get("is_self")]
        libraries = libs
        selector = ""
        targets = libs
        if lib_filter:
            # P3-1：--lib 按「精确优先、模糊回退」解析；跨人多候选 / 0 命中由
            # _resolve_lib_targets 报 ValueError。
            targets = _resolve_lib_targets(libs, lib_filter)
            # 中心 /api/v2/hub/skill/search 的 lib= 只收一个选择器（库主人/库名/lib_key
            # 全等匹配）。点名同事时用**主人名**当选择器——服务端按 Name 全等会命中
            # 他名下的**全部**共享库，绝不退化为全院泛搜；明确给到某个 lib_key/库名
            # 时按原样传，精度更高。
            needle = lib_filter.strip().lower()
            for t in targets:
                if needle in {str(t.get("lib_key") or "").strip().lower(),
                              str(t.get("lib_name") or "").strip().lower()}:
                    selector = lib_filter.strip()
                    break
            if not selector and targets:
                selector = str(targets[0].get("name") or "").strip()
        rows: list[dict] = []
        if targets:
            rows = hub_skill_search(query, lib=selector, ext=ext, limit=per_lib, field=field, meta=coverage, exclude_self=scope == "others")
            if scope == "others":
                # 服务端已按 is_self 标过；这里再兜一层，严格排除本人的库
                rows = [r for r in rows if not r.get("is_self")]
            if selector:
                # 兼底：再把结果限在解析出的目标范围内，防服务端过滤口径差异泄漏别人的库
                keys = {str(t.get("lib_key") or "").strip() for t in targets}
                names = {str(t.get("lib_name") or "").strip() for t in targets}
                owners = {str(t.get("name") or "").strip() for t in targets}
                rows = [r for r in rows
                        if str(r.get("name") or "").strip() in owners
                        or str(r.get("lib_key") or "").strip() in keys
                        or str(r.get("lib_name") or "").strip() in names]
        if rows:
            found.append({"lib": {"name": meta.get("username") or "中心代理", "local": False, "hub_proxy": True},
                          "ok": True, "error": "", "results": rows, "elapsed_ms": 0.0})
        merged = merge(found, weights=load_config().get("weights") or {}, take=take, self_name="",
                       self_priority=1.0, group_self_first=group_self_first)
        return merged, found, source, libraries

    # legacy：老中心 / 没有本机也没有新中心
    if scope == "self":
        # P1-4：legacy 同样没有「本机库」概念，与 hub 通道一致：软提示 + 空结果
        print("本机未检测到 LanDocShare 桌面端，--scope self 无本机库可查", file=sys.stderr)
        return [], [], "none", []
    libs, source = fetch_libraries(name)
    if not libs:
        status = _registry_failure(source)
        if status:
            coverage["failures"].append(status)
        return [], [], source, []
    libraries = libs
    if lib_filter:
        # P3-1：精确优先 + 模糊回退；跨人多候选 / 0 命中直接报错（不再默默全院泛搜）。
        # 先展开「一人多库」，同事的每个共享库都是独立目标。
        libraries = _resolve_lib_targets(_expand_named_libraries(libs), lib_filter)
    found = search_all(libraries, query, name=name, per_lib=per_lib, book=book,
                       explicit_lib=bool(lib_filter))
    coverage.update(libraries=len(libraries), answered=sum(bool(it.get("ok")) for it in found))
    for it in found:
        if not it.get("ok"):
            coverage["failures"].append({"stage": "peer", "lib": it["lib"].get("name"),
                                         "error": it.get("error"), "http_status": it.get("http_status"),
                                         "error_type": it.get("error_type", "unknown")})
    for lib in libraries:
        if not lib.get("online", True) or lib.get("health", "ok") != "ok":
            coverage["failures"].append({"stage": "health", "lib": lib.get("name"),
                                         "error_type": lib.get("health", "heartbeat_expired")})
    return merge(found, weights=load_config().get("weights") or {}, take=take, self_name=name,
                 self_priority=load_config().get("self_priority"), group_self_first=group_self_first), found, source, libraries


# ---------------------------------------------------------------- 命令
def _registry_failure(source):
    if source == "none":
        return {"stage": "libraries", "error_type": "unavailable"}
    if source.startswith("registry-"):
        code = int(source.split("-")[-1])
        return {"stage": "libraries", "http_status": code,
                "error_type": {401: "auth", 403: "forbidden", 429: "rate_limited"}.get(code, "http")}
    return None


def cmd_libs(args) -> int:
    name = personal_name()
    identity = {}
    channel = choose_channel(identity=identity)
    meta = {"failures": []}
    if channel == "hub":
        name = identity.get("username", "")
        libraries = hub_skill_libraries(meta)
        source = "hub-skill"
        if not libraries:
            print(_clean(identity.get("error") or ("未取得中心名单，请核对查询身份及服务状态。" if meta["failures"]
                                                     else "中心没有返回任何库。")), file=sys.stderr)
    else:
        libraries, source = fetch_libraries(name)
        status = _registry_failure(source)
        if status:
            meta["failures"].append(status)
            print("未取得中心名单，暂时无法确认共享库状态。", file=sys.stderr)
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
                    "failures": meta["failures"],
                    "channel": channel,
                    "latest_version": _LATEST.get("version", ""),
                    "libraries": libraries,
                },
                ensure_ascii=False,
                indent=2,
            )
        )
    elif libraries or not meta["failures"]:
        print_libraries(libraries, source)
    return 0 if libraries else 3


def cmd_search(args) -> int:
    query = args.query.strip()
    if not query:
        print("请给一个查询词。", file=sys.stderr)
        return 2
    cfg = load_config()
    scope = getattr(args, "scope", "all") or "all"
    field = getattr(args, "field", "all") or "all"
    sub_dir = (getattr(args, "dir", "") or "").strip()
    identity = {}
    channel = choose_channel(identity=identity)
    if sub_dir and scope in ("others", "department"):
        print("--dir 只能用于自己的库（--scope self）：同事库不开放目录结构。", file=sys.stderr)
        return 2
    if sub_dir and channel != "local":
        print("--dir 需要本机 LanDocShare 在运行（本机私有库才看得到目录）。", file=sys.stderr)
        return 2
    # P1-5b / P1-4：--scope self 的分通道语义——
    #   本机在跑（channel==local）→ 只查本机 /api/search；
    #   本机装了但探活不通 → **硬报错**退出（不再静默装作 0 条）；
    #   压根没装（纯 Skill）→ hub/legacy 软提示 + 空结果（见 _collect_rows）。
    if scope == "self" and channel != "local" and _local_installed():
        print("本机 LanDocShare 桌面端未运行，请先启动桌面端", file=sys.stderr)
        return 3
    if args.lib and not args.json and not getattr(args, "quiet_notice", False):
        print(
            "（点名查询：库主会看到是你的姓名和这次查询词；不带 --lib 的泛搜库主看不到查询人）",
            file=sys.stderr,
        )

    # P3-1：--take / config.group_self_first 要真的影响检索与排序（原来 take 被丢弃、分组恒 True）
    group_self_first = bool(cfg.get("group_self_first", True))
    coverage = {"libraries": None, "answered": None, "failures": []}
    try:
        merged, found, source, libraries = _collect_rows(
            query, scope, sub_dir, args.ext or "", bool(getattr(args, "strict", False)),
            args.per_lib, args.lib or "", channel,
            take=args.take, group_self_first=group_self_first, field=field, coverage=coverage, identity=identity)
    except ValueError as exc:
        # P3-1：--lib 解析失败（0 命中 / 跨人多候选）→ 明确报错退出，不默默泛搜
        print(str(exc), file=sys.stderr)
        return 2
    # P3-1：把命中行的 doc_ref→库 映射记进本机缓存，tables --doc 才能反查所属库
    remember_search_refs(merged)
    total = coverage["libraries"]
    complete = bool(total and coverage["answered"] == total and not coverage["failures"])
    coverage["complete"] = complete
    coverage["status"] = ("complete" if complete else "partial" if merged or coverage["answered"]
                          else "failed" if coverage["failures"] else "unknown")

    if args.json:
        payload = {
            "query": query,
            "skill_version": SKILL_VERSION,
            "source": source,
            "channel": channel,
            "scope": scope,
            "field": field,
            "dir": sub_dir,
            **coverage,
            "results": merged,
        }
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return 0 if merged else 4
    print_results(query, merged, found, libraries, group_self_first=group_self_first, coverage=coverage)
    return 0 if merged else 4


def _local_federated_libraries() -> list[dict]:
    """本机回环的联合库清单（含 libKey），用来把「库主人姓名」映射成取表要的 libKey。"""
    try:
        payload = _local_get_json("/api/v2/federated/libraries", timeout=4.0)
    except (OSError, ValueError, urllib.error.URLError):
        return []
    out = []
    for item in payload.get("libraries") or []:
        if isinstance(item, dict):
            out.append(item)
    return out


def _tables_via_local(lib_name: str, doc_ref: str, doc_path: str, lib_key: str = "") -> dict:
    """本机回环取表：doc_ref 优先，其次 path（自己/管理员看得到目录时才用 path）。

    lib_key 用于「在自己机器上取同事库的表」：本机是库主，可以代取，但目标库要按 libKey 指定。
    """
    params = {}
    if doc_ref:
        params["doc_ref"] = doc_ref
    if doc_path:
        params["path"] = doc_path
    if lib_key:
        params["libKey"] = lib_key
    elif lib_name:
        params["lib"] = lib_name
    endpoint = "/api/v2/federated/tables"
    try:
        return _local_get_json(endpoint + "?" + urllib.parse.urlencode(params), timeout=12.0)
    except urllib.error.HTTPError as exc:
        blocked = _extract_sharing_health_block(exc)
        if blocked is not None:
            print(f"【单向共享异常·已暂停跨库取表】{_clean(blocked['error'], 320)}", file=sys.stderr)
            return {}
        if exc.code == 404 and doc_path and not doc_path.endswith(".md"):
            params["path"] = doc_path + ".md"
            try:
                return _local_get_json(endpoint + "?" + urllib.parse.urlencode(params), timeout=12.0)
            except Exception:  # noqa: BLE001
                return {}
        return {}
    except (OSError, ValueError, urllib.error.URLError):
        return {}


def _tables_via_legacy(lib: dict, doc_path: str) -> dict:
    base = str(lib.get("url") or "").strip()
    reason = _library_url_problem(base)
    if reason:
        return {}
    params = {"path": doc_path}
    personal = personal_name()
    if personal:
        params["name"] = personal
    url = urllib.parse.urljoin(base, "api/tables") + "?" + urllib.parse.urlencode(params)
    try:
        return _get_json(url, timeout=8.0)
    except urllib.error.HTTPError as exc:
        if exc.code != 404 or doc_path.endswith(".md"):
            return {}
        params["path"] = doc_path + ".md"
        try:
            return _get_json(urllib.parse.urljoin(base, "api/tables") + "?" + urllib.parse.urlencode(params), timeout=8.0)
        except Exception:  # noqa: BLE001
            return {}
    except (OSError, ValueError, urllib.error.URLError):
        return {}


def cmd_tables(args) -> int:
    doc_ref = (getattr(args, "doc", "") or "").strip()
    doc_path = (getattr(args, "path", "") or "").strip()
    if not doc_ref and not doc_path:
        print("请给 --doc <doc_ref> 或 --path <相对路径>。", file=sys.stderr)
        return 2
    channel = choose_channel()
    lib_name = (args.lib or "").strip()
    if doc_ref and not lib_name:
        # P3-1：只给 --doc 没给 --lib → 从本机最近一次搜索缓存反查所属库，
        # hub 通道也能无缝取表，不用翻回搜索结果抄库名。
        ref = lookup_search_ref(doc_ref)
        lib_name = str(ref.get("lib_name") or ref.get("lib_key") or ref.get("lib_id") or "").strip()
        if not lib_name:
            print("tables --doc 缺 --lib：本机最近搜索缓存（last_search_refs.json）里"
                  "没有这个 doc_ref 的库记录（可能换了机器或缓存已过 30 天过期）。"
                  "请显式传 --lib <库主人>。", file=sys.stderr)
            return 2
        print(f"（--lib 未给：已按最近一次搜索缓存定位到「{lib_name}」）", file=sys.stderr)
    payload: dict = {}
    label = ""

    if channel in ("local", "hub"):
        own = local_libraries()
        is_own_lib = (not lib_name) or any(
            lib_name in (lib.get("lib_name") or "", lib.get("name") or "") for lib in own)
        if channel == "local":
            # 本机是库主：自己的库直接按库名取；同事库先解析出 libKey 再由本机代取
            lib_key = ""
            if not is_own_lib:
                for lib in _local_federated_libraries():
                    owner = str(lib.get("ownerName") or lib.get("owner_name") or lib.get("name") or "")
                    key = str(lib.get("key") or "")
                    if lib_name in (owner, str(lib.get("libName") or lib.get("lib_name") or "")) or                             lib_name == key or lib_name == "lib-" + key:
                        lib_key = key
                        label = f"{owner}"
                        break
                if not lib_key:
                    print(f"本机的联合清单里没有「{lib_name}」这个库（可能离线）。", file=sys.stderr)
                    return 3
            else:
                label = f"本机 · {lib_name or '我的库'}"
            payload = _tables_via_local("" if not lib_name or not is_own_lib else lib_name,
                                        doc_ref, doc_path, lib_key=lib_key)
        if not payload.get("tables") and channel == "hub":
            # P1-4 / P3-1：把解析出的目标库 lib_id（lib_key）透传给 /api/v2/hub/skill/tables
            # 的 lib= 参数——比按姓名匹配更精准。匹配改为「精确优先、模糊回退」
            # （_match_lib）；跨人多候选报错并列出候选；0 命中仍按姓名透传（老中心兼容）。
            lib_id = ""
            matched = _match_lib(hub_skill_libraries(), lib_name) if lib_name else []
            if matched:
                owners = sorted({str(l.get("name") or "").strip() for l in matched
                                 if str(l.get("name") or "").strip()})
                if len(owners) > 1:
                    print(f"--lib 目标「{lib_name}」模糊命中多个候选：{'、'.join(owners)}。"
                          "请给出更完整的姓名或 lib_key。", file=sys.stderr)
                    return 3
                lib_id = str(matched[0].get("lib_key") or "")
            payload = hub_skill_tables(lib_id or lib_name, doc_ref=doc_ref, path=doc_path)
            label = f"{lib_name or '中心代理'}"
    else:
        libs, _ = fetch_libraries(personal_name())
        flat = _expand_named_libraries(libs)
        # P3-1：匹配改为「精确优先、模糊回退」；跨人多候选 / 0 命中报错并列出可用库
        try:
            match = _resolve_lib_targets(flat, lib_name)
        except ValueError as exc:
            print(str(exc), file=sys.stderr)
            return 3
        payload = _tables_via_legacy(match[0], doc_path)
        label = f"{match[0].get('name')} 的库"

    if not payload or not payload.get("tables"):
        if doc_ref and not doc_path:
            print("取表格失败：没拿到内容（doc_ref 是否属于该库？可先用 search 复现一条结果）。", file=sys.stderr)
        else:
            print("取表格失败：路径不在这个库的索引里，或对方拒绝了访问。", file=sys.stderr)
        return 4
    if args.json:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return 0
    tables = payload.get("tables", [])
    shown = _clean(payload.get("path") or payload.get("file") or doc_path or doc_ref, 200)
    print(f"{_clean(label, 60)} · {shown} · {len(tables)} 张表")
    for n, table in enumerate(tables, 1):
        context = _clean(table.get("context") or "", 120)
        print(f"\n表 {n}：{context}" if context else f"\n表 {n}")
        # P3-1：markdown 正文同样出不了未清洗的转义序列（保留换行，表格渲染靠它）
        print(_clean_verbatim(table.get("markdown") or table.get("text") or ""))
    return 0


# ---------------------------------------------------------------- 版本检查（v3.3）
#
# 中心按「版本号 + 内容指纹」下发最新 skill（GET /api/v2/hub/skill/version，无需身份）。这里每次运行
# 在后台静默核对一次：缓存没过期就直接用（不发请求）；否则起 daemon 线程刷新，子命令结束后最多再等
# VERSION_CHECK_BUDGET_S。只在「落后」或「内容不一致」时于结果末尾（stderr）提醒，其余状态一个字不打印。
# 指纹算法与中心逐字一致：UTF-8 解码（非法字节按 U+FFFD）→ 去掉开头一个 BOM → CRLF/CR 统一成 LF
# → UTF-8 编码 → SHA-256。本仓库检出的 query.py 是 CRLF、别处可能是 LF，不归一化会永远「不一致」。
def skill_digest(data: bytes) -> str:
    """skill.py 内容指纹（与登记中心逐字相同的归一化规则）。"""
    text = data.decode("utf-8", errors="replace")
    if text.startswith("\ufeff"):
        text = text[1:]
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def local_skill_digest() -> str:
    """本机 scripts/query.py 的内容指纹；读不到文件返回空串（此时不可能判成 latest）。"""
    try:
        return skill_digest((script_dir() / "query.py").read_bytes())
    except OSError:
        return ""


def _version_cmp(a, b) -> int:
    """按数字段比较版本号，返回 -1 / 0 / 1："3.10" > "3.9"，"3.3.1" > "3.3"。
    任一方没有数字时无法判定方向，返回 0。"""
    ka = [int(p) for p in re.findall(r"\d+", str(a or ""))]
    kb = [int(p) for p in re.findall(r"\d+", str(b or ""))]
    if not ka or not kb:
        return 0
    width = max(len(ka), len(kb))
    ka += [0] * (width - len(ka))
    kb += [0] * (width - len(kb))
    return (ka > kb) - (ka < kb)


def fetch_skill_release(timeout: float | None = None) -> dict | None:
    """向中心查一次最新 skill 版本，返回缓存条目（status: ok / unsupported / unreachable / ssl）。

    没配置中心地址返回 None。opener 选择与 _get_json 相同（https 时带指纹固定的 context、绕过系统代理）。
    这是后台非关键路径：证书校验失败**不**调 _abort_on_ssl_error（不能因为版本检查中断检索），只记 ssl；
    selfupdate 才是关键路径，那里绝不降级。
    """
    try:
        base = registry_url()
    except SystemExit:
        return None   # 中心地址配置非法：由正式子命令去报错退出（退出码 2），后台检查不抢话
    if not base:
        return None
    url = base + SKILL_RELEASE_ENDPOINT
    opener = _OPENER
    if url.lower().startswith("https://"):
        ctx = _ssl_context(url)
        if ctx is not None:
            opener = _make_opener(ctx)
    timeout = VERSION_FETCH_TIMEOUT_S if timeout is None else timeout
    try:
        with opener.open(urllib.request.Request(url), timeout=timeout) as resp:
            payload = json.loads(resp.read(MAX_RESPONSE_BYTES + 1).decode("utf-8") or "{}")
    except urllib.error.HTTPError as exc:
        # 老中心没有这个路由 → 404/405，按「不支持」缓存 1 小时；其它 HTTP 错误按暂时不可达
        return {"status": "unsupported" if exc.code in (404, 405) else "unreachable"}
    except Exception as exc:  # noqa: BLE001
        if _is_ssl_error(exc):
            return {"status": "ssl"}
        if not isinstance(exc, (OSError, ValueError, urllib.error.URLError)):
            raise
        return {"status": "unreachable"}
    if not isinstance(payload, dict):
        return {"status": "unreachable"}
    return {"status": "ok", "release": payload}


def _release_cache_path() -> Path:
    return data_dir() / RELEASE_CACHE_FILE


def load_release_cache() -> dict | None:
    """读版本缓存。没有 / 不是 JSON 对象 / 缺 status → None。"""
    try:
        raw = json.loads(_release_cache_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(raw, dict) or raw.get("status") not in ("ok", "unsupported", "unreachable", "ssl"):
        return None
    return raw


def release_cache_fresh(entry: dict | None, now: float | None = None) -> bool:
    """ok / unsupported 缓存 1 小时；unreachable / ssl 10 分钟。缺时间戳或格式不对视为过期。"""
    if not entry:
        return False
    ttl = RELEASE_TTL_OK_S if entry.get("status") in ("ok", "unsupported") else RELEASE_TTL_FAIL_S
    age = (time.time() if now is None else now) - _ref_time(entry.get("fetched_at"))
    return 0 <= age < ttl


def save_release_cache(entry: dict | None) -> None:
    """原子写（tmp + os.replace）；写不下来不影响任何查询。"""
    if not entry:
        return
    try:
        path = _release_cache_path()
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps({"fetched_at": time.time(), **entry}, ensure_ascii=False, indent=2),
                       encoding="utf-8")
        os.replace(tmp, path)
    except OSError:
        pass


def skill_release_status(entry: dict | None) -> dict:
    """把缓存条目判成五种状态之一：unknown / behind / ahead / latest / mismatch。"""
    local_version = SKILL_VERSION
    local_digest = local_skill_digest()
    hub_version = hub_digest = ""
    state = "unknown"
    release = entry.get("release") if isinstance(entry, dict) else None
    if isinstance(entry, dict) and entry.get("status") == "ok" and isinstance(release, dict):
        hub_version = str(release.get("skillVersion") or "").strip()
        hub_digest = str(release.get("skillDigest") or "").strip().lower()
        if hub_version:
            order = _version_cmp(local_version, hub_version)
            if order < 0:
                state = "behind"
            elif order > 0:
                state = "ahead"
            else:
                # 版本相同：两边都有指纹且相等才是最新、不等才是「内容不一致」。任一边缺指纹
                # （中心没给 / 本机读不到自己的 query.py）是「不知道」——不能硬说中心那份与本机不一致。
                if hub_digest and local_digest:
                    state = "latest" if hub_digest == local_digest else "mismatch"
    return {"state": state, "local_version": local_version, "hub_version": hub_version,
            "local_digest": local_digest, "hub_digest": hub_digest}


def _env_flag(name: str) -> bool:
    return (os.environ.get(name) or "").strip().lower() in ("1", "true", "yes", "on")


def version_check_enabled() -> bool:
    """LANLIB_VERSION_CHECK=1 强制开启 > LANLIB_NO_VERSION_CHECK=1 关闭 > config.json version_check:false 关闭
    > pytest 下默认关闭（免得既有用例去连真实中心）。"""
    if _env_flag("LANLIB_VERSION_CHECK"):
        return True
    if _env_flag("LANLIB_NO_VERSION_CHECK"):
        return False
    setting = load_config().get("version_check")
    if setting is False or setting == 0 or (isinstance(setting, str) and setting.strip().lower() in ("false", "0", "off", "no")):
        return False
    if os.environ.get("PYTEST_CURRENT_TEST"):
        return False
    return True


def version_reminder(status: dict) -> str:
    """只在落后 / 内容不一致时有内容；其它状态返回空串（一个字都不打印）。只用 GBK 可编码字符。"""
    state = status.get("state")
    if state == "behind":
        return (f"【Skill 版本提醒】本机 lan-lib-search v{status.get('local_version')} 落后于中心 "
                f"v{status.get('hub_version')}。运行 python scripts/query.py selfupdate 即可自助更新"
                "（需能访问登记中心），或向管理员获取最新 skill 包。")
    if state == "mismatch":
        return (f"【Skill 版本提醒】本机 lan-lib-search v{status.get('local_version')} 与中心下发的 "
                f"v{status.get('hub_version')} 内容不一致（可能被改动，或发布时版本号未同步）。"
                "运行 python scripts/query.py selfupdate 可覆盖为中心版本。")
    return ""


class _VersionCheck:
    """main() 的后台静默版本检查。缓存没过期 → 直接用缓存、不起线程；否则起 daemon 线程刷新，
    finish() 时最多等到 main 启动后 VERSION_CHECK_BUDGET_S，超时就不提醒（下次再查）。"""

    def __init__(self) -> None:
        self.started = time.monotonic()
        self.entry: dict | None = None
        self.thread: threading.Thread | None = None
        self._done = threading.Event()

    def start(self) -> None:
        try:
            cached = load_release_cache()
        except OSError:   # data_dir() 建不出来（磁盘只读等）：当作没缓存
            cached = None
        if release_cache_fresh(cached):
            self.entry = cached
            return
        self.thread = threading.Thread(target=self._refresh, name="lanlib-version-check", daemon=True)
        self.thread.start()

    def _refresh(self) -> None:
        try:
            entry = fetch_skill_release()
            if entry is not None:
                save_release_cache(entry)
                self.entry = entry
        except Exception:  # noqa: BLE001 - 非关键路径，任何失败都只等于「这次没查到」
            pass
        finally:
            self._done.set()

    def finish(self) -> dict:
        """子命令结束后调用（main 的 try/finally）：等线程到预算为止，再把提醒打到 stderr。返回状态 dict。"""
        if self.thread is not None:
            remaining = VERSION_CHECK_BUDGET_S - (time.monotonic() - self.started)
            if remaining > 0:
                self._done.wait(remaining)
        status = skill_release_status(self.entry)
        text = version_reminder(status)
        if text:
            try:
                sys.stdout.flush()   # 2>&1 合流时提醒一定出现在结果之后
            except (OSError, ValueError):
                pass
            print(text, file=sys.stderr)
        return status


def _skill_version_note(timeout: float | None = None) -> str:
    """whoami 首行括号里的版本状态说明：实时查一次中心（默认 3 秒，不管缓存过没过期），查不到就写明原因。"""
    if not version_check_enabled():
        return "版本检查已关闭"
    entry = fetch_skill_release(WHOAMI_VERSION_TIMEOUT_S if timeout is None else timeout)
    if entry is None:
        return "未配置登记中心"
    status = entry.get("status")
    if status == "unsupported":
        return "中心不支持版本查询"
    if status == "unreachable":
        return "中心不可达"
    if status == "ssl":
        return "中心证书校验失败"
    save_release_cache(entry)   # 顺手刷新缓存，下次运行就不用再问
    st = skill_release_status(entry)
    hub = st["hub_version"]
    return {
        "behind": f"中心最新 v{hub}，落后",
        "ahead": f"中心为 v{hub}，本机更新",
        "latest": f"中心最新 v{hub}，已是最新",
        "mismatch": f"与中心下发的 v{hub} 内容不一致",
    }.get(st["state"], "中心未提供版本号")


# ---------------------------------------------------------------- selfupdate（v3.3）
def _is_loopback_host(host: str) -> bool:
    host = (host or "").strip().lower().strip("[]").rstrip(".")
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _download_bytes(url: str, timeout: float, limit: int) -> bytes:
    """GET 二进制内容。与 _get_json 相同的 opener / 指纹固定 / 绕过代理逻辑；超过 limit 字节直接拒绝。"""
    opener = _OPENER
    if url.lower().startswith("https://"):
        ctx = _ssl_context(url)
        if ctx is not None:
            opener = _make_opener(ctx)
    with opener.open(urllib.request.Request(url), timeout=timeout) as resp:
        data = resp.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"响应超过 {limit // (1024 * 1024)} MB 上限")
    return data


def _zip_entry_problem(name: str) -> str:
    """zip 条目名安全检查，返回问题描述（空串 = 没问题）：.. 段 / 绝对路径 / 反斜杠 / 盘符 / 空段一律拒绝。"""
    if "\\" in name:
        return "含反斜杠"
    if ":" in name:
        return "含盘符或冒号"
    if name.startswith("/"):
        return "绝对路径"
    parts = name.rstrip("/").split("/")
    if ".." in parts:
        return "含 .. 段"
    if "." in parts or "" in parts:
        return "含空段或 . 段"
    return ""


def parse_skill_zip(data: bytes) -> dict[str, bytes]:
    """内存里解析 skill.zip → {条目名: 内容}。只收 lan-lib-search/ 下的普通文件；危险条目名一律拒绝；
    绝不收 lan-lib-search/scripts/config.json（本机配置不能被覆盖）。不合法抛 ValueError。"""
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except (zipfile.BadZipFile, OSError, ValueError, EOFError):
        raise ValueError("不是有效的 zip 文件") from None
    files: dict[str, bytes] = {}
    with zf:
        for info in zf.infolist():
            name = info.filename
            problem = _zip_entry_problem(name)
            if problem:
                raise ValueError(f"条目名不安全（{problem}）：{name!r}")
            if info.is_dir() or not name.startswith(SKILL_PACKAGE_PREFIX):
                continue   # 中心 zip 外的顶层文件（如说明文档）与目录项不收
            if name == SKILL_CONFIG_ENTRY:
                continue   # 绝不覆盖本机配置
            parts = name.rstrip("/").split("/")
            if any(p in ("__pycache__", ".pytest_cache") for p in parts) or name.endswith(".pyc"):
                continue   # 缓存目录不随 skill 下发（中心嵌入资源清单里混有 .pytest_cache/… 条目）
            if info.file_size > SKILL_ZIP_ENTRY_MAX_BYTES:
                raise ValueError(f"条目过大（{info.file_size} 字节）：{name}")
            # 分块读、按**实际解压出来**的字节数再设一道上限（纵深防御）：标准库 zipfile 本身只解压到条目头
            # 声明的大小、到点校验 CRC，谎报大小的条目会在那里以 BadZipFile 败露；这里不依赖这层实现细节，
            # 自己保证不会把超过上限的数据攒进内存
            chunks: list[bytes] = []
            total = 0
            try:
                with zf.open(info) as fh:
                    while True:
                        chunk = fh.read(256 * 1024)
                        if not chunk:
                            break
                        total += len(chunk)
                        if total > SKILL_ZIP_ENTRY_MAX_BYTES:
                            raise ValueError(f"条目过大（解压后超过 {SKILL_ZIP_ENTRY_MAX_BYTES} 字节）：{name}")
                        chunks.append(chunk)
            except ValueError:
                raise
            except Exception:  # noqa: BLE001 - 加密 / CRC 错 / 解压失败都算坏包
                raise ValueError(f"条目无法读取（损坏或加密）：{name}") from None
            files[name] = b"".join(chunks)
    missing = [n for n in (SKILL_SCRIPT_ENTRY, SKILL_DOC_ENTRY) if n not in files]
    if missing:
        raise ValueError("缺少必需文件：" + "、".join(missing))
    return files


def validate_skill_script(data: bytes) -> tuple[str, str]:
    """校验 zip 里的 query.py：大小、UTF-8 严格可解码、compile() 语法通过（**绝不执行**）、含 SKILL_VERSION。
    返回 (新版本号, 归一化摘要)。不合法抛 ValueError。"""
    if not 1 <= len(data) <= SKILL_SCRIPT_MAX_BYTES:
        raise ValueError(f"query.py 大小 {len(data)} 字节，不在 1 字节～2 MB 之间")
    try:
        text = data.decode("utf-8")   # 严格：非法字节直接拒绝（指纹计算才用 errors="replace"）
    except UnicodeDecodeError:
        raise ValueError("query.py 不是合法的 UTF-8") from None
    if text.startswith("\ufeff"):
        text = text[1:]
    try:
        compile(text, "query.py", "exec")
    except SyntaxError as exc:
        raise ValueError(f"query.py 语法错误（第 {exc.lineno} 行：{exc.msg}）") from None
    match = _SKILL_VERSION_RE.search(text)
    if not match or not match.group(1).strip():
        raise ValueError('query.py 里没有 SKILL_VERSION = "…"')
    return match.group(1).strip(), skill_digest(data)


class _SelfUpdateError(Exception):
    """selfupdate 落盘失败（已尽力回滚）；message 里写明回滚情况。"""


def _selfupdate_targets(root: Path, files: dict[str, bytes]) -> dict[str, Path]:
    """条目名 → 目标路径（已 resolve），并防御性地确认每个目标都在 root 之内。"""
    root_resolved = root.resolve()
    targets: dict[str, Path] = {}
    for name in files:
        target = (root / name[len(SKILL_PACKAGE_PREFIX):]).resolve()
        try:
            target.relative_to(root_resolved)
        except ValueError:
            raise ValueError(f"条目会落到 skill 目录之外，拒绝：{name}") from None
        targets[name] = target
    return targets


def _unlink_quietly(paths) -> None:  # noqa: ANN001
    for path in paths:
        try:
            Path(path).unlink()
        except OSError:
            pass


def _apply_selfupdate(targets: dict[str, Path], files: dict[str, bytes]) -> None:
    """落盘：先把全部文件写成同目录下的临时文件（**全部成功后**才动原文件），再逐个 os.replace，
    query.py 放最后一个。中途失败：用内存里的旧内容尽力回滚已替换的文件，然后抛 _SelfUpdateError。
    磁盘只读 / 权限不足在写临时文件阶段就会暴露，原文件分毫不动。"""
    order = sorted(targets, key=lambda n: (n == SKILL_SCRIPT_ENTRY, n))   # query.py 最后
    tmps: dict[str, Path] = {}
    old: dict[str, bytes | None] = {}
    try:
        for name in order:
            target = targets[name]
            target.parent.mkdir(parents=True, exist_ok=True)
            if target.exists() and not os.access(target, os.W_OK):
                raise PermissionError(f"目标文件只读：{target}")
            old[name] = target.read_bytes() if target.exists() else None
            tmp = target.with_name(target.name + ".selfupdate-tmp")
            tmp.write_bytes(files[name])
            tmps[name] = tmp
    except OSError as exc:
        _unlink_quietly(tmps.values())
        raise _SelfUpdateError(f"写入前检查失败，原文件未改动（{exc.__class__.__name__}: {exc}）") from None

    replaced: list[str] = []
    failure = ""
    try:
        for name in order:
            os.replace(tmps[name], targets[name])
            replaced.append(name)
    except OSError as exc:
        failure = f"{exc.__class__.__name__}: {exc}"
    if not failure:
        return   # 临时文件都已被 replace 走，没有残留
    not_restored: list[str] = []
    for name in reversed(replaced):
        target = targets[name]
        try:
            if old[name] is None:
                target.unlink()
            else:
                target.write_bytes(old[name])
        except OSError:
            not_restored.append(name)
    _unlink_quietly(tmps.values())
    detail = f"替换中途失败（{failure}），已回滚 {len(replaced) - len(not_restored)} 个文件"
    if not_restored:
        detail += "；以下文件未能回滚，请向管理员获取 skill 包手动覆盖：" + "、".join(not_restored)
    raise _SelfUpdateError(detail)


def cmd_selfupdate(args) -> int:
    base = registry_url()   # 中心地址配置非法 → registry_url 自己报错并退出 2
    if not base:
        print("没有配置登记中心地址（config.json 的 registry 或环境变量 LANLIB_REGISTRY），无法自助更新。", file=sys.stderr)
        return 3
    parts = urllib.parse.urlsplit(base)
    if parts.scheme.lower() == "http" and not _is_loopback_host(parts.hostname or "") and not args.allow_http:
        print(
            f"登记中心是明文 HTTP（{base}）：拒绝通过明文下载可执行脚本。请改用 https://，"
            "或确认内网可信后加 --allow-http。",
            file=sys.stderr,
        )
        return 3
    url = base + SKILL_ZIP_PATH
    try:
        data = _download_bytes(url, SELFUPDATE_TIMEOUT_S, SKILL_ZIP_MAX_BYTES)
    except urllib.error.HTTPError as exc:
        print(f"下载 skill.zip 失败（HTTP {exc.code}）：{url}", file=sys.stderr)
        return 4
    except Exception as exc:  # noqa: BLE001
        # P2-6：证书类失败在通用网络失败之前拦截——selfupdate 是关键路径，绝不降级
        _abort_on_ssl_error(exc)
        if not isinstance(exc, (OSError, ValueError, urllib.error.URLError)):
            raise
        print(f"下载 skill.zip 失败：{_clean(exc, 200)}", file=sys.stderr)
        return 4
    try:
        files = parse_skill_zip(data)
        new_version, new_digest = validate_skill_script(files[SKILL_SCRIPT_ENTRY])
        root = script_dir().parent
        targets = _selfupdate_targets(root, files)
    except ValueError as exc:
        print(f"skill.zip 校验失败，未写任何文件：{exc}", file=sys.stderr)
        return 4

    local_version, local_digest = SKILL_VERSION, local_skill_digest()
    changed = [name for name in sorted(targets)
               if not (targets[name].is_file() and targets[name].read_bytes() == files[name])]
    order = _version_cmp(new_version, local_version)

    if args.check:
        print(f"本机：lan-lib-search v{local_version}  {local_digest or '（读不到 query.py）'}")
        print(f"中心：lan-lib-search v{new_version}  {new_digest}（skill.zip 内）")
        if changed:
            print(f"将更新 {len(changed)} 个文件：")
            for name in changed:
                print(f"  {name}")
        else:
            print("内容一致，无需更新。")
        print(f"{SKILL_CONFIG_ENTRY} 不会覆盖；本机 tests/ 目录不随更新变化。")
        if order < 0 and not args.force:
            sys.stdout.flush()   # stdout 走管道时是块缓冲：先刷出来，保证这行「注意」在合流输出里排在正文之后
            print("注意：中心版本比本机旧，实际更新需加 --force。", file=sys.stderr)
        print("（--check：只检查，未写任何文件）")
        sys.stdout.flush()
        return 0
    if order < 0 and not args.force:
        print(f"中心 zip 里的 skill 是 v{new_version}，比本机 v{local_version} 旧；如确实要降级覆盖请加 --force。",
              file=sys.stderr)
        return 4
    if order == 0 and new_digest == local_digest:
        # 版本与 query.py 指纹都相同就是最新——与每次运行的提醒口径一致（这种情况下脚本本来就不会提醒）。
        # 中心包里别的文件（如 SKILL.md）哪怕只是换行符不同（不同机器构建）也会算进 changed，
        # 不能因此把「最新」说成「已更新」；确实想把它们覆盖成中心的那一份，显式加 --force。
        others = [n for n in changed if n != SKILL_SCRIPT_ENTRY]
        if not others or not args.force:
            print(f"已是最新（v{local_version}），无需更新")
            if others:
                print(f"中心包里另有 {len(others)} 个文件与本机不同（如 {others[0]}）；"
                      "如需一并覆盖为中心版本请加 --force。", file=sys.stderr)
            return 0
    try:
        _apply_selfupdate(targets, files)
    except _SelfUpdateError as exc:
        print(f"更新失败：{exc}", file=sys.stderr)
        return 6
    try:
        _release_cache_path().unlink()   # 下次运行重新核对
    except OSError:
        pass
    count = len(targets)
    if order == 0:
        print(f"已更新：lan-lib-search v{local_version}（内容已覆盖为中心版本；{count} 个文件；config.json 未改动）")
    else:
        print(f"已更新：lan-lib-search v{local_version} → v{new_version}（{count} 个文件；config.json 未改动）")
    if (root / "tests").is_dir():
        print("本机的 tests/ 目录不随更新变化（中心 zip 不含测试）。")
    print("下次运行即用新版本；可运行 python scripts/query.py whoami 核对。")
    return 0


def cmd_bind(args) -> int:
    name = (args.name or "").strip() or personal_name()
    if not name:
        print("请用 --name 给出姓名（与花名册一致）。", file=sys.stderr)
        return 2
    code = (args.code or "").strip()
    if len(code) != 6 or not code.isdigit():
        print("--code 必须是 6 位数字（向管理员索取设备激活码）。", file=sys.stderr)
        return 2
    url = hub_skill_url("/api/v2/hub/skill/bind")
    if not url:
        print("没有配置登记中心地址（config.json 的 registry 或环境变量 LANLIB_REGISTRY）。", file=sys.stderr)
        return 3
    body = json.dumps({"username": name, "activationCode": code, "deviceName": args.device or ""},
                      ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(url, data=body, method="POST",
                                 headers={"Content-Type": "application/json; charset=utf-8"})
    opener = _OPENER
    if url.lower().startswith("https://"):
        ctx = _ssl_context(url)
        if ctx is not None:
            opener = _make_opener(ctx)
    try:
        with opener.open(req, timeout=8.0) as resp:
            payload = json.loads(resp.read(MAX_RESPONSE_BYTES + 1).decode("utf-8") or "{}")
    except urllib.error.HTTPError as exc:
        detail = ""
        try:
            detail = json.loads(exc.read(65536).decode("utf-8")).get("error", "")  # P3-1：最多读 64 KB
        except Exception:  # noqa: BLE001
            pass
        print(f"绑定失败（HTTP {exc.code}）：{detail or '请向管理员确认激活码是否有效'}", file=sys.stderr)
        return 4
    except Exception as exc:  # noqa: BLE001
        # P2-6：证书类失败在通用网络失败之前拦截，立即非 0 报错退出
        _abort_on_ssl_error(exc)
        if not isinstance(exc, (OSError, ValueError, urllib.error.URLError)):
            raise
        print(f"绑定失败：{exc.__class__.__name__}", file=sys.stderr)
        return 4
    token = str(payload.get("skillToken") or "").strip()
    if not payload.get("ok") or not token:
        print(f"绑定失败：{payload.get('error') or '中心没有返回凭据'}", file=sys.stderr)
        return 4
    path = save_skill_token(token, str(payload.get("username") or name), str(payload.get("department") or ""))
    # 顺带把姓名记下来（审计/分组用；授权只看凭据或 IP）
    try:
        (data_dir() / "identity.txt").write_text(str(payload.get("username") or name).strip(), encoding="utf-8")
    except OSError:
        pass
    print(f"已绑定：{payload.get('username') or name}"
          f"{('（' + str(payload.get('department')) + '）') if payload.get('department') else ''}")
    print(f"只读凭据已保存到 {path}（本机加密；如需停用请让管理员在「管理后台 → 撤销设备」里删除）")
    print("现在可以直接用：python query.py search <关键词>")
    return 0


def cmd_whoami(args) -> int:
    path = data_dir() / "identity.txt"
    if args.set is not None:
        path.write_text(args.set.strip(), encoding="utf-8")
        print(f"已记下：{args.set.strip() or '（已清空本地姓名）'} → {path}")
        return 0
    current = personal_name()
    # v3.3：首行对比中心最新版本（实时查一次），落后 / 不一致 / 查不到的原因都说清楚
    print(f"lan-lib-search Skill v{SKILL_VERSION}（{_skill_version_note()}）")
    print(f"本地填写姓名：{current or '未填写（身份以认证结果为准）'}")
    print(f"文件：{path}")
    node = local_node(with_secret=False)
    local_ready = local_available()
    if local_ready:
        # P1-5b：whoami 也按「探活 + pid 核对」口径汇报，就绪文件残留不再谎报「运行中」
        print(f"本机 LanDocShare：运行中（回环端口 {node['port'] if node else '?'}）→ 检索走本机通道，可查本机私有库")
    elif _local_installed():
        print("本机 LanDocShare：已安装但未在运行（--scope self 需要启动桌面端）")
    else:
        print("本机 LanDocShare：未检测到")
    token = load_skill_token()
    if token.get("token"):
        print(f"Skill 只读凭据：已保存（{token.get('username') or '未知姓名'}，保存于 {token.get('saved_at') or '未知时间'}）")
    else:
        print("Skill 只读凭据：未保存（固定 IP 认证无需绑定）")
    info = skill_whoami()
    channel = "本机联合检索" if local_ready else (
        "兼容直连" if info is None or info.get("_status") in (404, 405)
        else "中心代理" if info.get("ok") else "中心身份未通过，未切换直连")
    print(f"检索通道：{channel}")
    if info:
        if info.get("ok"):
            print(f"中心认定身份：{info.get('username')}（{info.get('authMode')}）")
        else:
            print(f"中心认定身份：未识别 —— {_clean(info.get('error') or '', 160)}")
    else:
        print("中心认定身份：暂时无法确认")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="query.py", description="查院内的共享资料库（只返回片段与表格）")
    sub = parser.add_subparsers(dest="command", required=True)

    libs = sub.add_parser("libs", help="列出在线的库")
    libs.add_argument("--json", action="store_true")
    libs.set_defaults(func=cmd_libs)

    search = sub.add_parser("search", help="先自己的库、再同事的库")
    search.add_argument("query")
    search.add_argument("--lib", help="只查某个人的库（名字的一部分也行）")
    search.add_argument("--scope", choices=["all", "department", "self", "others"], default="all",
                        help="all=本人全部库+同事共享库（默认）；department=本人已共享的部门共享库+同事共享库（不含本机私库）；self=只查自己的库；others=只查同事的库（严格排除我的）")
    search.add_argument("--field", choices=["all", "title"], default="all",
                        help="all=标题+目录+正文（默认）；title=仅标题匹配")
    search.add_argument("--dir", default="", help="只在本机自己的库里按子目录过滤（同事库不开放目录）")
    search.add_argument("--ext", default="", help="按扩展名过滤，如 docx")
    search.add_argument("--strict", action="store_true", help="要求所有关键词同时命中")
    search.add_argument("--per-lib", type=int, default=PER_LIB_LIMIT, dest="per_lib")
    search.add_argument("--take", type=int, default=TAKE)
    search.add_argument("--json", action="store_true")
    search.set_defaults(func=cmd_search)

    tables = sub.add_parser("tables", help="取某篇文档里的表格")
    tables.add_argument("--lib", default="", help="库主人姓名或 lib_key（查自己的库可不填）")
    tables.add_argument("--doc", default="", help="搜索结果里的 doc_ref（推荐）")
    tables.add_argument("--path", default="", help="搜索结果里的相对路径（本人/管理员可用）")
    tables.add_argument("--json", action="store_true")
    tables.set_defaults(func=cmd_tables)

    bind = sub.add_parser("bind", help="用 6 位激活码换只读凭据（办公 Wi-Fi 首次使用）")
    bind.add_argument("--name", default="", help="你的姓名（与花名册一致）")
    bind.add_argument("--code", default="", help="管理员给的 6 位激活码")
    bind.add_argument("--device", default="", help="设备名，便于管理员在后台识别")
    bind.set_defaults(func=cmd_bind)

    whoami = sub.add_parser("whoami", help="登记/查看自己的名字与当前通道（首行对比中心最新版本）")
    whoami.add_argument("--set", default=None)
    whoami.set_defaults(func=cmd_whoami)

    upd = sub.add_parser("selfupdate", help="从登记中心下载 skill.zip 自助更新本 skill（绝不覆盖 config.json）")
    upd.add_argument("--check", action="store_true",
                     help="只对比本机与中心的版本/内容指纹并列出将更新的文件，不写任何文件")
    upd.add_argument("--force", action="store_true", help="允许用比本机旧的版本覆盖（降级）")
    upd.add_argument("--allow-http", action="store_true", dest="allow_http",
                     help="中心是明文 http:// 且主机不是回环地址时也允许下载（确认内网可信后才用）")
    upd.set_defaults(func=cmd_selfupdate)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    # --take 只有 search 有；其它命令用默认值
    if not hasattr(args, "take"):
        args.take = TAKE
    # v3.3：除 selfupdate（自己处理版本）外，每次运行在后台静默核对 skill 版本；缓存没过期就不发请求，
    # 否则起 daemon 线程刷新，结束后最多再等 VERSION_CHECK_BUDGET_S。try/finally 保证非 0 退出 / SystemExit
    # 时也能走到 finish()；提醒只打 stderr，stdout 的 --json 输出保持纯净。
    checker = None
    if args.func is not cmd_selfupdate and version_check_enabled():
        checker = _VersionCheck()
        checker.start()
    try:
        return args.func(args)
    finally:
        if checker is not None:
            checker.finish()


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
