"""发布后核验规划院 Skill 平台。只有显式 --publish 才会上传新版本。"""
from __future__ import annotations

import argparse
import getpass
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from urllib.parse import urlsplit
import xml.etree.ElementTree as ET
import zipfile

ROOT = Path(__file__).resolve().parents[1]
NAME = "lan-lib-search"
SOURCE = ROOT / "skill" / NAME
FILES = ("SKILL.md", "scripts/query.py", "scripts/config.json")
API = "/api/skills/" + NAME


def require(ok, message):
    if not ok:
        raise SystemExit(message)


def load_module(name, path):
    require(path.is_file(), f"找不到 {name}，请检查参数。")
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def platform_version(version):
    require(re.fullmatch(r"[0-9]+\.[0-9]+(?:\.[0-9]+)?", version),
            "Skill 版本须为 x.y 或 x.y.z。")
    return version + ".0" if version.count(".") == 1 else version


def verified_files(blob, config):
    # 只允许中心公开下发的三项。禁止带入个人配置、缓存或测试文件。
    with zipfile.ZipFile(io.BytesIO(blob)) as archive:
        require(sorted(archive.namelist()) == sorted(NAME + "/" + k for k in FILES),
                "中心包文件清单异常。")
        require(sum(i.file_size for i in archive.infolist()) <= 4 * 1024 * 1024,
                "中心包解压大小异常。")
        files = {k: archive.read(NAME + "/" + k) for k in FILES}
    for k in FILES[:2]:
        require(files[k].decode("utf-8-sig").replace("\r\n", "\n") ==
                (SOURCE / k).read_text(encoding="utf-8-sig"), f"{k} 与发布源码不符。")
    require(json.loads(files[FILES[2]]) == config, "中心包站点设置不符或包含额外字段。")
    return files


def hub_package(config_path, work):
    cfg = json.loads(config_path.read_text(encoding="utf-8-sig"))
    base = (cfg.get("registry_url") or cfg.get("registry") or "").rstrip("/")
    pin = cfg.get("hub_cert_sha256", "").replace(":", "").replace(" ", "").lower()
    url = urlsplit(base)
    require(url.scheme == "https" and url.hostname and not url.username and
            not url.password and not url.query and not url.fragment and
            re.fullmatch("[a-f0-9]{64}", pin), "请提供可信的 HTTPS 主中心配置和证书指纹。")
    config = dict(registry=base, hub_cert_sha256=pin, pin_scope="hub")
    # 复用仓库脚本的证书固定、响应上限和脚本摘要计算，不读取个人设置。
    os.environ["LANLIB_HOME"] = str(work)
    os.environ["LANLIB_REGISTRY"] = base
    (work / "config.json").write_text(json.dumps(config), encoding="utf-8")
    query = load_module("landoc_query", SOURCE / FILES[1])
    version = platform_version(query.SKILL_VERSION)
    app_version = ET.parse(ROOT / "Directory.Build.props").findtext(".//VersionPrefix")
    live = query._get_json(base + "/api/v2/hub/skill/version", timeout=10)
    require(live.get("appVersion") == app_version and live.get("skillVersion") == query.SKILL_VERSION
            and live.get("skillDigest") == query.local_skill_digest(), "中心程序、Skill 版本或脚本摘要不符。")
    blob = query._download_bytes(base + "/skill.zip", 30, query.SKILL_ZIP_MAX_BYTES)
    return version, verified_files(blob, config)


def run(cmd, env, label, cwd):
    proc = subprocess.run(cmd, env=env, cwd=cwd, capture_output=True, timeout=120)
    require(proc.returncode == 0, f"{label}失败，请核查平台记录和权限。")
    return proc.stdout


def ensure_release(cli, server, version, files, work, publish, notes):
    record = cli.api_get(server, API)
    latest = cli.api_get(server, API + "/latest")["version"]
    if latest != version:
        require(cli.parse_semver(latest) < cli.parse_semver(version),
                "平台已有更高版本，停止发布。")
        require(all(v["version"] != version for v in record["versions"]),
                "目标版本已存在但不是最新版，停止发布。")
        require(publish, f"平台当前为 {latest}，待上传 {version}。")
        require(notes.strip(), "发布新版本时须提供 --notes。")
        env = os.environ.copy()
        print(f"目标平台 {server}，上传 {NAME} {version}")
        if urlsplit(server).scheme == "http":
            print("注意，当前平台使用 HTTP，请确认处于可信内网。")
        if not env.get("SKILL_UPLOADER"):
            env["SKILL_UPLOADER"] = input("平台上传者：").strip()
        if not env.get("SKILL_PASSWORD"):
            require(sys.stdin.isatty(), "请使用交互式终端或预先配置上传口令。")
            env["SKILL_PASSWORD"] = getpass.getpass("平台专用口令：")
        require(env["SKILL_UPLOADER"] and env["SKILL_PASSWORD"], "上传者和口令不能为空。")
        src = work / NAME
        for rel, data in files.items():
            path = src / rel
            path.parent.mkdir(exist_ok=True, parents=True)
            path.write_bytes(data)
        run([sys.executable, "-B", cli.__file__, "--server", server, "upload", str(src),
             "--version", version, "--description", record.get("description") or "",
             "--notes", notes], env, "上传", work)
    require(cli.api_get(server, API + "/latest")["version"] == version,
            "上传后平台最新版本不符。")


def verify_install(cli, server, version, files, work):
    env = os.environ.copy()
    for key in ("SKILL_PASSWORD", "SKILL_UPLOADER", "LANLIB_REGISTRY", "PYTHONPATH"):
        env.pop(key, None)
    env.update(LANLIB_HOME=str(work / "isolated"), PYTHONUTF8="1")
    command = [sys.executable, "-B", cli.__file__, "--server", server]

    def install(folder, *args):
        skills = work / folder
        skills.mkdir()
        env["SKILLS_DIR"] = str(skills)
        run([*command, "install", NAME, *args], env, "临时安装", work)
        return skills / NAME

    dest = install("skills")
    check_files(dest, version, files)
    # 只在已和发布源码、中心包核对过全部文件后运行脚本。
    run([sys.executable, "-I", "-X", "utf8", "-B", str(dest / FILES[1]), "selfupdate", "--check"],
        env, "已安装 Skill 连接中心检查", work)

    versions = [r["version"] for r in cli.api_get(server, API)["versions"]]
    older = [v for v in versions if cli.parse_semver(v) < cli.parse_semver(version)]
    if older:
        previous = max(older, key=cli.parse_semver)
        old = install("upgrade", "--version", previous)
        require(installed_version(old) == previous, "未能安装指定的上一版。")
        run([*command, "update", NAME], env, "从上一版升级", work)
        check_files(old, version, files)
        print(f"隔离升级通过，{previous} → {version}。")
    print(f"验收通过，平台 {NAME} {version} 最新，文件与主中心一致，自更新检查成功。")


def installed_version(dest):
    return json.loads((dest / ".skill-meta.json").read_text(encoding="utf-8"))["version"]


def check_files(dest, version, files):
    meta = ".skill-meta.json"
    paths = {p.relative_to(dest).as_posix() for p in dest.rglob("*") if p.is_file()}
    require(paths == set(FILES) | {meta}, "平台包文件清单异常。")
    require(installed_version(dest) == version,
            "平台安装版本不符。")
    for k, data in files.items():
        require((dest / k).read_bytes() == data, f"平台 {k} 与院内中心下发内容不一致。")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", required=True, type=Path, help="ghy-skill-manager 的 skill_cli.py")
    parser.add_argument("--hub-config", type=Path, default=ROOT / "packaging/site_defaults.local.json")
    parser.add_argument("--publish", action="store_true")
    parser.add_argument("--notes", default="")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        os.environ["SKILLS_DIR"] = str(work / "skills")
        cli = load_module("skill_cli", args.cli.resolve())
        require(cli.SKILLS_DIR == work / "skills", "管理工具不支持隔离安装，请先升级管理工具。")
        version, files = hub_package(args.hub_config, work)
        server = cli.resolve_server(args)
        ensure_release(cli, server, version, files, work, args.publish, args.notes)
        verify_install(cli, server, version, files, work)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        sys.exit(f"平台验收未完成（{type(exc).__name__}），请核对配置、网络和平台状态。")
