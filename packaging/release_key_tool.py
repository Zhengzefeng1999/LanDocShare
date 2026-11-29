#!/usr/bin/env python3
"""LanDocShare 发版签名密钥工具（阶段2/3 用）。

背景
----
中心原本用「中心身份私钥」签更新包清单，客户端用同一把公钥验签。
这等于：谁拿到中心机器的 node_identity.json，就能签出「合法」更新包推给全部门。

拆成两把钥匙：
    中心身份密钥  —— 中心日常签会话/花名册，中心机器上有
    发版签名密钥  —— 只用来签更新包清单，私钥离线保管，中心拿不到

用法
----
    python release_key_tool.py init                    # 生成密钥对（只做一次）
    python release_key_tool.py sign  <latest.json>     # 签清单，写入 release_signature
    python release_key_tool.py verify <latest.json>    # 校验清单签名
    python release_key_tool.py show                    # 显示公钥指纹等信息

密钥位置（默认，可用 --keydir 覆盖）
------------------------------------
    <keydir>/release_private_key.dpapi   DPAPI 加密（仅本机本用户能解）
    <keydir>/release_private_key.BACKUP.pem  明文旅钥（备份用，拷到 U 盘后请删除）
    <repo>/packaging/release_public_key.pem  公钥（公开，随源码走）

为什么私钥要 DPAPI
------------------
明文私钥放在磁盘上，任何能读该目录的进程都能拿走。DPAPI(CurrentUser) 让它
只在本机+本账户下可解，复制到别的机器也解不开。
但正因为绑定本机，**必须**做离线备份：机器挂了、重装系统，DPAPI 就解不开了，
那时没有明文备份就再也签不出更新包，只能逐台手工重装。
"""

from __future__ import annotations

import argparse
import base64
import ctypes
import ctypes.wintypes as wt
import hashlib
import json
import os
import sys
from pathlib import Path

try:
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, utils
except ImportError:  # pragma: no cover
    sys.stderr.write("缺少 cryptography：请先 pip install cryptography\n")
    raise SystemExit(2)

DEFAULT_KEYDIR = Path(r"D:\LanDocShare-release-key")
REPO_ROOT = Path(__file__).resolve().parent.parent
PUBLIC_KEY_PATH = REPO_ROOT / "packaging" / "release_public_key.pem"


# ---------------------------------------------------------------- DPAPI
class _DataBlob(ctypes.Structure):
    _fields_ = [("cbData", wt.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]


def _blob(data: bytes) -> _DataBlob:
    buf = ctypes.create_string_buffer(data, len(data))
    return _DataBlob(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))


def dpapi_protect(data: bytes) -> bytes:
    """用当前用户凭据加密（Windows DPAPI）。"""
    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    blob_in = _blob(data)
    blob_out = _DataBlob()
    ok = crypt32.CryptProtectData(
        ctypes.byref(blob_in), None, None, None, None, 0, ctypes.byref(blob_out)
    )
    if not ok:
        raise OSError(f"CryptProtectData 失败: {kernel32.GetLastError()}")
    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData)
    finally:
        kernel32.LocalFree(blob_out.pbData)


def dpapi_unprotect(data: bytes) -> bytes:
    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    blob_in = _blob(data)
    blob_out = _DataBlob()
    ok = crypt32.CryptUnprotectData(
        ctypes.byref(blob_in), None, None, None, None, 0, ctypes.byref(blob_out)
    )
    if not ok:
        raise OSError(
            f"CryptUnprotectData 失败（{kernel32.GetLastError()}）："
            "该私钥只能在本机、本 Windows 账户下解开"
        )
    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData)
    finally:
        kernel32.LocalFree(blob_out.pbData)


# ---------------------------------------------------------------- 工具
def canonical(version: str, sha256: str, size: int) -> bytes:
    return f"landoc-release|{version.strip()}|{sha256.strip().lower()}|{int(size)}".encode()


def load_private_pem(keydir: Path) -> bytes:
    dpapi_path = keydir / "release_private_key.dpapi"
    if dpapi_path.exists():
        return dpapi_unprotect(dpapi_path.read_bytes())
    plain = keydir / "release_private_key.BACKUP.pem"
    if plain.exists():
        sys.stderr.write(
            "警告：正在直接使用明文备份私钥。请尽快恢复 DPAPI 副本（init 会重建）。\n"
        )
        return plain.read_bytes()
    raise SystemExit(f"找不到发版私钥（{keydir}）。请先运行 init。")


def load_public_pem(path: Path = PUBLIC_KEY_PATH) -> bytes:
    if not path.exists():
        raise SystemExit(f"找不到发版公钥：{path}")
    return path.read_bytes()


def fingerprint(pub_pem: bytes) -> str:
    pub = serialization.load_pem_public_key(pub_pem)
    der = pub.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return hashlib.sha256(der).hexdigest()


def cmd_init(args) -> int:
    keydir = Path(args.keydir)
    keydir.mkdir(parents=True, exist_ok=True)
    dpapi_path = keydir / "release_private_key.dpapi"
    backup_path = keydir / "release_private_key.BACKUP.pem"

    if dpapi_path.exists() and not args.force:
        print(f"私钥已存在，未覆盖：{dpapi_path}")
        print("确实要重新生成请加 --force（注意：旧私钥签过的清单将无法再验证）")
        return 1

    key = ec.generate_private_key(ec.SECP256R1())
    pub_pem = key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    priv_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )

    dpapi_path.write_bytes(dpapi_protect(priv_pem))
    if not backup_path.exists():
        backup_path.write_bytes(priv_pem)
        try:
            os.chmod(backup_path, 0o600)
        except OSError:
            pass

    PUBLIC_KEY_PATH.parent.mkdir(parents=True, exist_ok=True)
    PUBLIC_KEY_PATH.write_bytes(pub_pem)

    print("发版密钥已生成")
    print(f"  私钥(DPAPI)  {dpapi_path}")
    print(f"  私钥(明文备用) {backup_path}   ← 请拷到 U 盘后从磁盘删除")
    print(f"  公钥          {PUBLIC_KEY_PATH}")
    print(f"  公钥指纹      {fingerprint(pub_pem)}")
    print()
    print("!! 接下来必须做两件事：")
    print("   1) 把 BACKUP.pem 复制到离线介质（U 盘/纸上抄写），然后从磁盘删除")
    print("   2) 记住：这串东西丢了，就再也签不出更新包，只能逐台手工重装")
    return 0


def cmd_sign(args) -> int:
    path = Path(args.manifest)
    data = json.loads(path.read_text(encoding="utf-8-sig"))
    version = data.get("version") or ""
    sha = data.get("sha256") or ""
    size = int(data.get("size") or 0)
    if not version or not sha or size <= 0:
        raise SystemExit("清单缺 version/sha256/size，拒绝签名")

    priv_pem = load_private_pem(Path(args.keydir))
    key = serialization.load_pem_private_key(priv_pem, password=None)
    der = key.sign(canonical(version, sha, size), ec.ECDSA(hashes.SHA256()))
    r, s = utils.decode_dss_signature(der)
    # .NET 的 ECDsa.SignData 默认输出 IEEE P1363（r||s 各 32 字节），保持一致
    sig = base64.b64encode(r.to_bytes(32, "big") + s.to_bytes(32, "big")).decode()

    # 自检：签完立刻用公钥验一遍，避免签错还发出去
    pub = serialization.load_pem_public_key(load_public_pem())
    pub.verify(
        utils.encode_dss_signature(r, s),
        canonical(version, sha, size),
        ec.ECDSA(hashes.SHA256()),
    )

    data["release_signature"] = sig
    data["release_key_fingerprint"] = fingerprint(load_public_pem())
    path.write_text(
        json.dumps(data, ensure_ascii=False, indent=4), encoding="utf-8-sig"
    )
    print(f"已签名 v{version}（{size} 字节）→ {path}")
    print(f"  签名 {len(sig)} 字符 base64，公钥指纹 {data['release_key_fingerprint'][:16]}…")
    return 0


def cmd_verify(args) -> int:
    path = Path(args.manifest)
    data = json.loads(path.read_text(encoding="utf-8-sig"))
    sig_b64 = data.get("release_signature") or ""
    if not sig_b64:
        print("清单里没有 release_signature（未签名）")
        return 4
    sig = base64.b64decode(sig_b64)
    r = int.from_bytes(sig[:32], "big")
    s = int.from_bytes(sig[32:], "big")
    pub = serialization.load_pem_public_key(load_public_pem())
    try:
        pub.verify(
            utils.encode_dss_signature(r, s),
            canonical(data["version"], data["sha256"], int(data["size"])),
            ec.ECDSA(hashes.SHA256()),
        )
    except Exception as exc:  # noqa: BLE001
        print(f"验签失败：{type(exc).__name__}")
        return 5
    print(f"验签通过：v{data['version']} / {data['size']} 字节")
    return 0


def cmd_show(args) -> int:
    keydir = Path(args.keydir)
    print(f"私钥目录      {keydir}")
    print(f"  DPAPI 副本  {'存在' if (keydir / 'release_private_key.dpapi').exists() else '不存在'}")
    print(f"  明文备份    {'存在（请尽快离线保存后删除）' if (keydir / 'release_private_key.BACKUP.pem').exists() else '不存在'}")
    if PUBLIC_KEY_PATH.exists():
        pub = load_public_pem()
        print(f"发版公钥      {PUBLIC_KEY_PATH}")
        print(f"  指纹        {fingerprint(pub)}")
    else:
        print("发版公钥      不存在（还没 init）")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="LanDocShare 发版签名密钥工具")
    ap.add_argument("--keydir", default=str(DEFAULT_KEYDIR))
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_init = sub.add_parser("init", help="生成发版密钥对")
    p_init.add_argument("--force", action="store_true", help="覆盖已有私钥（危险）")
    p_init.set_defaults(func=cmd_init)

    p_sign = sub.add_parser("sign", help="给 latest.json 加签名")
    p_sign.add_argument("manifest")
    p_sign.set_defaults(func=cmd_sign)

    p_verify = sub.add_parser("verify", help="校验 latest.json 的签名")
    p_verify.add_argument("manifest")
    p_verify.set_defaults(func=cmd_verify)

    p_show = sub.add_parser("show", help="显示密钥状态")
    p_show.set_defaults(func=cmd_show)

    args = ap.parse_args()
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
