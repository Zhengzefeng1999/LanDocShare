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
import re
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


def _blob(data: bytes):
    """构造 CRYPT_DATA_BLOB。

    P2-15（UAF 修复）：必须把 create_string_buffer 分配的缓冲区一并返回、由调用方保持在局部引用，
    直到 CryptProtectData / CryptUnprotectData 返回。旧实现只返回 blob —— buf 在函数返回后立即
    失去引用，一旦 GC 回收，blob.pbData 就是悬垂指针（use-after-free），DPAPI 可能读到已释放内存：
    轻则签名随机性坏掉，重则读到敏感堆内存、进程崩溃。
    """
    buf = ctypes.create_string_buffer(data, len(data))
    return _DataBlob(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char))), buf


def dpapi_protect(data: bytes) -> bytes:
    """用当前用户凭据加密（Windows DPAPI）。"""
    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    blob_in, in_buf = _blob(data)   # in_buf 必须活到 CryptProtectData 返回
    blob_out = _DataBlob()
    ok = crypt32.CryptProtectData(
        ctypes.byref(blob_in), None, None, None, None, 0, ctypes.byref(blob_out)
    )
    del in_buf   # 到这里才能放行 GC
    if not ok:
        raise OSError(f"CryptProtectData 失败: {kernel32.GetLastError()}")
    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData)
    finally:
        kernel32.LocalFree(blob_out.pbData)


def dpapi_unprotect(data: bytes) -> bytes:
    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    blob_in, in_buf = _blob(data)   # in_buf 必须活到 CryptUnprotectData 返回
    blob_out = _DataBlob()
    ok = crypt32.CryptUnprotectData(
        ctypes.byref(blob_in), None, None, None, None, 0, ctypes.byref(blob_out)
    )
    del in_buf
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
def canonical(version: str, sha256: str, size: int, flavor: str = "") -> bytes:
    """与 .NET 端 NodeIdentityStore.ReleaseCanonical 逐字一致：flavor（发布形态）非空时才追加。"""
    base = f"landoc-release|{version.strip()}|{sha256.strip().lower()}|{int(size)}"
    flavor = (flavor or "").strip().lower()
    if flavor:
        if not re.fullmatch(r"[a-z0-9-]{1,32}", flavor):
            raise SystemExit(f"非法的发布形态 flavor：{flavor!r}（只允许小写字母、数字、连字符）")
        base += f"|{flavor}"
    return base.encode()


def load_private_pem(keydir, key_file=None, allow_plain=False):
    """
    取发版私钥：① --key-file 显式指定的明文 PEM（离线签名，例如 U 盘上的文件）；
    ② keydir 里的 DPAPI 副本；③ keydir 里的明文备份——必须显式 --allow-plain，不再静默回退
    （复审第十轮 C-1：明文私钥留在中心机上，等于「中心被入侵也签得出」）。
    """
    if key_file:
        path = Path(key_file)
        if not path.exists():
            raise SystemExit(f"找不到指定的私钥文件：{path}")
        return path.read_bytes()
    dpapi_path = keydir / "release_private_key.dpapi"
    if dpapi_path.exists():
        return dpapi_unprotect(dpapi_path.read_bytes())
    plain = keydir / "release_private_key.BACKUP.pem"
    if plain.exists():
        if not allow_plain:
            raise SystemExit(
                f"{plain} 是明文私钥，默认不使用。离线签名请用 --key-file 显式指定；"
                "确实要用它请加 --allow-plain，并用完即删。"
            )
        sys.stderr.write("警告：正在直接使用明文备份私钥，用完请从磁盘删除。\n")
        return plain.read_bytes()
    raise SystemExit(
        f"找不到发版私钥（{keydir}）。本机没有私钥时：先用 build-release.ps1 -Local 出未签名包，"
        "再到保管私钥的机器上用 --key-file 签名。"
    )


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

    if dpapi_path.exists() and not args.force and not args.from_backup:
        print(f"私钥已存在，未覆盖：{dpapi_path}")
        print("确实要重新生成请加 --force（注意：旧私钥签过的清单将无法再验证）")
        return 1

    if args.from_backup:
        # 换机器 / 重装系统后，用离线保存的明文备份重建 DPAPI 副本（不换钥匙）
        src = Path(args.from_backup)
        if not src.exists():
            raise SystemExit(f"找不到备份私钥：{src}")
        priv_pem = src.read_bytes()
        try:
            key = serialization.load_pem_private_key(priv_pem, password=None)
        except Exception as exc:  # noqa: BLE001
            raise SystemExit(f"备份文件不是合法的私钥 PEM：{type(exc).__name__}")
        pub_pem = key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        if PUBLIC_KEY_PATH.exists() and fingerprint(pub_pem) != fingerprint(PUBLIC_KEY_PATH.read_bytes()):
            raise SystemExit("备份私钥与仓库里的发版公钥不是一对，拒绝重建（换钥匙必须走 init --force 并重新发版）")
        PUBLIC_KEY_PATH.parent.mkdir(parents=True, exist_ok=True)
        PUBLIC_KEY_PATH.write_bytes(pub_pem)
        dpapi_path.write_bytes(dpapi_protect(priv_pem))
        print(f"已用备份重建 DPAPI 副本：{dpapi_path}（公钥指纹 {fingerprint(pub_pem)}）")
        return 0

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
    # 明文备份只写到显式指定的离线介质目录（--backup-dir）；默认不再把明文留在私钥目录里（复审第十轮 C-1）
    backup_path = None
    if args.backup_dir:
        bdir = Path(args.backup_dir)
        bdir.mkdir(parents=True, exist_ok=True)
        backup_path = bdir / "release_private_key.BACKUP.pem"
        backup_path.write_bytes(priv_pem)
        try:
            os.chmod(backup_path, 0o600)  # Windows 上只等于清只读位，真正的保护靠「介质离线」
        except OSError:
            pass

    PUBLIC_KEY_PATH.parent.mkdir(parents=True, exist_ok=True)
    PUBLIC_KEY_PATH.write_bytes(pub_pem)

    print("发版密钥已生成")
    print(f"  私钥(DPAPI)  {dpapi_path}")
    if backup_path:
        print(f"  私钥(明文备份) {backup_path}   ← 所在介质用完即拔，不要常插在中心机上")
    else:
        print("  私钥(明文备份) 未生成（要留离线备份请加 --backup-dir <可移动介质目录>，建议留两份）")
    print(f"  公钥          {PUBLIC_KEY_PATH}")
    print(f"  公钥指纹      {fingerprint(pub_pem)}")
    print()
    print("!! 记住：这把私钥丢了，就再也签不出更新包，只能逐台手工重装；")
    print("   发版签名不要在登记中心那台机器上做（中心被入侵 = 能推恶意更新）。")
    return 0


def cmd_sign(args) -> int:
    path = Path(args.manifest)
    data = json.loads(path.read_text(encoding="utf-8-sig"))
    version = data.get("version") or ""
    sha = data.get("sha256") or ""
    size = int(data.get("size") or 0)
    flavor = str(data.get("flavor") or "").strip().lower()
    if not version or not sha or size <= 0:
        raise SystemExit("清单缺 version/sha256/size，拒绝签名")

    priv_pem = load_private_pem(Path(args.keydir), args.key_file, args.allow_plain)
    key = serialization.load_pem_private_key(priv_pem, password=None)
    der = key.sign(canonical(version, sha, size, flavor), ec.ECDSA(hashes.SHA256()))
    r, s = utils.decode_dss_signature(der)
    # .NET 的 ECDsa.SignData 默认输出 IEEE P1363（r||s 各 32 字节），保持一致
    sig = base64.b64encode(r.to_bytes(32, "big") + s.to_bytes(32, "big")).decode()

    # 自检：签完立刻用仓库里的公钥验一遍，避免签错还发出去
    pub = serialization.load_pem_public_key(load_public_pem())
    pub.verify(
        utils.encode_dss_signature(r, s),
        canonical(version, sha, size, flavor),
        ec.ECDSA(hashes.SHA256()),
    )

    data["release_signature"] = sig
    data["release_key_fingerprint"] = fingerprint(load_public_pem())
    path.write_text(
        json.dumps(data, ensure_ascii=False, indent=4), encoding="utf-8-sig"
    )
    print(f"已签名 v{version}（{size} 字节，flavor={flavor or '-'}）→ {path}")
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
    if len(sig) != 64:
        print("签名长度不对（应为 64 字节 r||s）")
        return 5
    r = int.from_bytes(sig[:32], "big")
    s = int.from_bytes(sig[32:], "big")
    pub = serialization.load_pem_public_key(load_public_pem())
    try:
        pub.verify(
            utils.encode_dss_signature(r, s),
            canonical(data["version"], data["sha256"], int(data["size"]), str(data.get("flavor") or "")),
            ec.ECDSA(hashes.SHA256()),
        )
    except Exception as exc:  # noqa: BLE001
        print(f"验签失败：{type(exc).__name__}")
        return 5
    if args.zip:
        # 清单里的哈希/大小必须与实际安装包一致（复审第十轮 R9-3：不能带着新包旧清单发布）
        zip_path = Path(args.zip)
        actual = hashlib.sha256(zip_path.read_bytes()).hexdigest()
        if actual != str(data["sha256"]).lower() or zip_path.stat().st_size != int(data["size"]):
            print(f"清单与安装包不一致：清单 {data['sha256']}/{data['size']}，实际 {actual}/{zip_path.stat().st_size}")
            return 6
    print(f"验签通过：v{data['version']} / {data['size']} 字节 / flavor={data.get('flavor') or '-'}")
    return 0


def cmd_show(args) -> int:
    keydir = Path(args.keydir)
    print(f"私钥目录      {keydir}")
    print(f"  DPAPI 副本  {'存在' if (keydir / 'release_private_key.dpapi').exists() else '不存在'}")
    plain_exists = (keydir / "release_private_key.BACKUP.pem").exists()
    print(f"  明文备份    {'存在（请尽快离线保存后删除）' if plain_exists else '不存在'}")
    if PUBLIC_KEY_PATH.exists():
        pub = load_public_pem()
        print(f"发版公钥      {PUBLIC_KEY_PATH}")
        print(f"  指纹        {fingerprint(pub)}")
    else:
        print("发版公钥      不存在（还没 init）")
    # 明文私钥留在磁盘上 = 非零退出，便于打包脚本与巡检发现（复审第十轮 C-1）
    return 2 if plain_exists else 0


def main() -> int:
    ap = argparse.ArgumentParser(description="LanDocShare 发版签名密钥工具")
    ap.add_argument("--keydir", default=str(DEFAULT_KEYDIR))
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_init = sub.add_parser("init", help="生成发版密钥对")
    p_init.add_argument("--force", action="store_true", help="覆盖已有私钥（危险）")
    p_init.add_argument("--backup-dir", default="", help="把明文备份写到这个目录（可移动介质）；不给则不留明文")
    p_init.add_argument("--from-backup", default="", help="用离线保存的明文备份重建本机 DPAPI 副本（不换钥匙）")
    p_init.set_defaults(func=cmd_init)

    p_sign = sub.add_parser("sign", help="给 latest.json 加签名")
    p_sign.add_argument("manifest")
    p_sign.add_argument("--key-file", default="", help="显式指定明文私钥 PEM（离线签名，例如 U 盘上的文件）")
    p_sign.add_argument("--allow-plain", action="store_true", help="允许回退使用私钥目录里的明文备份（不建议）")
    p_sign.set_defaults(func=cmd_sign)

    p_verify = sub.add_parser("verify", help="校验 latest.json 的签名")
    p_verify.add_argument("manifest")
    p_verify.add_argument("--zip", default="", help="同时核对清单与该安装包的 sha256 / 大小一致")
    p_verify.set_defaults(func=cmd_verify)

    p_show = sub.add_parser("show", help="显示密钥状态")
    p_show.set_defaults(func=cmd_show)

    args = ap.parse_args()
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
