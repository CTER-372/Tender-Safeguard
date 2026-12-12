#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
HPYC .deb 打包器（可在 Windows / Linux 上运行，只做归档，不编译）。

产物: dist/hpyc_<version>_amd64.deb
- 源码安装到 /usr/share/hpyc/src
- 用户态在 dpkg 配置阶段用本机 gcc 构建
- 内核模块：优先打包 packaging/prebuilt/<kver> 下已签名的 .ko；
  缺失时才在安装期用 DKMS 现场编译（不签名）
- 私钥只留在构建机，绝不进入安装包
"""
import hashlib
import io
import os
import shutil
import sys
import tarfile
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PKG = "hpyc"
VERSION = "1.1.0"
ARCH = "amd64"
OUT = os.path.join(ROOT, "dist")
MTIME = 1700000000

SOURCE_ENTRIES = [
    "include", "kmod", "hv", "src", "cli", "sdk", "config", "rules",
    "init", "scripts", "dkms", "tests", "Makefile", "README.md",
]

# 构建机签好名的内核模块，按内核版本分目录存放
PREBUILT_DIR = os.path.join(ROOT, "packaging", "prebuilt")
# 构建机预编译并签名的用户态组件
USERSPACE_PREBUILT = os.path.join(PREBUILT_DIR, "userspace")

# 构建产物不应进入安装包
SKIP_NAMES = {
    "dist", "packaging", ".git", "__pycache__", ".tmp_versions",
    "modules.order", "Module.symvers",
}
SKIP_SUFFIX = (
    ".o", ".ko", ".a", ".cmd", ".mod", ".mod.c", ".symvers", ".order",
    ".d",
)
SKIP_FILES = {"hpycd", "hpycctl", "example_client"}


def log(msg):
    print("[build-deb] " + msg)


def should_skip(name):
    if name in SKIP_NAMES or name in SKIP_FILES:
        return True
    return name.endswith(SKIP_SUFFIX)


def copy_tree(src, dst):
    os.makedirs(dst, exist_ok=True)
    for name in os.listdir(src):
        if should_skip(name):
            continue
        s = os.path.join(src, name)
        d = os.path.join(dst, name)
        if os.path.isdir(s) and not os.path.islink(s):
            copy_tree(s, d)
        else:
            shutil.copy2(s, d)


def copy_prebuilt(src, dst):
    """复制预签名 .ko，按 <内核版本>/<模块名>.ko 保留目录结构。"""
    if not os.path.isdir(src):
        return 0
    count = 0
    for kver in sorted(os.listdir(src)):
        sdir = os.path.join(src, kver)
        if not os.path.isdir(sdir):
            continue
        for name in sorted(os.listdir(sdir)):
            if not name.endswith(".ko"):
                continue
            ddir = os.path.join(dst, kver)
            os.makedirs(ddir, exist_ok=True)
            shutil.copy2(os.path.join(sdir, name), os.path.join(ddir, name))
            count += 1
    return count


def copy_userspace_prebuilt(src, data, sigdir):
    """复制预编译用户态组件及其 .p7s 签名。"""
    if not os.path.isdir(src):
        return 0
    libdir = os.path.join(data, "usr", "lib", "hpyc")
    usig = os.path.join(sigdir, "userspace")
    os.makedirs(libdir, exist_ok=True)
    os.makedirs(usig, exist_ok=True)

    count = 0
    for name in ("hpycd", "hpycctl", "libhpyc_sdk.a"):
        p = os.path.join(src, name)
        if os.path.exists(p):
            shutil.copy2(p, os.path.join(libdir, name))
            count += 1
        s = os.path.join(src, name + ".p7s")
        if os.path.exists(s):
            shutil.copy2(s, os.path.join(usig, name + ".p7s"))
    return count


def write_file(path, data, mode=0o644):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    if isinstance(data, str):
        data = data.encode("utf-8")
    with open(path, "wb") as f:
        f.write(data)
    os.chmod(path, mode)


def tar_name(arc):
    rel = arc.replace(os.sep, "/")
    if rel.startswith("./"):
        return rel
    return "./" + rel.lstrip("/")


def add_symlink_to_tar(tf, arc, target):
    ti = tarfile.TarInfo(tar_name(arc))
    ti.type = tarfile.SYMTYPE
    ti.linkname = target
    ti.mode = 0o777
    ti.mtime = MTIME
    ti.uid = ti.gid = 0
    ti.uname = ti.gname = "root"
    tf.addfile(ti)


def mode_for(rel, is_dir):
    if is_dir:
        return 0o755
    base = os.path.basename(rel)
    if base in ("hpycd", "hpycctl", "postinst", "prerm", "postrm",
                "preinst"):
        return 0o755
    if rel.endswith(".sh"):
        return 0o755
    return 0o644


def add_to_tar(tf, full, arc):
    rel = tar_name(arc)
    if os.path.islink(full):
        ti = tarfile.TarInfo(rel)
        ti.type = tarfile.SYMTYPE
        ti.linkname = os.readlink(full)
        ti.mode = 0o777
        ti.mtime = MTIME
        ti.uid = ti.gid = 0
        ti.uname = ti.gname = "root"
        tf.addfile(ti)
        return
    if os.path.isdir(full):
        ti = tarfile.TarInfo(rel + "/")
        ti.type = tarfile.DIRTYPE
        ti.mode = 0o755
        ti.mtime = MTIME
        ti.uid = ti.gid = 0
        ti.uname = ti.gname = "root"
        tf.addfile(ti)
        for name in sorted(os.listdir(full)):
            add_to_tar(tf, os.path.join(full, name),
                       os.path.join(arc, name))
        return
    ti = tarfile.TarInfo(rel)
    ti.size = os.path.getsize(full)
    ti.mode = mode_for(rel, False)
    ti.mtime = MTIME
    ti.uid = ti.gid = 0
    ti.uname = ti.gname = "root"
    with open(full, "rb") as f:
        tf.addfile(ti, f)


def build_tar_gz(base, out_path, symlinks=()):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz", format=tarfile.GNU_FORMAT) as tf:
        for name in sorted(os.listdir(base)):
            add_to_tar(tf, os.path.join(base, name), name)
        for arc, target in symlinks:
            add_symlink_to_tar(tf, arc, target)
    data = buf.getvalue()
    with open(out_path, "wb") as f:
        f.write(data)
    return data


def ar_add(out, name, data, mode=0o100644):
    header = "%-16s%-12d%-6d%-6d%-8o%-10d`\n" % (
        name, MTIME, 0, 0, mode, len(data))
    out.write(header.encode("ascii"))
    out.write(data)
    if len(data) % 2:
        out.write(b"\n")


def main():
    deb_dir = os.path.join(ROOT, "packaging", "deb")
    sign_dir = os.path.join(ROOT, "packaging", "signing")
    os.makedirs(OUT, exist_ok=True)

    tmp = tempfile.mkdtemp(prefix="hpyc-deb-")
    try:
        data = os.path.join(tmp, "data")
        ctrl = os.path.join(tmp, "control")
        os.makedirs(data, exist_ok=True)
        os.makedirs(ctrl, exist_ok=True)

        log("复制源码")
        src_dst = os.path.join(data, "usr", "share", "hpyc", "src")
        for entry in SOURCE_ENTRIES:
            s = os.path.join(ROOT, entry)
            if not os.path.exists(s):
                log("跳过不存在的 " + entry)
                continue
            d = os.path.join(src_dst, entry)
            if os.path.isdir(s):
                copy_tree(s, d)
            else:
                os.makedirs(os.path.dirname(d), exist_ok=True)
                shutil.copy2(s, d)

        log("写入配置 / systemd / 桌面入口")
        write_file(os.path.join(data, "etc", "hpyc", "hpyc.conf"),
                   open(os.path.join(ROOT, "config", "hpyc.conf"), "rb").read())
        write_file(os.path.join(data, "etc", "hpyc", "rules.hpyc"),
                   open(os.path.join(ROOT, "rules", "default.rules"), "rb").read())
        write_file(os.path.join(data, "usr", "lib", "systemd", "system",
                                "hpycd.service"),
                   open(os.path.join(ROOT, "init", "hpycd.service"), "rb").read())
        write_file(os.path.join(data, "usr", "share", "applications",
                                "hpyc-status.desktop"),
                   open(os.path.join(deb_dir, "hpyc-status.desktop"), "rb").read())

        log("写入安装期脚本")
        libdir = os.path.join(data, "usr", "lib", "hpyc")
        os.makedirs(libdir, exist_ok=True)
        shutil.copy2(os.path.join(deb_dir, "build-kmod.sh"),
                     os.path.join(libdir, "build-kmod.sh"))
        os.chmod(os.path.join(libdir, "build-kmod.sh"), 0o755)
        shutil.copy2(os.path.join(deb_dir, "status-ui.sh"),
                     os.path.join(libdir, "status-ui.sh"))
        os.chmod(os.path.join(libdir, "status-ui.sh"), 0o755)

        log("写入签名材料（仅公钥；私钥不进入安装包）")
        sdest = os.path.join(data, "usr", "share", "hpyc", "signing")
        os.makedirs(sdest, exist_ok=True)
        for name in ("userspace.crt", "kmod.crt", "hv.crt", "root-ca.crt",
                     "hpyc-mok.der", "README.txt"):
            p = os.path.join(sign_dir, name)
            if os.path.exists(p):
                shutil.copy2(p, os.path.join(sdest, name))

        log("收集预签名内核模块")
        n_ko = copy_prebuilt(PREBUILT_DIR, os.path.join(
            data, "usr", "share", "hpyc", "prebuilt"))
        if n_ko:
            log("已打包 %d 个预签名模块（安装时无需私钥）" % n_ko)
        else:
            log("未发现预签名模块，安装时将回落到 DKMS 现场编译（不签名）")

        log("收集预编译用户态组件")
        n_us = copy_userspace_prebuilt(USERSPACE_PREBUILT, data, sdest)
        if n_us:
            log("已打包 %d 个已签名用户态组件" % n_us)
        else:
            log("未发现预编译用户态组件，安装时将现场编译")

        log("创建符号链接")
        os.makedirs(os.path.join(data, "usr", "sbin"), exist_ok=True)
        os.makedirs(os.path.join(data, "usr", "bin"), exist_ok=True)
        symlinks = [
            ("usr/sbin/hpycd", "/usr/lib/hpyc/hpycd"),
            ("usr/bin/hpycctl", "/usr/lib/hpyc/hpycctl"),
            ("usr/sbin/hpyc-build-kmod", "/usr/lib/hpyc/build-kmod.sh"),
        ]

        log("生成 control.tar.gz")
        for name in ("control", "conffiles", "postinst", "prerm", "postrm"):
            shutil.copy2(os.path.join(deb_dir, name), os.path.join(ctrl, name))
            if name in ("postinst", "prerm", "postrm"):
                os.chmod(os.path.join(ctrl, name), 0o755)

        control_tgz = os.path.join(tmp, "control.tar.gz")
        data_tgz = os.path.join(tmp, "data.tar.gz")
        ctrl_blob = build_tar_gz(ctrl, control_tgz)
        data_blob = build_tar_gz(data, data_tgz, symlinks)

        deb_path = os.path.join(OUT, "%s_%s_%s.deb" % (PKG, VERSION, ARCH))
        log("写入 " + deb_path)
        with open(deb_path, "wb") as f:
            f.write(b"!<arch>\n")
            ar_add(f, "debian-binary", b"2.0\n")
            ar_add(f, "control.tar.gz", ctrl_blob)
            ar_add(f, "data.tar.gz", data_blob)

        digest = hashlib.sha256(open(deb_path, "rb").read()).hexdigest()
        write_file(deb_path + ".sha256",
                   "%s  %s\n" % (digest, os.path.basename(deb_path)))
        log("完成，大小 %.1f KB" % (os.path.getsize(deb_path) / 1024.0))
        log("SHA256 " + digest)
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
