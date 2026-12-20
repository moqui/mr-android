#!/usr/bin/env python3
"""
repack_and_verify.py — Userspace PAX-tar injector & strict pre-sign verification gates
for GrapheneOS Security Preview (*01) system_ext repacking.

Subcommands:
  inject-pax         Append overlay files onto an exported system_ext PAX tar stream,
                     resolving NUL-terminated SELinux labels from official
                     plat_file_contexts + system_ext_file_contexts.
  verify-tree-diff   Compare original vs rebuilt liberofs manifests (100% metadata,
                     SHA-256, mtime, nlink, hardlinks, symlinks, ALL xattrs, and
                     EROFS superblock feature_incompat subset).
  verify-apk-gates   Verify MrPhone.apk certificate SHA-256, privapp permission parity
                     against target framework-res.apk, and all 4 SMS-role components.
  verify-super-headroom  Check that dynamic partition sizes fit inside payload.bin
                     google_dynamic_partitions max group size.
"""

import argparse
import hashlib
import io
import json
import os
import re
import struct
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path


# ---------- SELinux file_contexts matcher (AOSP selabel_file semantics) ----------

class FileContexts:
    def __init__(self, paths):
        self.rules = []
        for p in paths:
            if not p or not os.path.exists(p):
                continue
            with open(p, "r", encoding="utf-8", errors="replace") as f:
                for raw in f:
                    line = raw.strip()
                    if not line or line.startswith("#"):
                        continue
                    parts = line.split()
                    if len(parts) < 2:
                        continue
                    pattern = parts[0]
                    if len(parts) == 2:
                        ftype = None
                        ctx = parts[1]
                    else:
                        ftype = parts[1]
                        ctx = parts[2]
                    if ctx == "<<none>>":
                        continue
                    try:
                        rx = re.compile(r"\A(?:" + pattern + r")\Z")
                    except re.error:
                        continue
                    self.rules.append((rx, ftype, ctx))

    def lookup(self, full_path: str, ftype: str) -> bytes:
        # ftype: "--" (regular), "-d" (dir), "-l" (symlink)
        matched = None
        for rx, rtype, ctx in self.rules:
            if rtype is not None and rtype != ftype:
                continue
            if rx.match(full_path):
                matched = ctx
        if not matched:
            raise RuntimeError(f"No SELinux file_contexts match for {full_path} ({ftype})")
        return matched.encode("utf-8") + b"\x00"


# ---------- PAX tar helpers ----------

def pax_record(key: str, val: bytes) -> bytes:
    body = b" " + key.encode("utf-8") + b"=" + val + b"\n"
    digits = 1
    while True:
        total = digits + len(body)
        if len(str(total)) == digits:
            break
        digits = len(str(total))
    return str(digits + len(body)).encode("ascii") + body


def ustar_header(name: str, typeflag: bytes, mode: int, uid: int, gid: int,
                 size: int, mtime: int, linkname: str = "") -> bytes:
    blk = bytearray(512)
    nb = name.encode("utf-8")[:100]
    blk[0:len(nb)] = nb
    blk[100:108] = f"{mode & 0o7777:07o}\0".encode("ascii")
    blk[108:116] = f"{uid if uid <= 0o7777777 else 0:07o}\0".encode("ascii")
    blk[116:124] = f"{gid if gid <= 0o7777777 else 0:07o}\0".encode("ascii")
    blk[124:136] = f"{size if size <= 0o77777777777 else 0:011o}\0".encode("ascii")
    blk[136:148] = f"{mtime if mtime <= 0o77777777777 else 0:011o}\0".encode("ascii")
    blk[148:156] = b"        "
    blk[156:157] = typeflag
    lb = linkname.encode("utf-8")[:100]
    blk[157:157 + len(lb)] = lb
    blk[257:263] = b"ustar\0"
    blk[263:265] = b"00"
    chk = sum(blk)
    blk[148:156] = f"{chk:06o}\0 ".encode("ascii")
    return bytes(blk)


def pad512(data: bytes) -> bytes:
    rem = len(data) % 512
    return data if rem == 0 else data + b"\x00" * (512 - rem)


def make_pax_entry(rel_path: str, is_dir: bool, mode: int, mtime: int,
                   selinux_label: bytes, content: bytes = b"") -> bytes:
    out = bytearray()
    pax = bytearray()
    pax += pax_record("path", rel_path.encode("utf-8"))
    pax += pax_record("uid", b"0")
    pax += pax_record("gid", b"0")
    pax += pax_record("mtime", str(mtime).encode("ascii"))
    pax += pax_record("SCHILY.xattr.security.selinux", selinux_label)

    out += ustar_header("PaxHeaders", b"x", 0o644, 0, 0, len(pax), mtime)
    out += pad512(bytes(pax))

    typeflag = b"5" if is_dir else b"0"
    size = 0 if is_dir else len(content)
    out += ustar_header(rel_path, typeflag, mode, 0, 0, size, mtime)
    if not is_dir and size > 0:
        out += pad512(content)
    return bytes(out)


def filter_pax_tar(in_tar: str, out_fh, skip_rel_paths: set):
    """Stream existing PAX tar records verbatim while omitting any path in skip_rel_paths."""
    with open(in_tar, "rb") as f:
        pending_pax_blocks = b""
        pending_pax_path = None
        while True:
            hdr = f.read(512)
            if len(hdr) < 512 or hdr == b"\x00" * 512:
                break
            typeflag = hdr[156:157]
            size = int(hdr[124:136].rstrip(b"\x00 ").decode("ascii") or "0", 8)
            blocks_len = ((size + 511) // 512) * 512
            payload = f.read(blocks_len) if blocks_len > 0 else b""
            if typeflag == b"x":
                pending_pax_blocks = hdr + payload
                # Parse 'path' from PAX payload
                pending_pax_path = None
                raw = payload[:size]
                i = 0
                while i < len(raw):
                    sp = raw.find(b" ", i)
                    if sp < 0:
                        break
                    rec_len = int(raw[i:sp].decode("ascii"))
                    rec = raw[sp + 1:i + rec_len - 1]
                    if rec.startswith(b"path="):
                        pending_pax_path = rec[5:].decode("utf-8")
                    i += rec_len
                continue

            entry_path = pending_pax_path or hdr[0:100].split(b"\x00", 1)[0].decode("utf-8")
            if entry_path.lstrip("./") in skip_rel_paths:
                pending_pax_blocks = b""
                pending_pax_path = None
                continue

            if pending_pax_blocks:
                out_fh.write(pending_pax_blocks)
                pending_pax_blocks = b""
                pending_pax_path = None
            out_fh.write(hdr)
            if payload:
                out_fh.write(payload)


# ---------- Subcommand 1: inject-pax ----------

def cmd_inject_pax(args):
    fc = FileContexts(args.file_contexts)
    with open(args.orig_manifest, "r", encoding="utf-8") as f:
        orig_manifest = json.load(f)

    existing_paths = {e["path"] for e in orig_manifest["entries"]}
    default_mtime = int(orig_manifest["superblock"]["build_time"])

    # Determine files to inject: --inject <rel_path>=<host_file>
    inject_files = []
    replace_paths = set()
    for spec in args.inject:
        rel, host_path = spec.split("=", 1)
        rel = rel.lstrip("/")
        if ("/" + rel) in existing_paths:
            replace_paths.add(rel)
        inject_files.append((rel, host_path))

    # Optional: update existing /overlay/config/config.xml if present
    updated_overlay_config = None
    if args.overlay_config_pkg and "/overlay/config/config.xml" in existing_paths:
        if not args.existing_overlay_config or not os.path.exists(args.existing_overlay_config):
            raise RuntimeError("system_ext has /overlay/config/config.xml; pass --existing-overlay-config")
        with open(args.existing_overlay_config, "r", encoding="utf-8") as f:
            xml_text = f.read()
        pkg = args.overlay_config_pkg
        entry_line = f'    <overlay package="{pkg}" enabled="true" mutable="false" />\n'
        if f'package="{pkg}"' not in xml_text:
            idx = xml_text.rfind("</config>")
            if idx < 0:
                raise RuntimeError("Unexpected /overlay/config/config.xml format (missing </config>)")
            xml_text = xml_text[:idx] + entry_line + xml_text[idx:]
        updated_overlay_config = xml_text.encode("utf-8")
        replace_paths.add("overlay/config/config.xml")

    # Compute missing parent directories to create cleanly
    dirs_to_create = []
    seen_dirs = set(existing_paths)
    for rel, _ in inject_files:
        parts = rel.split("/")[:-1]
        cur = ""
        for part in parts:
            cur = f"{cur}/{part}" if cur else f"/{part}"
            if cur not in seen_dirs:
                seen_dirs.add(cur)
                dirs_to_create.append(cur.lstrip("/"))

    added_manifest = {"added_dirs": [], "added_files": [], "replaced_files": sorted(replace_paths)}

    with open(args.out_tar, "wb") as out_fh:
        filter_pax_tar(args.in_tar, out_fh, replace_paths)

        for d in dirs_to_create:
            label = fc.lookup(f"/system_ext/{d}", "-d")
            out_fh.write(make_pax_entry(d, is_dir=True, mode=0o755, mtime=default_mtime, selinux_label=label))
            added_manifest["added_dirs"].append({"path": "/" + d, "selinux_hex": label.hex()})

        for rel, host_path in inject_files:
            with open(host_path, "rb") as hf:
                data = hf.read()
            label = fc.lookup(f"/system_ext/{rel}", "--")
            out_fh.write(make_pax_entry(rel, is_dir=False, mode=0o644, mtime=default_mtime,
                                        selinux_label=label, content=data))
            added_manifest["added_files"].append({
                "path": "/" + rel,
                "sha256": hashlib.sha256(data).hexdigest(),
                "size": len(data),
                "selinux_hex": label.hex(),
            })

        if updated_overlay_config is not None:
            label = fc.lookup("/system_ext/overlay/config/config.xml", "--")
            out_fh.write(make_pax_entry("overlay/config/config.xml", is_dir=False, mode=0o644,
                                        mtime=default_mtime, selinux_label=label,
                                        content=updated_overlay_config))
            added_manifest["added_files"].append({
                "path": "/overlay/config/config.xml",
                "sha256": hashlib.sha256(updated_overlay_config).hexdigest(),
                "size": len(updated_overlay_config),
                "selinux_hex": label.hex(),
            })

        out_fh.write(b"\x00" * 1024)

    if args.plan_json:
        with open(args.plan_json, "w", encoding="utf-8") as f:
            json.dump(added_manifest, f, indent=2)
    print(f"OK: injected {len(dirs_to_create)} dirs, {len(inject_files)} files (replaced={len(replace_paths)}) -> {args.out_tar}")


# ---------- Subcommand 1b: inject-ext4 ----------

def cmd_inject_ext4(args):
    import shutil
    import tempfile

    fc = FileContexts(args.file_contexts)
    with open(args.orig_manifest, "r", encoding="utf-8") as f:
        orig_manifest = json.load(f)

    orig_entries = {e["path"]: e for e in orig_manifest["entries"]}
    existing_paths = set(orig_entries.keys())
    # Match Android's deterministic mtime on existing root/entries
    default_mtime = int(orig_entries.get("/", {}).get("mtime", 1230768000))

    inject_files = []
    replace_paths = set()
    total_added_bytes = 0
    for spec in args.inject:
        rel, host_path = spec.split("=", 1)
        rel = rel.lstrip("/")
        if ("/" + rel) in existing_paths:
            replace_paths.add(rel)
        total_added_bytes += os.path.getsize(host_path)
        inject_files.append((rel, host_path))

    updated_overlay_config = None
    if args.overlay_config_pkg and "/overlay/config/config.xml" in existing_paths:
        if not args.existing_overlay_config or not os.path.exists(args.existing_overlay_config):
            raise RuntimeError("system_ext has /overlay/config/config.xml; pass --existing-overlay-config")
        with open(args.existing_overlay_config, "r", encoding="utf-8") as f:
            xml_text = f.read()
        pkg = args.overlay_config_pkg
        entry_line = f'    <overlay package="{pkg}" enabled="true" mutable="false" />\n'
        if f'package="{pkg}"' not in xml_text:
            idx = xml_text.rfind("</config>")
            if idx < 0:
                raise RuntimeError("Unexpected /overlay/config/config.xml format")
            xml_text = xml_text[:idx] + entry_line + xml_text[idx:]
        updated_overlay_config = xml_text.encode("utf-8")
        total_added_bytes += len(updated_overlay_config)
        replace_paths.add("overlay/config/config.xml")

    dirs_to_create = []
    seen_dirs = set(existing_paths)
    touched_existing_parents = set()
    for rel, _ in inject_files:
        parts = rel.split("/")[:-1]
        cur = ""
        for part in parts:
            parent = cur if cur else "/"
            cur = f"{cur}/{part}" if cur else f"/{part}"
            if cur not in seen_dirs:
                seen_dirs.add(cur)
                dirs_to_create.append(cur.lstrip("/"))
                if parent in orig_entries:
                    touched_existing_parents.add(parent)
        last_parent = "/" + "/".join(parts) if parts else "/"
        if last_parent in orig_entries:
            touched_existing_parents.add(last_parent)

    shutil.copyfile(args.in_img, args.out_img)

    # 1. Grow image FIRST so e2fsck -E unshare_blocks has enough free blocks to clone
    # deduplicated shared blocks (even when original ext4 has 0% free blocks), plus
    # added_bytes + 64 MiB headroom for new files and free inodes.
    cur_sz = os.path.getsize(args.out_img)
    extra_bytes = max(64 * 1024 * 1024, total_added_bytes + 64 * 1024 * 1024, cur_sz // 2)
    new_sz = ((cur_sz + extra_bytes + 4095) // 4096) * 4096
    os.truncate(args.out_img, new_sz)
    subprocess.run(["resize2fs", "-f", args.out_img], check=True)

    rc = subprocess.run(["e2fsck", "-fy", "-E", "unshare_blocks", args.out_img],
                        capture_output=True, text=True)
    if rc.returncode not in (0, 1):
        raise RuntimeError(f"e2fsck unshare_blocks failed ({rc.returncode}): {rc.stderr}")

    added_manifest = {"added_dirs": [], "added_files": [], "replaced_files": sorted(replace_paths)}

    with tempfile.TemporaryDirectory() as tmp:
        cmds = []
        ea_idx = 0

        def make_ea_file(label_bytes: bytes) -> str:
            nonlocal ea_idx
            p = os.path.join(tmp, f"ea_{ea_idx}.bin")
            ea_idx += 1
            with open(p, "wb") as ef:
                ef.write(label_bytes)
            return p

        for d in dirs_to_create:
            abs_p = "/" + d
            label = fc.lookup(f"/system_ext/{d}", "-d")
            ea_file = make_ea_file(label)
            cmds.append(f"mkdir {abs_p}")
            cmds.append(f"set_inode_field {abs_p} uid 0")
            cmds.append(f"set_inode_field {abs_p} gid 0")
            cmds.append(f"set_inode_field {abs_p} mode 040755")
            cmds.append(f"set_inode_field {abs_p} mtime @{default_mtime}")
            cmds.append(f"set_inode_field {abs_p} atime @{default_mtime}")
            cmds.append(f"set_inode_field {abs_p} ctime @{default_mtime}")
            cmds.append(f"ea_set -f {ea_file} {abs_p} security.selinux")
            added_manifest["added_dirs"].append({"path": abs_p, "selinux_hex": label.hex()})

        for rel, host_path in inject_files:
            abs_p = "/" + rel
            with open(host_path, "rb") as hf:
                data = hf.read()
            label = fc.lookup(f"/system_ext/{rel}", "--")
            ea_file = make_ea_file(label)
            if rel in replace_paths:
                cmds.append(f"rm {abs_p}")
            cmds.append(f"write {host_path} {abs_p}")
            cmds.append(f"set_inode_field {abs_p} uid 0")
            cmds.append(f"set_inode_field {abs_p} gid 0")
            cmds.append(f"set_inode_field {abs_p} mode 0100644")
            cmds.append(f"set_inode_field {abs_p} mtime @{default_mtime}")
            cmds.append(f"set_inode_field {abs_p} atime @{default_mtime}")
            cmds.append(f"set_inode_field {abs_p} ctime @{default_mtime}")
            cmds.append(f"ea_set -f {ea_file} {abs_p} security.selinux")
            added_manifest["added_files"].append({
                "path": abs_p,
                "sha256": hashlib.sha256(data).hexdigest(),
                "size": len(data),
                "selinux_hex": label.hex(),
            })

        if updated_overlay_config is not None:
            cfg_tmp = os.path.join(tmp, "config.xml")
            with open(cfg_tmp, "wb") as cf:
                cf.write(updated_overlay_config)
            abs_p = "/overlay/config/config.xml"
            label = fc.lookup("/system_ext/overlay/config/config.xml", "--")
            ea_file = make_ea_file(label)
            cmds.append(f"rm {abs_p}")
            cmds.append(f"write {cfg_tmp} {abs_p}")
            cmds.append(f"set_inode_field {abs_p} uid 0")
            cmds.append(f"set_inode_field {abs_p} gid 0")
            cmds.append(f"set_inode_field {abs_p} mode 0100644")
            cmds.append(f"set_inode_field {abs_p} mtime @{default_mtime}")
            cmds.append(f"set_inode_field {abs_p} atime @{default_mtime}")
            cmds.append(f"set_inode_field {abs_p} ctime @{default_mtime}")
            cmds.append(f"ea_set -f {ea_file} {abs_p} security.selinux")
            added_manifest["added_files"].append({
                "path": abs_p,
                "sha256": hashlib.sha256(updated_overlay_config).hexdigest(),
                "size": len(updated_overlay_config),
                "selinux_hex": label.hex(),
            })

        # Restore original mtime/mtime_extra on touched pre-existing parent dirs
        for parent in sorted(touched_existing_parents):
            om = int(orig_entries[parent]["mtime"])
            cmds.append(f"set_inode_field {parent} mtime @{om}")
            cmds.append(f"set_inode_field {parent} mtime_extra 0")

        cmd_file = os.path.join(tmp, "debugfs.cmd")
        with open(cmd_file, "w", encoding="utf-8") as cf:
            cf.write("\n".join(cmds) + "\n")
        res = subprocess.run(["debugfs", "-w", "-f", cmd_file, args.out_img],
                             capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(f"debugfs failed: {res.stderr}")

    # Shrink back cleanly to minimum 4K-aligned size and fsck
    subprocess.run(["resize2fs", "-M", args.out_img], check=True)
    rc2 = subprocess.run(["e2fsck", "-fy", args.out_img], capture_output=True, text=True)
    if rc2.returncode not in (0, 1):
        raise RuntimeError(f"e2fsck final check failed ({rc2.returncode}): {rc2.stderr}")
    # Ensure exact 4096-byte multiple for AVB hashtree footer
    sz = os.path.getsize(args.out_img)
    if sz % 4096 != 0:
        os.truncate(args.out_img, ((sz + 4095) // 4096) * 4096)

    if args.plan_json:
        with open(args.plan_json, "w", encoding="utf-8") as f:
            json.dump(added_manifest, f, indent=2)
    print(f"OK: ext4 injected {len(dirs_to_create)} dirs, {len(inject_files)} files -> {args.out_img} ({os.path.getsize(args.out_img)} bytes)")


# ---------- Subcommand 2: verify-tree-diff ----------

def cmd_verify_tree_diff(args):
    with open(args.orig_manifest, "r", encoding="utf-8") as f:
        orig = json.load(f)
    with open(args.new_manifest, "r", encoding="utf-8") as f:
        new = json.load(f)
    with open(args.plan_json, "r", encoding="utf-8") as f:
        plan = json.load(f)

    # 1. Superblock feature_incompat subset check
    orig_incompat = orig["superblock"]["feature_incompat"]
    new_incompat = new["superblock"]["feature_incompat"]
    extra_incompat = new_incompat & ~orig_incompat
    if extra_incompat != 0:
        raise SystemExit(
            f"FAIL: rebuilt EROFS feature_incompat (0x{new_incompat:x}) has extra bits "
            f"(0x{extra_incompat:x}) not in original (0x{orig_incompat:x})"
        )

    orig_map = {e["path"]: e for e in orig["entries"]}
    new_map = {e["path"]: e for e in new["entries"]}

    expected_added_dirs = {d["path"]: d for d in plan["added_dirs"]}
    expected_added_files = {f["path"]: f for f in plan["added_files"]}
    replaced_paths = {"/" + p.lstrip("/") for p in plan["replaced_files"]}

    errors = []

    # 2. Every pre-existing entry must survive unchanged (except explicitly replaced files)
    for path, oe in orig_map.items():
        if path in replaced_paths:
            continue
        if path not in new_map:
            errors.append(f"MISSING pre-existing path: {path}")
            continue
        ne = new_map[path]
        # Note: nlink on parent directories of newly added subdirs increases legitimately.
        for field in ("type", "mode", "uid", "gid", "mtime", "mtime_nsec", "size",
                      "sha256", "symlink", "hardlink_of", "rdev_major", "rdev_minor", "xattrs"):
            if oe.get(field) != ne.get(field):
                errors.append(f"MISMATCH {path} field={field}: orig={oe.get(field)!r} new={ne.get(field)!r}")
        if oe["type"] != "dir" and oe.get("nlink") != ne.get("nlink"):
            errors.append(f"MISMATCH {path} nlink: orig={oe.get('nlink')} new={ne.get('nlink')}")

    # 3. Every new or replaced entry must be strictly in plan and match exact SHA-256 + NUL-terminated selinux xattr
    for path, ne in new_map.items():
        if path in orig_map and path not in replaced_paths:
            continue
        if path in expected_added_dirs:
            spec = expected_added_dirs[path]
            xmap = dict(ne["xattrs"])
            if ne["type"] != "dir" or ne["uid"] != 0 or ne["gid"] != 0 or ne["mode"] != 0o755:
                errors.append(f"BAD added dir metadata {path}: {ne}")
            if xmap.get("security.selinux") != spec["selinux_hex"]:
                errors.append(f"BAD added dir selinux {path}: got={xmap.get('security.selinux')} want={spec['selinux_hex']}")
        elif path in expected_added_files:
            spec = expected_added_files[path]
            xmap = dict(ne["xattrs"])
            if ne["type"] != "reg" or ne["uid"] != 0 or ne["gid"] != 0 or ne["mode"] != 0o644:
                errors.append(f"BAD added file metadata {path}: {ne}")
            if ne.get("sha256") != spec["sha256"] or ne.get("size") != spec["size"]:
                errors.append(f"BAD added file digest/size {path}")
            if xmap.get("security.selinux") != spec["selinux_hex"]:
                errors.append(f"BAD added file selinux {path}: got={xmap.get('security.selinux')} want={spec['selinux_hex']}")
            if not xmap.get("security.selinux", "").endswith("00"):
                errors.append(f"BAD added file selinux missing trailing NUL: {path}")
        else:
            errors.append(f"UNEXPECTED new path in rebuilt image: {path}")

    # 4. Ensure every planned addition actually exists in new image
    for p in list(expected_added_dirs) + list(expected_added_files):
        if p not in new_map:
            errors.append(f"PLANNED addition missing in rebuilt image: {p}")

    if errors:
        for e in errors[:40]:
            print(e, file=sys.stderr)
        raise SystemExit(f"FAIL: tree-diff found {len(errors)} errors")

    print(
        f"PASS: liberofs tree-diff verified {len(orig_map)} original entries byte-for-byte "
        f"(xattrs/mtime/nlink/hardlinks/symlinks/sha256), +{len(expected_added_dirs)} dirs, "
        f"+{len(expected_added_files)} files, feature_incompat 0x{new_incompat:x} <= 0x{orig_incompat:x}"
    )


# ---------- Subcommand 3: verify-apk-gates ----------

def parse_framework_privileged_permissions(framework_res_apk: str) -> set:
    out = subprocess.check_output(
        ["aapt2", "dump", "xmltree", "--file", "AndroidManifest.xml", framework_res_apk],
        text=True, errors="replace"
    )
    priv_perms = set()
    in_perm = False
    cur_name = None
    cur_level = None

    def flush():
        nonlocal cur_name, cur_level
        if cur_name and cur_level is not None:
            # ProtectionInfo.PROTECTION_FLAG_PRIVILEGED = 0x10
            if (cur_level & 0x10) != 0:
                priv_perms.add(cur_name)
        cur_name = None
        cur_level = None

    for line in out.splitlines():
        s = line.strip()
        if s.startswith("E: permission "):
            flush()
            in_perm = True
        elif s.startswith("E: ") and not s.startswith("E: permission "):
            flush()
            in_perm = False
        elif in_perm:
            m = re.search(r'A: (?:http://schemas\.android\.com/apk/res/android:)?(?:android:)?name\([^)]+\)="([^"]+)"', s)
            if m:
                cur_name = m.group(1)
            m2 = re.search(r'A: (?:http://schemas\.android\.com/apk/res/android:)?(?:android:)?protectionLevel\([^)]+\)=(?:\(type 0x[0-9a-f]+\))?0x([0-9a-f]+)', s)
            if m2:
                cur_level = int(m2.group(1), 16)
    flush()
    if len(priv_perms) < 20:
        raise RuntimeError(f"Unexpectedly few privileged permissions parsed from framework-res.apk: {len(priv_perms)}")
    return priv_perms


def parse_apk_requested_permissions(apk_path: str) -> set:
    out = subprocess.check_output(["aapt2", "dump", "permissions", apk_path], text=True, errors="replace")
    perms = set()
    for line in out.splitlines():
        m = re.search(r"uses-permission:\s*name='([^']+)'", line)
        if m:
            perms.add(m.group(1))
    return perms


def verify_sms_role_components(apk_path: str) -> list:
    """Verify all 4 required components in roles.xml for android.app.role.SMS."""
    out = subprocess.check_output(
        ["aapt2", "dump", "xmltree", "--file", "AndroidManifest.xml", apk_path],
        text=True, errors="replace"
    )
    components = []
    cur_comp = None
    cur_comp_depth = -1

    for line in out.splitlines():
        indent = len(line) - len(line.lstrip(" "))
        s = line.strip()
        if s.startswith("E: "):
            tag = s.split()[1]
            if cur_comp is not None and indent <= cur_comp_depth:
                components.append(cur_comp)
                cur_comp = None
                cur_comp_depth = -1
            if tag in ("receiver", "service", "activity", "activity-alias"):
                cur_comp = {"tag": tag, "permission": None, "actions": set(), "schemes": set(), "mimes": set()}
                cur_comp_depth = indent
        elif cur_comp is not None and s.startswith("A: "):
            m = re.search(r'A: (?:http://schemas\.android\.com/apk/res/android:)?(?:android:)?permission\([^)]+\)="([^"]+)"', s)
            if m and cur_comp["permission"] is None:
                cur_comp["permission"] = m.group(1)
            m = re.search(r'A: (?:http://schemas\.android\.com/apk/res/android:)?(?:android:)?name\([^)]+\)="([^"]+)"', s)
            if m and m.group(1).startswith("android."):
                cur_comp["actions"].add(m.group(1))
            m = re.search(r'A: (?:http://schemas\.android\.com/apk/res/android:)?(?:android:)?scheme\([^)]+\)="([^"]+)"', s)
            if m:
                cur_comp["schemes"].add(m.group(1))
            m = re.search(r'A: (?:http://schemas\.android\.com/apk/res/android:)?(?:android:)?mimeType\([^)]+\)="([^"]+)"', s)
            if m:
                cur_comp["mimes"].add(m.group(1))
    if cur_comp is not None:
        components.append(cur_comp)

    missing = []
    if not any(c["tag"] == "receiver" and c["permission"] == "android.permission.BROADCAST_SMS"
               and "android.provider.Telephony.SMS_DELIVER" in c["actions"] for c in components):
        missing.append("receiver(BROADCAST_SMS + SMS_DELIVER)")
    if not any(c["tag"] == "receiver" and c["permission"] == "android.permission.BROADCAST_WAP_PUSH"
               and "android.provider.Telephony.WAP_PUSH_DELIVER" in c["actions"]
               and "application/vnd.wap.mms-message" in c["mimes"] for c in components):
        missing.append("receiver(BROADCAST_WAP_PUSH + WAP_PUSH_DELIVER + application/vnd.wap.mms-message)")
    if not any(c["tag"] == "service" and c["permission"] == "android.permission.SEND_RESPOND_VIA_MESSAGE"
               and "android.intent.action.RESPOND_VIA_MESSAGE" in c["actions"]
               and "smsto" in c["schemes"] for c in components):
        missing.append("service(SEND_RESPOND_VIA_MESSAGE + RESPOND_VIA_MESSAGE + smsto)")
    if not any(c["tag"] in ("activity", "activity-alias")
               and "android.intent.action.SENDTO" in c["actions"]
               and "android.intent.category.DEFAULT" in c["actions"]
               and "smsto" in c["schemes"] for c in components):
        missing.append("activity(SENDTO + CATEGORY_DEFAULT + smsto)")
    return missing


def cmd_verify_apk_gates(args):
    # 1. Verify APK signature + optional pinned certificate SHA-256
    sig_out = subprocess.check_output(
        ["apksigner", "verify", "--print-certs", args.apk], text=True, errors="replace"
    )
    m = re.search(r"certificate SHA-256 digest:\s*([0-9a-fA-F]{64})", sig_out)
    if not m:
        raise SystemExit("FAIL: could not read APK signer SHA-256")
    apk_cert = m.group(1).lower()
    if args.expected_cert_sha256 and apk_cert != args.expected_cert_sha256.lower():
        raise SystemExit(f"FAIL: APK cert {apk_cert} != expected {args.expected_cert_sha256.lower()}")

    # 2. Privapp parity gate against target framework-res.apk
    fw_priv = parse_framework_privileged_permissions(args.framework_res)
    apk_reqs = parse_apk_requested_permissions(args.apk)
    apk_priv = apk_reqs & fw_priv

    tree = ET.parse(args.privapp_xml)
    root = tree.getroot()
    xml_priv = set()
    for elem in root.findall(".//privapp-permissions"):
        if elem.attrib.get("package") == args.package:
            for p in elem.findall("permission"):
                xml_priv.add(p.attrib["name"])

    missing_from_xml = apk_priv - xml_priv
    extra_in_xml = xml_priv - apk_priv
    if missing_from_xml or extra_in_xml:
        raise SystemExit(
            f"FAIL: privapp parity mismatch for {args.package}: "
            f"missing_from_allowlist={sorted(missing_from_xml)} extra_in_allowlist={sorted(extra_in_xml)}"
        )

    # 3. Verify SMS-role required components (unless explicitly skipped for synthetic probe)
    if not args.skip_sms_role_check:
        missing_comps = verify_sms_role_components(args.apk)
        if missing_comps:
            raise SystemExit(f"FAIL: {args.apk} missing SMS role components: {missing_comps}")

    # 4. Verify required RCS role permissions are requested in manifest (if strict)
    if not args.skip_rcs_perm_check:
        for req in ("android.permission.PERFORM_IMS_SINGLE_REGISTRATION",
                    "android.permission.ACCESS_RCS_USER_CAPABILITY_EXCHANGE"):
            if req not in apk_reqs:
                raise SystemExit(f"FAIL: {args.apk} missing <uses-permission> {req}")

    print(
        f"PASS: APK gates ok (cert={apk_cert[:16]}..., "
        f"privapp_exact_match={sorted(apk_priv)}, sms_role_ok={not args.skip_sms_role_check})"
    )


# ---------- Subcommand 4: verify-super-headroom ----------

def cmd_verify_super_headroom(args):
    import tempfile
    import zipfile

    with tempfile.NamedTemporaryFile(suffix=".bin") as tf:
        with zipfile.ZipFile(args.ota_zip, "r") as zf:
            with zf.open("payload.bin") as pf:
                tf.write(pf.read(4 * 1024 * 1024))
        tf.flush()
        out = subprocess.check_output(["avbroot", "payload", "info", "-i", tf.name],
                                      text=True, errors="replace")

    # Parse PartitionUpdate blocks: partition_name + new_partition_info.size
    part_sizes = {}
    for m in re.finditer(
        r'partition_name:\s*"([^"]+)".*?new_partition_info:\s*Some\(\s*PartitionInfo\s*\{\s*size:\s*Some\(\s*(\d+)',
        out, re.DOTALL
    ):
        part_sizes[m.group(1)] = int(m.group(2))

    # Parse DynamicPartitionGroup blocks
    groups = []
    for m in re.finditer(
        r'DynamicPartitionGroup\s*\{\s*name:\s*"([^"]+)",\s*size:\s*Some\(\s*(\d+),?\s*\),\s*partition_names:\s*\[(.*?)\]',
        out, re.DOTALL
    ):
        gname = m.group(1)
        gsize = int(m.group(2))
        gparts = re.findall(r'"([^"]+)"', m.group(3))
        groups.append({"name": gname, "size": gsize, "parts": gparts})

    new_sz = os.path.getsize(args.replaced_img)
    old_sz = part_sizes.get(args.partition)
    part_sizes[args.partition] = new_sz

    checked = False
    for g in groups:
        if args.partition in g["parts"]:
            total = sum(part_sizes.get(p, 0) for p in g["parts"])
            max_sz = g["size"]
            margin = max_sz - total
            checked = True
            if total > max_sz:
                raise SystemExit(
                    f"FAIL: group {g['name']} overflow: total={total} > max={max_sz} "
                    f"({args.partition}: {old_sz} -> {new_sz})"
                )
            print(
                f"PASS: super headroom ok in group {g['name']}: "
                f"total={total / (1024*1024):.1f} MiB / max={max_sz / (1024*1024):.1f} MiB "
                f"(free={margin / (1024*1024):.1f} MiB; {args.partition} delta={(new_sz - (old_sz or 0)) / (1024*1024):+.2f} MiB)"
            )
    if not checked:
        raise SystemExit(f"FAIL: could not find dynamic partition group containing '{args.partition}'")


# ---------- Subcommand 5: verify-updater-rro ----------

def parse_apk_resources(apk_path: str) -> set:
    out = subprocess.check_output(["aapt2", "dump", "resources", apk_path], text=True, errors="replace")
    return set(re.findall(r"^\s*resource\s+0x[0-9a-fA-F]+\s+([a-zA-Z0-9_]+/[a-zA-Z0-9_.$]+)", out, re.M))


def cmd_verify_updater_rro(args):
    badging = subprocess.check_output(["aapt2", "dump", "badging", args.target_apk], text=True, errors="replace")
    m = re.search(r"package:\s+name='([^']+)'", badging)
    pkg = m.group(1) if m else ""
    if pkg != args.target_package:
        raise SystemExit(f"FAIL: target APK package is '{pkg}', expected '{args.target_package}'")

    overlay_res = parse_apk_resources(args.overlay_apk)
    if not overlay_res:
        raise SystemExit(f"FAIL: overlay APK {args.overlay_apk} defines zero resources")
    target_res = parse_apk_resources(args.target_apk)

    missing = sorted(overlay_res - target_res)
    if missing:
        raise SystemExit(
            f"FAIL: overlay {args.overlay_apk} defines resources missing from {args.target_package}: {missing}"
        )

    if "xml/network_security_config" in overlay_res:
        xmltree = subprocess.check_output(
            ["aapt2", "dump", "xmltree", "--file", "AndroidManifest.xml", args.target_apk],
            text=True, errors="replace",
        )
        if "networkSecurityConfig" not in xmltree:
            raise SystemExit(
                f"FAIL: overlay defines xml/network_security_config, but {args.target_package} manifest has no android:networkSecurityConfig"
            )

    print(f"PASS: Updater RRO resources verified against {args.target_package}: matched={sorted(overlay_res)}")


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)

    p1 = sub.add_parser("inject-pax")
    p1.add_argument("--in-tar", required=True)
    p1.add_argument("--out-tar", required=True)
    p1.add_argument("--orig-manifest", required=True)
    p1.add_argument("--file-contexts", nargs="+", required=True)
    p1.add_argument("--inject", action="append", default=[])
    p1.add_argument("--overlay-config-pkg", default="")
    p1.add_argument("--existing-overlay-config", default="")
    p1.add_argument("--plan-json", required=True)

    p1b = sub.add_parser("inject-ext4")
    p1b.add_argument("--in-img", required=True)
    p1b.add_argument("--out-img", required=True)
    p1b.add_argument("--orig-manifest", required=True)
    p1b.add_argument("--file-contexts", nargs="+", required=True)
    p1b.add_argument("--inject", action="append", default=[])
    p1b.add_argument("--overlay-config-pkg", default="")
    p1b.add_argument("--existing-overlay-config", default="")
    p1b.add_argument("--plan-json", required=True)

    p2 = sub.add_parser("verify-tree-diff")
    p2.add_argument("--orig-manifest", required=True)
    p2.add_argument("--new-manifest", required=True)
    p2.add_argument("--plan-json", required=True)

    p3 = sub.add_parser("verify-apk-gates")
    p3.add_argument("--apk", required=True)
    p3.add_argument("--framework-res", required=True)
    p3.add_argument("--privapp-xml", required=True)
    p3.add_argument("--package", default="org.moqui.phone")
    p3.add_argument("--expected-cert-sha256", default="")
    p3.add_argument("--skip-sms-role-check", action="store_true")
    p3.add_argument("--skip-rcs-perm-check", action="store_true")

    p4 = sub.add_parser("verify-super-headroom")
    p4.add_argument("--ota-zip", required=True)
    p4.add_argument("--partition", default="system_ext")
    p4.add_argument("--replaced-img", required=True)

    p5 = sub.add_parser("verify-updater-rro")
    p5.add_argument("--overlay-apk", required=True)
    p5.add_argument("--target-apk", required=True)
    p5.add_argument("--target-package", default="app.seamlessupdate.client")

    args = ap.parse_args()
    if args.cmd == "inject-pax":
        cmd_inject_pax(args)
    elif args.cmd == "inject-ext4":
        cmd_inject_ext4(args)
    elif args.cmd == "verify-tree-diff":
        cmd_verify_tree_diff(args)
    elif args.cmd == "verify-apk-gates":
        cmd_verify_apk_gates(args)
    elif args.cmd == "verify-super-headroom":
        cmd_verify_super_headroom(args)
    elif args.cmd == "verify-updater-rro":
        cmd_verify_updater_rro(args)


if __name__ == "__main__":
    main()
