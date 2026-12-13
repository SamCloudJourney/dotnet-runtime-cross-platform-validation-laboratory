#!/usr/bin/env python3
"""H19 R2 repair emulation: in a docker-save archive, escape '\\' in the app layer's entry names.

Simulates a writer that canonicalises a literal backslash filename into a safe literal name for a
Windows-destined layer ('\\' -> '%5C') instead of emitting it verbatim. The legitimate entries are
untouched; the archive is rebuilt with consistent config/rootfs.diff_ids and manifest paths so a
docker-compatible loader accepts it.  Usage: repair_emulation.py <src.tar.gz> <dst.tar.gz> [new-tag]
"""
import gzip
import hashlib
import io
import json
import sys
import tarfile

PAX = tarfile.PAX_FORMAT


def copy_info(src, name=None):
    t = tarfile.TarInfo(name if name is not None else src.name)
    for a in ("size", "mtime", "mode", "type", "linkname", "uid", "gid", "uname", "gname", "devmajor", "devminor"):
        setattr(t, a, getattr(src, a))
    # drop pax records that would override the rewritten header fields (a pax `path`
    # record makes a reader restore the original backslash name; that is what the
    # first repair-emulation attempt hit on the real SDK layer).
    t.pax_headers = {k: v for k, v in dict(src.pax_headers).items()
                     if k not in ("path", "linkpath", "size", "mtime", "uid", "gid", "uname", "gname")}
    return t


def main(src, dst, new_tag=None):
    with tarfile.open(src, "r:*") as outer:
        members = []
        for m in outer.getmembers():
            data = outer.extractfile(m).read() if m.isfile() else b""
            members.append((m, data))
    byname = {m.name: (m, d) for m, d in members}
    manifest = json.loads(byname["manifest.json"][1])
    img = manifest[0]
    cfg_name = img["Config"]
    cfg = json.loads(byname[cfg_name][1])

    app = None
    for lp in reversed(img["Layers"]):
        m, d = byname[lp]
        raw = gzip.decompress(d) if d[:2] == b"\x1f\x8b" else d
        try:
            t = tarfile.open(fileobj=io.BytesIO(raw), mode="r:")
        except tarfile.TarError:
            continue
        if any(x.name.startswith("Files/app") for x in t.getmembers()):
            app = (lp, raw, t)
            break
    if app is None:
        raise SystemExit("NO_APP_LAYER")
    lp, raw, t = app
    escaped = [x.name for x in t.getmembers() if "\\" in x.name]
    if not escaped:
        raise SystemExit("NO_BACKSLASH_ENTRIES")

    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w", format=PAX) as w:
        for ti in t.getmembers():
            nt = copy_info(ti, name=ti.name.replace("\\", "%5C"))
            body = t.extractfile(ti).read() if ti.isfile() else None
            w.addfile(nt, io.BytesIO(body) if body is not None else None)
    new_raw = out.getvalue()
    diff = hashlib.sha256(new_raw).hexdigest()

    cfg["rootfs"]["diff_ids"][-1] = "sha256:" + diff
    new_cfg = json.dumps(cfg, separators=(",", ":")).encode()
    new_cfg_name = hashlib.sha256(new_cfg).hexdigest() + ".json"
    img["Config"] = new_cfg_name
    img["Layers"] = [diff + "/layer.tar" if x == lp else x for x in img["Layers"]]
    if new_tag:
        img["RepoTags"] = [new_tag]
    man_name = "manifest.json"
    new_man = json.dumps(manifest).encode()

    with tarfile.open(dst, "w:gz") as o:
        for m, d in members:
            if m.name in (lp, cfg_name, man_name):
                continue
            o.addfile(copy_info(m), io.BytesIO(d) if m.isfile() else None)
        ti = tarfile.TarInfo(diff + "/layer.tar")
        ti.size = len(new_raw)
        ti.mtime = int(members[0][0].mtime)
        o.addfile(ti, io.BytesIO(new_raw))
        ti = tarfile.TarInfo(new_cfg_name)
        ti.size = len(new_cfg)
        ti.mtime = int(members[0][0].mtime)
        o.addfile(ti, io.BytesIO(new_cfg))
        ti = tarfile.TarInfo(man_name)
        ti.size = len(new_man)
        ti.mtime = int(members[0][0].mtime)
        o.addfile(ti, io.BytesIO(new_man))

    print(f"REPAIR_SRC={src}")
    print(f"REPAIR_OLD_LAYER={lp}")
    print(f"REPAIR_NEW_LAYER={diff}/layer.tar")
    print(f"REPAIR_OLD_CONFIG={cfg_name}")
    print(f"REPAIR_NEW_CONFIG={new_cfg_name}")
    print(f"REPAIR_ESCAPED_ENTRIES={json.dumps(escaped)}")
    print("REPAIR_OK=1")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2], sys.argv[3] if len(sys.argv) > 3 else None)
