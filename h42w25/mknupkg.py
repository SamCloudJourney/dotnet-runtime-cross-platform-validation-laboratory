#!/usr/bin/env python3
"""Create inert synthetic .nupkg packages for the H42W25 round-3 harness without invoking dotnet pack.

A NuGet package is a zip archive with a .nuspec manifest, an optional lib/<tfm>/<id>.dll assembly (needed for
`#r "nuget:"` to resolve a reference), optional build/ and buildTransitive/ MSBuild assets, optional
content/<id>.fsx package initialisation scripts and optional extra files (e.g. tools/ assets).

Every package here is an inert canary: its MSBuild targets write local marker files only and post synthetic
canary values to a loopback collector. No payload, no external network target, no persistence beyond the
explicitly measured inert git-hook canary. Nothing is published to any real feed (all feeds are local folders).

Usage: mknupkg.py <feed-dir> <lib-dll-template> <manifest-json>
Manifest: JSON list of
  {"id":..., "version":"1.0.0", "deps":[{"id":...,"version":...}],
   "content":"<fsx>" | null, "targets":"<msbuild>" | null,
   "assets":["lib","build","buildTransitive","content"], "files":{"tools/x.sh": "<text>"}}
"""
import json
import pathlib
import sys
import zipfile

CONTENT_TYPES = """<?xml version="1.0" encoding="utf-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="dll" ContentType="application/octet" />
  <Default Extension="fsx" ContentType="application/octet" />
  <Default Extension="targets" ContentType="application/octet" />
  <Default Extension="sh" ContentType="application/octet" />
  <Default Extension="nuspec" ContentType="application/octet" />
</Types>
"""

RELSS = """<?xml version="1.0" encoding="utf-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Type="http://schemas.microsoft.com/packaging/2010/07/manifest" Target="/%s.nuspec" Id="R1" />
</Relationships>
"""


def nuspec(pkg):
    deps = pkg.get("deps") or []
    dep_xml = ""
    if deps:
        dep_xml = "    <dependencies>\n      <group targetFramework=\".NETStandard2.0\">\n"
        for d in deps:
            dep_xml += '        <dependency id="%s" version="%s" />\n' % (d["id"], d["version"])
        dep_xml += "      </group>\n    </dependencies>\n"
    return (
        '<?xml version="1.0" encoding="utf-8"?>\n'
        '<package xmlns="http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd">\n'
        "  <metadata>\n"
        "    <id>%s</id>\n"
        "    <version>%s</version>\n"
        "    <authors>h42w25-inert-escalation-probe</authors>\n"
        "    <description>Inert H42W25 escalation canary package. Its MSBuild target writes local marker files "
        "and posts synthetic canary values to a loopback collector only. No real payload, no external network, "
        "no real secret, no publication.</description>\n"
        "    <requireLicenseAcceptance>false</requireLicenseAcceptance>\n"
        "    <tags>inert-canary</tags>\n"
        "%s"
        "  </metadata>\n"
        "</package>\n" % (pkg["id"], pkg.get("version", "1.0.0"), dep_xml)
    )


def add(z, name, data):
    if isinstance(data, str):
        data = data.encode("utf-8")
    zi = zipfile.ZipInfo(name)
    zi.compress_type = zipfile.ZIP_DEFLATED
    zi.external_attr = 0o644 << 16
    z.writestr(zi, data)


def main():
    feed = pathlib.Path(sys.argv[1])
    lib_tpl = pathlib.Path(sys.argv[2]).read_bytes()
    pkgs = json.loads(pathlib.Path(sys.argv[3]).read_text())
    feed.mkdir(parents=True, exist_ok=True)
    for pkg in pkgs:
        pid = pkg["id"]
        ver = pkg.get("version", "1.0.0")
        assets = pkg.get("assets") or []
        out = feed / ("%s.%s.nupkg" % (pid, ver))
        with zipfile.ZipFile(out, "w") as z:
            add(z, CONTENT_TYPES, CONTENT_TYPES)
            add(z, "_rels/.rels", RELSS % pid)
            add(z, "%s.nuspec" % pid, nuspec(pkg))
            if "lib" in assets:
                add(z, "lib/netstandard2.0/%s.dll" % pid, lib_tpl)
            if "build" in assets and pkg.get("targets"):
                add(z, "build/%s.targets" % pid, pkg["targets"])
            if "buildTransitive" in assets and pkg.get("targets"):
                add(z, "buildTransitive/%s.targets" % pid, pkg["targets"])
            if "content" in assets and pkg.get("content"):
                add(z, "content/%s.fsx" % pid, pkg["content"])
            for name, text in (pkg.get("files") or {}).items():
                add(z, name, text)
        print("MADE %s (%d bytes)" % (out.name, out.stat().st_size))


if __name__ == "__main__":
    main()
