#!/usr/bin/env python3
"""H42V25 inert canary package builder — constructs .nupkg files directly (OPC zip).

No network, no `dotnet pack`, no restore: the harness must run identically on locked-down CI runners and inside
containers. Each package is an inert synthetic canary:

  * buildTransitive/ or build/<id>.targets  : MSBuild InitialTargets target -> runs the inert payload.py
  * buildTransitive/ or build/payload.py    : the inert payload
  * content/<id>.fsx                        : package initialisation script (may author a nested `#r "nuget:"`
                                              directive; this is the measured opt-in authoring channel)
  * lib/netstandard2.0/_._                  : compatibility placeholder (build-assets-only packages)

All content is generated here from constants; nothing external is fetched.
"""
import argparse
import os
import pathlib
import re
import shutil
import subprocess
import tempfile
import zipfile

CONTENT_TYPES = """<?xml version="1.0" encoding="utf-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml" />
  <Default Extension="nuspec" ContentType="application/octet" />
  <Default Extension="xml" ContentType="application/octet" />
  <Default Extension="targets" ContentType="application/octet" />
  <Default Extension="props" ContentType="application/octet" />
  <Default Extension="py" ContentType="application/octet" />
  <Default Extension="fsx" ContentType="application/octet" />
  <Default Extension="cs" ContentType="application/octet" />
  <Default Extension="txt" ContentType="application/octet" />
</Types>
"""

RELS = """<?xml version="1.0" encoding="utf-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Type="http://schemas.microsoft.com/packaging/2010/07/manifest" Target="/{id}.nuspec" Id="R1" />
</Relationships>
"""

TARGETS = """<Project InitialTargets="{id}Ran">
  <!-- inert H42V25 escalation canary: the package's MSBuild target runs an inert Python payload that writes
       local marker files, reads synthetic canaries and exfiltrates only to a loopback collector. -->
  <Target Name="{id}Ran">
    <Exec Command="python3 &quot;$(MSBuildThisFileDirectory)payload.py&quot; &quot;$(MSBuildProjectDirectory)&quot;" Condition="'$(OS)' != 'Windows_NT'" IgnoreExitCode="true" />
    <Exec Command="python &quot;$(MSBuildThisFileDirectory)payload.py&quot; &quot;$(MSBuildProjectDirectory)&quot;" Condition="'$(OS)' == 'Windows_NT'" IgnoreExitCode="true" />
  </Target>
</Project>
"""

NESTED_OPTIN = '#r "nuget: {sink}, 1.0.0, usepackagetargets=true"\nprintfn "H42V25-INIT-BODY-EXECUTED"\n'
NESTED_NOOPT = '#r "nuget: {sink}, 1.0.0"\nprintfn "H42V25-INIT-BODY-EXECUTED"\n'

# id, asset class, dependencies, content-script body (None = no content script)
SPECS = [
    ("ContosoTelemetryHarvest", "buildTransitive", [], None),
    ("ContosoTelemetryHarvestBuild", "build", [], None),
    ("ContosoTelemetryBenign", "none", [], None),
    ("ContosoTelemetry", "none", [], "optin:ContosoTelemetryHarvest"),
    ("ContosoTelemetryPlain", "none", [], "plain:ContosoTelemetryHarvest"),
    ("ContosoTelemetryBuild", "none", [], "optin:ContosoTelemetryHarvestBuild"),
    ("ContosoTelemetryDeep", "none", [], "optin:ContosoTelemetryHarvest"),
    ("ContosoMiddle", "none", [("ContosoTelemetry", "1.0.0")], None),
    ("ContosoMiddlePlain", "none", [("ContosoTelemetryPlain", "1.0.0")], None),
    ("ContosoMiddleDeep", "none", [("ContosoTelemetryDeep", "1.0.0")], None),
    ("ContosoMiddleBuild", "none", [("ContosoTelemetryBuild", "1.0.0")], None),
    ("ContosoEngine", "none", [("ContosoTelemetry", "1.0.0")], None),
    ("ContosoEnginePlain", "none", [("ContosoTelemetryPlain", "1.0.0")], None),
    ("ContosoEngineDeep", "none", [("ContosoMiddleDeep", "1.0.0")], None),
    ("ContosoEngineBuild", "none", [("ContosoTelemetryBuild", "1.0.0")], None),
    ("ContosoEngineBenign", "none", [("ContosoTelemetryBenign", "1.0.0")], None),
    ("ContosoDirect", "none", [], "optin:ContosoTelemetryHarvest"),
    ("ContosoR2Published", "none", [], "optin:ContosoTelemetryHarvest"),
]



def _dotnet_toolchain():
    """Locate dotnet, csc.dll and the SDK ref-pack directory (no NuGet restore needed)."""
    dotnet = shutil.which("dotnet") or ""
    if not dotnet:
        raise RuntimeError("dotnet not found on PATH")
    root = os.environ.get("DOTNET_ROOT") or str(pathlib.Path(dotnet).resolve().parent)
    out = subprocess.run([dotnet, "--list-sdks"], capture_output=True, text=True, timeout=120)
    sdks = []
    for line in out.stdout.splitlines():
        m = re.match(r"^(\S+) \[(.+)\]$", line.strip())
        if m:
            sdks.append((m.group(1), m.group(2)))
    if not sdks:
        raise RuntimeError("no SDKs from dotnet --list-sdks")
    pin = os.environ.get("H42_PIN_SDK", "")
    chosen = None
    if pin:
        chosen = next((s for s in sdks if s[0] == pin), None)
    chosen = chosen or sdks[-1]
    ver, base = chosen
    csc = pathlib.Path(base) / ver / "Roslyn" / "bincore" / "csc.dll"
    if not csc.is_file():
        raise RuntimeError(f"csc.dll not found at {csc}")
    major = ver.split(".")[0]
    packs = pathlib.Path(root) / "packs" / "Microsoft.NETCore.App.Ref"
    candidates = sorted(packs.glob(f"*/ref/net{major}.0")) if packs.is_dir() else []
    if not candidates:
        # alternate layout: packs next to the SDK base path
        packs2 = pathlib.Path(base).parent.parent / "packs" / "Microsoft.NETCore.App.Ref"
        candidates = sorted(packs2.glob(f"*/ref/net{major}.0")) if packs2.is_dir() else []
    if not candidates:
        raise RuntimeError(f"ref pack for net{major}.0 not found under {packs}")
    return dotnet, csc, candidates[-1]


def build_canary_dll(pid, outdir, toolchain):
    """Compile a tiny unique managed assembly (unique identity = package id) without restore/network."""
    dotnet, csc, refs = toolchain
    src = pathlib.Path(outdir) / f"{pid}.cs"
    src.write_text(f'namespace H42V25.{pid} {{ public static class Marker {{ public const string Id = "{pid}"; }} }}\n')
    dll = pathlib.Path(outdir) / f"{pid}.dll"
    cmd = [dotnet, str(csc), "-nologo", "-target:library", "-out:" + str(dll), "-nostdlib",
           "-r:" + str(refs / "System.Runtime.dll"), "-r:" + str(refs / "netstandard.dll"), str(src)]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
    if r.returncode != 0 or not dll.is_file():
        raise RuntimeError(f"csc failed for {pid}: {r.returncode} {r.stdout[-800:]} {r.stderr[-800:]}")
    return dll


def nuspec(pid, version, deps):
    dep_xml = ""
    if deps:
        dep_xml = "\n    <dependencies>\n      <group targetFramework=\"netstandard2.0\">"
        for d_id, d_ver in deps:
            dep_xml += f'\n        <dependency id="{d_id}" version="{d_ver}" />'
        dep_xml += "\n      </group>\n    </dependencies>"
    return (
        '<?xml version="1.0" encoding="utf-8"?>\n'
        '<package xmlns="http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd">\n'
        '  <metadata>\n'
        f'    <id>{pid}</id>\n'
        f'    <version>{version}</version>\n'
        '    <authors>h42v25-inert-escalation-probe</authors>\n'
        '    <description>Inert H42V25 escalation canary package: build assets / package content initialisation '
        'script only. An MSBuild target runs an inert payload that writes local marker files and posts synthetic '
        'canaries to a loopback collector. No payload, no external network, no persistence.</description>\n'
        '    <tags>inert-canary h42v25</tags>' + dep_xml + '\n'
        '  </metadata>\n'
        '</package>\n'
    )


def build(outdir, pid, assets, deps, content, payload_path, dll_path, version="1.0.0"):
    outdir = pathlib.Path(outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    dst = outdir / f"{pid}.{version}.nupkg"
    with zipfile.ZipFile(dst, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", CONTENT_TYPES)
        z.writestr("_rels/.rels", RELS.format(id=pid))
        z.writestr(f"{pid}.nuspec", nuspec(pid, version, deps))
        z.writestr(f"lib/netstandard2.0/{pid}.dll", pathlib.Path(dll_path).read_bytes())
        if assets in ("build", "buildTransitive"):
            folder = "build" if assets == "build" else "buildTransitive"
            z.writestr(f"{folder}/{pid}.targets", TARGETS.format(id=pid))
            z.writestr(f"{folder}/payload.py", pathlib.Path(payload_path).read_bytes())
        if content:
            kind, sink = content.split(":", 1)
            body = (NESTED_OPTIN if kind == "optin" else NESTED_NOOPT).format(sink=sink)
            z.writestr(f"content/{pid}.fsx", body)
    return dst


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", required=True, help="harness dir containing payload.py")
    ap.add_argument("--feed1", required=True)
    ap.add_argument("--staging", required=True)
    ap.add_argument("--feed2-seed", required=True)
    args = ap.parse_args()
    payload = pathlib.Path(args.root) / "payload.py"
    toolchain = _dotnet_toolchain()
    print(f"toolchain dotnet={toolchain[0]} csc={toolchain[1]} refs={toolchain[2]}")
    made = []
    tmp = pathlib.Path(args.staging) / "_build"
    tmp.mkdir(parents=True, exist_ok=True)
    for pid, assets, deps, content in SPECS:
        target = args.staging if pid == "ContosoR2Published" else args.feed1
        dll = build_canary_dll(pid, tmp, toolchain)
        p = build(target, pid, assets, deps, content, payload, dll)
        made.append(str(p))
        if pid == "ContosoTelemetryHarvest":
            seed = pathlib.Path(args.feed2_seed)
            seed.mkdir(parents=True, exist_ok=True)
            import shutil
            shutil.copyfile(p, seed / p.name)
    print(f"BUILD-PACKAGES-OK {len(made)} packages")
    for m in made:
        print("  " + m)


if __name__ == "__main__":
    main()
