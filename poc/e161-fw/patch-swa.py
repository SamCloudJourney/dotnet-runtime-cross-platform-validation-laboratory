#!/usr/bin/env python3
"""E161 FINAL-WAVE repair candidate for the Static Web Assets task assembly.

Modes:
  escape          restore the MSBuild ITaskItem2 escaping contract in StaticWebAsset and
                  escape at construction in CollectStaticWebAssetsToCopy (root-cause fix).
  escape-contain  the above plus destination containment at both sinks.

Applied to a copied dotnet/sdk source tree at the pinned commit. The caller writes the
diff to the run log; this script is deterministic and asserts every replacement so a
changed source layout fails loudly instead of silently producing a no-op patch.
"""
import argparse
import pathlib
import re
import sys

SWA = "Data/StaticWebAsset.cs"
COLLECT = "CollectStaticWebAssetsToCopy.cs"

ESCAPE_HELPER = r'''
    // ==== E161 FINAL-WAVE ESCAPING FIX ====================================================
    // MSBuild stores item text in escaped form and unescapes at the point of use (see
    // dotnet/msbuild src/Utilities/TaskItem.cs:149,231,254,359,384,506,558,581,588). The
    // ITaskItem2 escaped members must therefore return escaped text. Returning raw text makes
    // the next MSBuild unescape a second URL-decode of a %XX-encoded asset name.
    string ITaskItem2.EvaluatedIncludeEscaped { get => Esc(Identity); set => Identity = Unesc(value); }
    string ITaskItem.ItemSpec { get => Identity; set => Identity = value; }

    internal static string Esc(string value) => string.IsNullOrEmpty(value) ? (value ?? "") : EscapeRegex.Replace(value, m => "%" + ((int)m.Value[0]).ToString("X2"));
    private static readonly System.Text.RegularExpressions.Regex EscapeRegex = new("[%*?@$();']", System.Text.RegularExpressions.RegexOptions.Compiled);
    internal static string Unesc(string value)
    {
        if (string.IsNullOrEmpty(value) || value.IndexOf('%') < 0) { return value ?? ""; }
        var sb = new StringBuilder(value.Length);
        for (var i = 0; i < value.Length; i++)
        {
            if (value[i] == '%' && i + 2 < value.Length && IsHex(value[i + 1]) && IsHex(value[i + 2]))
            {
                sb.Append((char)Convert.ToInt32(value.Substring(i + 1, 2), 16));
                i += 2;
            }
            else
            {
                sb.Append(value[i]);
            }
        }
        return sb.ToString();
        static bool IsHex(char c) => (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
    }
    // ==== END E161 ESCAPING FIX ===========================================================
'''


def patch_static_web_asset(text):
    old_members = (
        "    string ITaskItem2.EvaluatedIncludeEscaped { get => Identity; set => Identity = value; }\n"
        "    string ITaskItem.ItemSpec { get => Identity; set => Identity = value; }\n"
    )
    assert old_members in text, "EvaluatedIncludeEscaped/ItemSpec pair not found"
    text = text.replace(old_members, ESCAPE_HELPER, 1)

    old_meta = (
        "    string ITaskItem2.GetMetadataValueEscaped(string metadataName)\n"
        "    {\n"
        "        return metadataName switch\n"
    )
    assert old_meta in text, "GetMetadataValueEscaped switch not found"
    text = text.replace(
        old_meta,
        "    string ITaskItem2.GetMetadataValueEscaped(string metadataName) => Esc(GetMetadataValueRaw(metadataName));\n\n"
        "    private string GetMetadataValueRaw(string metadataName)\n"
        "    {\n"
        "        return metadataName switch\n",
        1,
    )

    old_get = "    string ITaskItem.GetMetadata(string metadataName) => ((ITaskItem2)this).GetMetadataValueEscaped(metadataName);\n"
    assert old_get in text, "ITaskItem.GetMetadata face not found"
    text = text.replace(old_get, "    string ITaskItem.GetMetadata(string metadataName) => GetMetadataValueRaw(metadataName);\n", 1)

    old_clone = (
        "    IDictionary ITaskItem2.CloneCustomMetadataEscaped()\n"
        "    {\n"
        "        var result = new Dictionary<string, string>(((ITaskItem)this).MetadataCount)\n"
    )
    assert old_clone in text, "CloneCustomMetadataEscaped not found"
    text = text.replace(
        old_clone,
        "    IDictionary ITaskItem2.CloneCustomMetadataEscaped() => EscapeMetadata(CloneCustomMetadataRaw());\n\n"
        "    private IDictionary CloneCustomMetadataRaw()\n"
        "    {\n"
        "        var result = new Dictionary<string, string>(((ITaskItem)this).MetadataCount)\n",
        1,
    )

    old_clone_face = "    IDictionary ITaskItem.CloneCustomMetadata() => ((ITaskItem2)this).CloneCustomMetadataEscaped();\n"
    assert old_clone_face in text, "CloneCustomMetadata face not found"
    text = text.replace(
        old_clone_face,
        "    IDictionary ITaskItem.CloneCustomMetadata() => CloneCustomMetadataRaw();\n\n"
        "    private static IDictionary EscapeMetadata(IDictionary raw)\n"
        "    {\n"
        "        var result = new Dictionary<string, string>(raw.Count, StringComparer.OrdinalIgnoreCase);\n"
        "        foreach (DictionaryEntry entry in raw)\n"
        "        {\n"
        "            result[(string)entry.Key] = Esc((string)entry.Value ?? \"\");\n"
        "        }\n"
        "        return result;\n"
        "    }\n",
        1,
    )

    # CopyMetadataTo: pass literal values to ITaskItem2 destinations, escaped values otherwise.
    m = re.search(r"    void ITaskItem\.CopyMetadataTo\(ITaskItem destinationItem\)\n    \{\n.*?\n    \}\n", text, re.S)
    assert m, "CopyMetadataTo not found"
    fields = [
        "SourceId", "SourceType", "ContentRoot", "BasePath", "RelativePath", "AssetKind", "AssetMode",
        "AssetRole", "AssetMergeBehavior", "AssetMergeSource", "RelatedAsset", "AssetTraitName",
        "AssetTraitValue", "AssetGroups", "Fingerprint", "Integrity", "CopyToOutputDirectory",
        "CopyToPublishDirectory", "OriginalItemSpec",
    ]
    lines = [
        "    void ITaskItem.CopyMetadataTo(ITaskItem destinationItem)",
        "    {",
        "        var destinationAsTaskItem2 = destinationItem as ITaskItem2;",
        "        void Set(string name, string value)",
        "        {",
        "            value ??= \"\";",
        "            if (destinationAsTaskItem2 != null) { destinationAsTaskItem2.SetMetadataValueLiteral(name, value); }",
        "            else { destinationItem.SetMetadata(name, Esc(value)); }",
        "        }",
    ]
    for f in fields:
        lines.append(f"        Set(nameof({f}), {f} ?? \"\");")
    lines += [
        "        Set(nameof(FileLength), GetFileLengthAsString() ?? \"\");",
        "        Set(nameof(LastWriteTime), GetLastWriteTimeAsString() ?? \"\");",
        "        if (_additionalCustomMetadata != null)",
        "        {",
        "            foreach (var kvp in _additionalCustomMetadata)",
        "            {",
        "                Set(kvp.Key, kvp.Value ?? \"\");",
        "            }",
        "        }",
        "    }",
        "",
    ]
    text = text[:m.start()] + "\n".join(lines) + text[m.end():]
    return text


def patch_collect(text, contain):
    old_add = '''                    copyToOutputFolder.Add(new TaskItem(source, new Dictionary<string, string>
                    {
                        ["OriginalItemSpec"] = asset.Identity,
                        ["TargetPath"] = fileOutputPath,
                        ["CopyToOutputDirectory"] = asset.CopyToOutputDirectory
                    }));
'''
    assert old_add in text, "CollectStaticWebAssetsToCopy TaskItem construction not found"
    new_add = '''                    // E161 FINAL-WAVE escaping fix: TaskItem assumes escaped item spec and metadata.
                    var copyItem = new TaskItem(StaticWebAsset.Esc(source));
                    copyItem.SetMetadata("OriginalItemSpec", StaticWebAsset.Esc(asset.Identity ?? ""));
                    copyItem.SetMetadata("TargetPath", StaticWebAsset.Esc(fileOutputPath ?? ""));
                    copyItem.SetMetadata("CopyToOutputDirectory", StaticWebAsset.Esc(asset.CopyToOutputDirectory ?? ""));
                    copyToOutputFolder.Add(copyItem);
'''
    text = text.replace(old_add, new_add, 1)

    if contain:
        anchor = "                    fileOutputPath = Path.Combine(normalizedOutputPath, asset.ComputeTargetPath(\"\", Path.DirectorySeparatorChar, StaticWebAssetTokenResolver.Instance));\n"
        assert anchor in text, "CollectStaticWebAssetsToCopy fileOutputPath line not found"
        guard = anchor + '''                    // E161 FINAL-WAVE containment: destination must stay under the output root.
                    var outputRootFull = normalizedOutputPath.EndsWith(Path.DirectorySeparatorChar.ToString(), StringComparison.Ordinal) ? normalizedOutputPath : normalizedOutputPath + Path.DirectorySeparatorChar;
                    var targetFull = Path.GetFullPath(fileOutputPath);
                    if (!targetFull.StartsWith(outputRootFull, StringComparison.Ordinal) || targetFull.Length == outputRootFull.Length)
                    {
                        Log.LogError("E161FW|CONTAIN|copy destination escapes output root: target='{0}' root='{1}'", fileOutputPath, outputRootFull);
                        continue;
                    }
'''
        text = text.replace(anchor, guard, 1)
    return text


def patch_materialize(text):
    anchor = "        destPath = Path.GetFullPath(env.GetAbsolutePath(destPath));\n"
    assert anchor in text, "MaterializeFrameworkAsset destPath line not found"
    guard = anchor + '''        // E161 FINAL-WAVE containment: materialised destination must stay under fxDir.
        var fxDirFull = Path.GetFullPath(env.GetAbsolutePath(fxDir)).TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;
        if (!destPath.StartsWith(fxDirFull, StringComparison.Ordinal))
        {
            log.LogError("E161FW|CONTAIN|materialization destination escapes fxDir: relativePath='{0}' destPath='{1}' fxDir='{2}'", relativePath, destPath, fxDirFull);
            return (null, null, null);
        }
'''
    return text.replace(anchor, guard, 1)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--src", required=True, help="patched copy of src/StaticWebAssetsSdk/Tasks")
    ap.add_argument("--mode", choices=["escape", "escape-contain"], required=True)
    args = ap.parse_args()
    root = pathlib.Path(args.src)
    swa = root / SWA
    coll = root / COLLECT
    for p in (swa, coll):
        if not p.is_file():
            print(f"MISSING {p}")
            return 2
    t = swa.read_text(encoding="utf-8-sig")
    t = patch_static_web_asset(t)
    if args.mode == "escape-contain":
        t = patch_materialize(t)
    swa.write_text(t, encoding="utf-8")
    c = coll.read_text(encoding="utf-8-sig")
    c = patch_collect(c, contain=(args.mode == "escape-contain"))
    coll.write_text(c, encoding="utf-8")
    print("PATCHED", args.mode)
    return 0


if __name__ == "__main__":
    sys.exit(main())
