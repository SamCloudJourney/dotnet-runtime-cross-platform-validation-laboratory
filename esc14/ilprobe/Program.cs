// ESC-14 served-bits IL probe. Self-contained (System.Reflection.Metadata, no third-party tools).
// Prints assembly identity (name/version/MVID/SHA-256) and, for selected methods, the IL SHA-256
// plus resolved call/field references and user strings. Used to confirm on the served SDK DLLs:
//   - Layer.FromDirectory relative-path construction (host-only canonicalization)
//   - LockFileBuilder.CreateLockFile -> LocalPackageInfo.get_Sha512
//   - LockFileBuilder.CreateLockFileLibrary -> LockFileLibrary.set_Sha512
//   - RestoreCommand.ValidatePackagesSha512 -> LockFileDependency.get_ContentHash / LockFileLibrary.get_Sha512
//   - LocalPackageFileCache.GetOrAddSha512 -> NupkgMetadataFileFormat.Read
// Inert analysis only; no product modification.
using System.Reflection;
using System.Reflection.Emit;
using System.Reflection.Metadata;
using System.Reflection.Metadata.Ecma335;
using System.Reflection.PortableExecutable;
using System.Security.Cryptography;

var path = args[0];
var mode = args.Length > 1 ? args[1] : "--scan";
var patterns = args.Skip(2).ToArray();
using var fs = File.OpenRead(path);
using var pe = new PEReader(fs);
var md = pe.GetMetadataReader();
var asm = md.GetAssemblyDefinition();
Console.WriteLine($"ASM_PATH={path}");
Console.WriteLine($"ASM_NAME={md.GetString(asm.Name)} ASM_VERSION={asm.Version} MVID={md.GetGuid(md.GetModuleDefinition().Mvid)}");
Console.WriteLine($"ASM_SHA256={Hex(SHA256.HashData(File.ReadAllBytes(path)))}");

var opcodeMap = new Dictionary<int, OpCode>();
foreach (var f in typeof(OpCodes).GetFields(BindingFlags.Public | BindingFlags.Static))
    if (f.GetValue(null) is OpCode oc) opcodeMap[oc.Value & 0xFFFF] = oc;

var nameMap = new Dictionary<TypeDefinitionHandle, string>();
foreach (var tdh in md.TypeDefinitions)
{
    var td = md.GetTypeDefinition(tdh);
    var name = md.GetString(td.Name);
    var ns = md.GetString(td.Namespace);
    string full;
    var decl = td.GetDeclaringType();
    if (!decl.IsNil)
        full = (nameMap.TryGetValue(decl, out var pn) ? pn : "<nested>") + "/" + name;
    else
        full = string.IsNullOrEmpty(ns) ? name : ns + "." + name;
    nameMap[tdh] = full;
}

foreach (var tdh in md.TypeDefinitions)
{
    var td = md.GetTypeDefinition(tdh);
    var full = nameMap[tdh];
    if (mode == "--type" && !patterns.Contains(full)) continue;
    foreach (var mh in td.GetMethods())
    {
        var m = md.GetMethodDefinition(mh);
        var mn = md.GetString(m.Name);
        if (m.RelativeVirtualAddress == 0) continue;
        var body = pe.GetMethodBody(m.RelativeVirtualAddress);
        var il = body.GetILBytes();
        var refs = new List<string>();
        var strings = new List<string>();
        ParseIL(md, il, opcodeMap, refs, strings);
        if (mode == "--scan")
        {
            var hits = refs.Where(r => patterns.Any(r.Contains)).Concat(strings.Where(s => patterns.Any(s.Contains))).ToList();
            if (hits.Count == 0) continue;
            Console.WriteLine($"METHOD={full}::{mn} IL_SIZE={il.Length} IL_SHA256={Hex(SHA256.HashData(il))}");
            foreach (var h in hits.Distinct()) Console.WriteLine($"  HIT={h}");
        }
        else if (mode == "--method")
        {
            if (!patterns.Contains(full + "::" + mn)) continue;
            Console.WriteLine($"METHOD={full}::{mn} IL_SIZE={il.Length} IL_SHA256={Hex(SHA256.HashData(il))}");
            foreach (var r in refs.Distinct()) Console.WriteLine($"  REF={r}");
            foreach (var s in strings.Distinct()) Console.WriteLine($"  LDSTR={s}");
        }
        else
        {
            Console.WriteLine($"METHOD={full}::{mn} IL_SIZE={il.Length} IL_SHA256={Hex(SHA256.HashData(il))}");
            foreach (var r in refs.Distinct()) Console.WriteLine($"  REF={r}");
            foreach (var s in strings.Distinct()) Console.WriteLine($"  LDSTR={s}");
        }
    }
}

static void ParseIL(MetadataReader md, byte[] il, Dictionary<int, OpCode> map, List<string> refs, List<string> strings)
{
    int pos = 0;
    while (pos < il.Length)
    {
        int op = il[pos];
        int key = op == 0xFE ? 0xFE00 | il[pos + 1] : op;
        int adv = op == 0xFE ? 2 : 1;
        if (!map.TryGetValue(key, out var oc)) { pos++; continue; }
        int operand = oc.OperandType switch
        {
            OperandType.InlineNone => 0,
            OperandType.ShortInlineBrTarget or OperandType.ShortInlineI or OperandType.ShortInlineVar => 1,
            OperandType.InlineVar => 2,
            OperandType.InlineI8 or OperandType.InlineR => 8,
            _ => 4
        };
        if (oc.OperandType == OperandType.InlineSwitch && pos + adv + 4 <= il.Length)
        {
            int n = BitConverter.ToInt32(il, pos + adv);
            operand = 4 + 4 * n;
        }
        if ((oc.OperandType is OperandType.InlineMethod or OperandType.InlineField or OperandType.InlineType or OperandType.InlineTok or OperandType.InlineSig)
            && pos + adv + 4 <= il.Length)
        {
            int token = BitConverter.ToInt32(il, pos + adv);
            var resolved = Resolve(md, token);
            if (resolved != null) refs.Add($"{oc.Name} {resolved}");
        }
        else if (oc.OperandType == OperandType.InlineString && pos + adv + 4 <= il.Length)
        {
            int token = BitConverter.ToInt32(il, pos + adv);
            try { strings.Add(md.GetUserString(MetadataTokens.UserStringHandle(token & 0xFFFFFF))); } catch { }
        }
        pos += adv + operand;
    }
}

static string? Resolve(MetadataReader md, int token)
{
    try
    {
        int kind = token >> 24, row = token & 0xFFFFFF;
        switch (kind)
        {
            case 0x0A:
            {
                var mr = md.GetMemberReference(MetadataTokens.MemberReferenceHandle(row));
                return ResolveParent(md, mr.Parent) + "::" + md.GetString(mr.Name);
            }
            case 0x06:
            {
                var m = md.GetMethodDefinition(MetadataTokens.MethodDefinitionHandle(row));
                return TypeName(md, m.GetDeclaringType()) + "::" + md.GetString(m.Name);
            }
            case 0x04:
            {
                var f = md.GetFieldDefinition(MetadataTokens.FieldDefinitionHandle(row));
                return TypeName(md, f.GetDeclaringType()) + "." + md.GetString(f.Name);
            }
            case 0x01:
            {
                var tr = md.GetTypeReference(MetadataTokens.TypeReferenceHandle(row));
                var ns = md.GetString(tr.Namespace); var tn = md.GetString(tr.Name);
                return string.IsNullOrEmpty(ns) ? tn : ns + "." + tn;
            }
            case 0x02:
                return TypeName(md, MetadataTokens.TypeDefinitionHandle(row));
        }
    }
    catch { }
    return null;
}

static string TypeName(MetadataReader md, TypeDefinitionHandle h)
{
    var td = md.GetTypeDefinition(h);
    var ns = md.GetString(td.Namespace); var tn = md.GetString(td.Name);
    return string.IsNullOrEmpty(ns) ? tn : ns + "." + tn;
}

static string ResolveParent(MetadataReader md, EntityHandle parent)
{
    try
    {
        if (parent.Kind == HandleKind.TypeReference)
        {
            var tr = md.GetTypeReference((TypeReferenceHandle)parent);
            var ns = md.GetString(tr.Namespace); var tn = md.GetString(tr.Name);
            return string.IsNullOrEmpty(ns) ? tn : ns + "." + tn;
        }
        if (parent.Kind == HandleKind.TypeDefinition) return TypeName(md, (TypeDefinitionHandle)parent);
    }
    catch { }
    return "<" + parent.Kind + ">";
}

static string Hex(byte[] b) => Convert.ToHexString(b).ToLowerInvariant();
