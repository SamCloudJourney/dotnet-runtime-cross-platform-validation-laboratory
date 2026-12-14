# E161 R1 — build a data-only lab .nupkg with arbitrary (percent-encoded) zip entry names.
# Data-only by construction: no build/, buildTransitive/, analyzers/, lib/ (except wrapper).
# usage: mkpkg.py <out.nupkg> <id> <version> <copyToOutput:true|false> <buildAction> <entryname>=<srcfile|@text> ...
import sys, zipfile

out, pid, ver, cto, ba = sys.argv[1:6]
entries = sys.argv[6:]

nuspec = f'''<?xml version="1.0" encoding="utf-8"?>
<package xmlns="http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd">
  <metadata>
    <id>{pid}</id>
    <version>{ver}</version>
    <authors>lab</authors>
    <description>lab data-only package (E161 R1)</description>
    <contentFiles>
      <files include="**/*" buildAction="{ba}" copyToOutput="{cto}" flatten="false" />
    </contentFiles>
  </metadata>
</package>
'''

ct = ('<?xml version="1.0" encoding="utf-8"?>'
      '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
      '<Default Extension="nuspec" ContentType="application/octet" />'
      '<Default Extension="targets" ContentType="application/octet" />'
      '<Default Extension="txt" ContentType="application/octet" />'
      '<Default Extension="xml" ContentType="application/octet" />'
      '<Default Extension="dll" ContentType="application/octet" />'
      '</Types>')

with zipfile.ZipFile(out, 'w', zipfile.ZIP_DEFLATED) as z:
    z.writestr(f'{pid}.nuspec', nuspec)
    z.writestr('[Content_Types].xml', ct)
    for e in entries:
        name, src = e.split('=', 1)
        data = src[1:].encode() if src.startswith('@') else open(src, 'rb').read()
        z.writestr(name, data)

print('wrote', out, 'entries:')
for e in entries:
    print('   entry:', e.split('=', 1)[0])
