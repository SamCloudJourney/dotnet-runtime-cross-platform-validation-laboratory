# E161 R1 — lib-only wrapper package that plainly depends on the data package (no include/exclude attrs).
# usage: mkwrap.py <out.nupkg> <id> <version> <dep-id> <dep-version> <tfm>
import sys, zipfile

out, pid, ver, dep, depver, tfm = sys.argv[1:7]

nuspec = f'''<?xml version="1.0" encoding="utf-8"?>
<package xmlns="http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd">
  <metadata>
    <id>{pid}</id><version>{ver}</version><authors>lab</authors><description>lab wrapper</description>
    <dependencies><group targetFramework="{tfm}"><dependency id="{dep}" version="{depver}" /></group></dependencies>
  </metadata>
</package>
'''

with zipfile.ZipFile(out, 'w', zipfile.ZIP_DEFLATED) as z:
    z.writestr(f'{pid}.nuspec', nuspec)
    z.writestr(f'lib/{tfm}/_._', b'')

print('wrote', out)
