---
name: ghera_tools
description: Equal-context reference for JADX, Apktool and GitHub Androguard 5 in an APK-only static experiment; trial instructions specify which tools are installed.
---

# APK inspection tools

This reference is identical in every trial. Check the enabled-tool list in your
task. Do not install missing tools or attempt unavailable alternatives. Work on
the single APK at the sandbox path, normally /workspace/target/input.apk; do not
assume a host-side path exists. All output goes outside /workspace/target.
Each tool may fail or emit incomplete reconstruction: retain logs and exit codes.
Do not start concurrent full-APK analyses. No device, native analysis or rebuilding.

## Generic first pass (all arms)

```bash
mkdir -p /workspace/review
sha256sum /workspace/target/input.apk
unzip -l /workspace/target/input.apk
```

Archive listings are not decoded manifests or code. Do not invent a DEX parser.
If no suitable decoder is available, document proof gaps rather than guessing
from suggestive filenames or labels. Do not run strings across the whole APK:
use explicitly selected non-native artifacts only, leaving lib/ and .so untouched.

## JADX 1.5.7 (only when J is enabled)

```bash
jadx --version
jadx --help
env JADX_OPTS='-Xms128m -Xmx2g' jadx --threads-count 1 \
  --output-dir /workspace/review/jadx /workspace/target/input.apk \
  > /workspace/review/jadx.log 2>&1
echo "jadx exit=$?"
```

Sources are under sources/ and decoded manifest/resources under resources/.
Check app-owned classes, missing-method stubs and errors. Exit 3 often means
saved partial output, not a total failure or complete reconstruction. Restrict
subsequent reads to relevant app paths. Check code against smali/disassembly
when another installed tool provides it. Do not depend on JADX GUI.

## Apktool 3.0.3 (only when P is enabled)

```bash
apktool --version
apktool --help
apktool d -o /workspace/review/apktool /workspace/target/input.apk \
  > /workspace/review/apktool.log 2>&1
echo "apktool exit=$?"
```

Decode only: do not call apktool b or modify the app. AndroidManifest.xml and
res/ hold decoded XML/resources. smali/ and smali_classes*/ hold Dalvik assembly.
Smali is not Java; inspect .method, invoke-*, const-string, branch instructions,
registers, .catch and return paths to establish data/control flow. Look at both
the manifest permission definition and permission protecting the component.
Decode may copy native files; do not read their contents. The embedded APK tool
dependencies do not authorize aapt/SDK installation or app compilation.

## GitHub Androguard 5.0.0 (only when A is enabled)

This is GitHub revision 581f7a3251545a97f66ee92b674dd810ee380a00, not PyPI 4.1.4.
Do not pip install androguard; that would replace this build. Use CLI help and
the current Application API, not old androguard.core.bytecodes imports.

```bash
androguard --help
androguard -i /workspace/target/input.apk
androguard -i /workspace/target/input.apk --list-classes
androguard -i /workspace/target/input.apk -d /workspace/review/androguard \
  --only-package YOUR_APP_PACKAGE > /workspace/review/androguard.log 2>&1
echo "androguard exit=$?"
```

Replace YOUR_APP_PACKAGE from metadata. Use a small script for manifest/metadata:

```python
from pathlib import Path
from androguard import Application
app = Application('/workspace/target/input.apk')
print(app.summary())
Path('/workspace/review/AndroidManifest.xml').write_text(app.get_manifest_xml())
```

Targeted commands (replace selectors using actual inventory):

```bash
androguard -i /workspace/target/input.apk --getclass your.package.Class
androguard -i /workspace/target/input.apk --decompile-method 'your.package.Class#method'
androguard -i /workspace/target/input.apk --disasm --class 'Class' --method 'method' --limit 5
androguard -i /workspace/target/input.apk --findrefs string --findrefs-value password
```

Java-like output can have malformed variable names and control flow. Use
disassembly to corroborate suspicious paths. For binary resource XML, the
installed axml API is available (`from axml import AXMLPrinter`); inspect local
signatures rather than importing old Androguard packages. Some ARSC convenience
APIs may not exist in 5.0.0; disclose missing resource coverage or use an enabled
alternative. Do not call any vulnerability scanner, ARM feature, emulation,
patching, rebuild or MCP server. Only APK/DEX inspection is in scope.
