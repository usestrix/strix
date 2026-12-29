---
name: insecure-file-uploads
description: File upload security testing — upload bypass, serving-surface enumeration, storage alias paths, and server-side execution validation
---

# Insecure File Uploads

Upload surfaces are high risk: server-side execution (RCE), stored XSS, malware distribution, storage takeover, and DoS. Modern stacks mix direct-to-cloud uploads, background processors, and CDNs—authorization and validation must hold across every step.

## Attack Surface

- Web/mobile/API uploads, direct-to-cloud (S3/GCS/Azure) presigned flows, resumable/multipart protocols (tus, S3 MPU)
- Image/document/media pipelines (ImageMagick/GraphicsMagick, Ghostscript, ExifTool, PDF engines, office converters)
- Admin/bulk importers, archive uploads (zip/tar), report/template uploads, rich text with attachments
- Serving paths: app directly, object storage, CDN, email attachments, previews/thumbnails

## Reconnaissance

### Surface Map

- Endpoints/fields: upload, file, avatar, image, attachment, import, media, document, template
- Direct-to-cloud params: key, bucket, acl, Content-Type, Content-Disposition, x-amz-meta-*, cache-control
- Resumable APIs: create/init → upload/chunk → complete/finalize; check if metadata/headers can be altered late
- Background processors: thumbnails, PDF→image, virus scan queues; identify timing and status transitions

### Capability Probes

- Small probe files of each claimed type; diff resulting Content-Type, Content-Disposition, and X-Content-Type-Options on download
- Magic bytes vs extension: JPEG/GIF/PNG headers; mismatches reveal reliance on extension or MIME sniffing
- SVG/HTML probe: do they render inline (text/html or image/svg+xml) or download (attachment)?
- Archive probe: simple zip with nested path traversal entries and symlinks to detect extraction rules

## Detection Channels

### Server Execution

- Web shell execution (language dependent), config/handler uploads (.htaccess, .user.ini, web.config) enabling execution
- Interpreter-side template/script evaluation during conversion (ImageMagick/Ghostscript/ExifTool)

### Client Execution

- Stored XSS via SVG/HTML/JS if served inline without correct headers; PDF JavaScript; office macros in previewers

### Header and Render

- Missing X-Content-Type-Options: nosniff enabling browser sniff to script
- Content-Type reflection from upload vs server-set; Content-Disposition: inline vs attachment

### Process Side Effects

- AV/CDR race or absence; background job status allows access before scan completes; password-protected archives bypass scanning

## Core Payloads

### Web Shells and Configs

- PHP: GIF polyglot (starts with GIF89a) followed by `<?php echo 1; ?>`; place where PHP is executed
- .htaccess to map extensions to code (AddType/AddHandler); .user.ini (auto_prepend/append_file) for PHP-FPM
- ASP/JSP equivalents where supported; IIS web.config to enable script execution

### Stored XSS

- SVG with onload/onerror handlers served as image/svg+xml or text/html
- HTML file with script when served as text/html or sniffed due to missing nosniff

### MIME Magic Polyglots

- Double extensions: avatar.jpg.php, report.pdf.html; mixed casing: .pHp, .PhAr
- Magic-byte spoofing: valid JPEG header then embedded script; verify server uses content inspection, not extensions alone
- Detector/consumer differential: make the upload validator and the later parser disagree about type, structure, or validity
- Probe detector scan windows, recursion/nesting limits, maximum bytes inspected, invalid-syntax recovery, and version-specific magic databases

### Archive Attacks

- Zip Slip: entries with `../../` to escape extraction dir; symlink-in-zip pointing outside target; nested zips
- Zip bomb: extreme compression ratios to exhaust resources in processors

### Toolchain Exploits

- ImageMagick/GraphicsMagick legacy vectors (policy.xml may mitigate): crafted SVG/PS/EPS invoking external commands or reading files
- Ghostscript in PDF/PS with file operators (%pipe%)
- ExifTool metadata parsing bugs; overly large or crafted EXIF/IPTC/XMP fields

### Cloud Storage Vectors

- S3/GCS presigned uploads: attacker controls Content-Type/Disposition; set text/html or image/svg+xml and inline rendering
- Public-read ACL or permissive bucket policies expose uploads broadly
- Object key injection via user-controlled path prefixes
- Signed URL reuse and stale URLs; serving directly from bucket without attachment + nosniff headers

## Advanced Techniques

### Resumable Multipart

- Change metadata between init and complete (e.g., swap Content-Type/Disposition at finalize)
- Upload benign chunks, then swap last chunk or complete with different source

### Filename and Path

- Unicode homoglyphs, trailing dots/spaces, device names, reserved characters to bypass validators
- Null-byte truncation on legacy stacks; overlong paths; case-insensitive collisions overwriting existing files

### Processing Races

- Request file immediately after upload but before AV/CDR completes
- Trigger heavy conversions (large images, deep PDFs) to widen race windows

### Metadata Abuse

- Oversized EXIF/XMP/IPTC blocks to trigger parser flaws
- Payloads in document properties of Office/PDF rendered by previewers

### Header Manipulation

- Force inline rendering with Content-Type + inline Content-Disposition
- Cache poisoning via CDN with keys missing Vary on Content-Type/Disposition

## Bypass Techniques

### Validation Gaps

- Client-side only checks; relying on JS/MIME provided by browser
- Trusting multipart boundary part headers blindly
- Extension allowlists without server-side content inspection
- One parser validates metadata or leading bytes while another parser processes the full file
- Type-detection wrappers assumed identical even when they bundle different library/database versions

### Evasion Tricks

- Double extensions, mixed case, hidden dotfiles, extra dots (file..png), long paths with allowed suffix
- Multipart name vs filename vs path discrepancies; duplicate parameters and late parameter precedence

## Special Contexts

### Rich Text Editors

- RTEs allow image/attachment uploads and embed links; verify sanitization and serving headers

### Mobile Clients

- Mobile SDKs may send nonstandard MIME or metadata; servers sometimes trust client-side transformations

### Serverless and CDN

- Direct-to-bucket uploads with Lambda/Workers post-processing; verify security decisions are not delegated to frontends
- CDN caching of uploaded content; ensure correct cache keys and headers

## Testing Methodology

1. **Map the pipeline** - Client → ingress → storage → processors → serving. Note where validation and auth occur
2. **Identify allowed types** - Size limits, filename rules, storage keys, and who serves the content
3. **Collect baselines** - Capture resulting URLs and headers for every way the same object can be retrieved, not only the upload API response
4. **Map validators and consumers** - Identify the detector/library/version when possible and every later parser, converter, renderer, or browser context
5. **Exercise bypass families** - Extension games, MIME/content-type, magic bytes, parser limits, polyglots, metadata payloads, archive structure
6. **Enumerate serving surfaces** - For each accepted upload, test every plausible public URL for the same bytes (see below). Upload success alone is not closure
7. **Validate execution** - Prove the accepted object reaches a more privileged consumer and can execute or render active content on at least one serving surface

## Serving-Surface Enumeration (Mandatory)

Upload, storage, and HTTP serving are often **different controls**. An application
can accept a file through WebDAV/API, return source through authenticated
download, and still execute it through a separate nginx alias, object-storage
proxy, or legacy static path.

For **every** accepted active-content file (`.php`, `.phtml`, `.phar`, `.jsp`,
`.aspx`, `.cgi`, HTML/SVG when testing execution), build a serving matrix and
test each row before closing the candidate:

| Surface | Typical pattern | What to compare |
|---|---|---|
| Upload/API download | WebDAV GET, OCS `download`, share link | Often returns source with `Content-Disposition: attachment` |
| App-relative URL | `/files/<name>`, `/uploads/<name>`, `/media/<name>` | May 404 even when storage path exists |
| Storage/data alias | `/files/data/<user>/files/<name>`, `/data/<user>/files/<name>`, `/storage/...` | Common in Nextcloud/ownCloud-style stacks behind nginx |
| Index bypass | `/files/index.php/...`, path-info variants | PHP front controllers |
| Public share / CDN | Tokenized share URL, signed object URL | May differ in auth and headers from DAV |

**Workflow**

1. After a successful upload, record the storage key from the response
   (`OC-FileId`, DAV `href`, S3 key, returned path).
2. Discover prefixes before guessing: bounded `ffuf`/`dirsearch` on each app
   root already found (`/`, `/files/`, `/web/`) with a small wordlist. If no
   wordlist is present in the sandbox, create a minimal list (`data`, `uploads`,
   `storage`, `media`, `static`, `assets`, `dav`, `remote.php`) or fetch a
   common list into `/home/pentester/tools/wordlists/`.
3. For scriptable extensions, use a **differential probe**: unique marker in the
   file body (e.g. `UPLOAD_QA_<id>`), then check each candidate URL for **marker
   output vs verbatim source**. Execution is output of the marker or command side
   effect, not mere retrieval of PHP source.
4. Test **authenticated and unauthenticated** GET where applicable. Data-alias
   routes are often reachable without the same auth as the upload API.
5. Keep a negative control: benign `.txt` on the same storage path to see
   whether the alias serves non-script content or returns 403/404.

**High-signal stack patterns (not exhaustive)**

- **Nextcloud / Grommunio Files**: upload via
  `/files/remote.php/webdav/` or `/files/remote.php/dav/files/<user>/`;
  execution may appear at `/files/data/<user>/files/<file>` while
  `/files/<file>` returns 404.
- **nginx `alias` + nested `location ~ \.php$`**: user-writable directories
  symlinked or aliased under a PHP-handled prefix — classic upload → RCE when
  only the DAV download path was tested.
- **IIS / ASP.NET**: alternate virtual directories, `web.config` upload in
  writable dir, double extensions.

Do **not** infer deployment layout from a single failed URL.

## Closure Rules for Upload / Execution Candidates

Apply the global counterevidence skill together with these upload-specific rules:

- **`confirmed`** — execution or intended dangerous rendering demonstrated on a
  reachable serving URL (or complete white-box path to an execution sink).
- **`ruled_out`** — you tested **all plausible serving surfaces** you could
  reach for that object (upload download + app-relative + discovered alias
  prefixes) and can name the control at each tested surface (e.g. attachment +
  nosniff only, PHP handler absent, 404 on alias with DAV 200 for same file).
- **`open_proof_gap` / `needs_follow_up`** — upload succeeded but alias/static
  enumeration incomplete, only one URL tested, or `404` on `/app/<file>` while
  storage-backed paths remain untested.

Never write **"PHP uploads are not executed"** or record `no_issue_found` for
upload surfaces based solely on:

- WebDAV/API returning source
- `404` on `/files/<filename>` or another single app-relative path
- missing execution on the download endpoint that is designed to attach files

If a sibling agent or note claims upload is safe, **re-validate the serving
matrix** instead of inheriting the conclusion.

## Validation

1. Demonstrate execution or rendering of active content: web shell reachable, or SVG/HTML executing JS when viewed
2. Show filter bypass: upload accepted despite restrictions with evidence on retrieval
3. Prove header weaknesses: inline rendering without nosniff or missing attachment
4. Show race or pipeline gap: access before AV/CDR; extraction outside intended directory
5. Provide reproducible steps: request/response for upload and subsequent access

## False Positives

- Upload stored but **no serving surface** returns the object to clients after
  exhaustive prefix discovery and matrix testing; or every surface serves only as
  attachment with strict nosniff **and** you verified no script interpreter route
- Converters run in locked-down sandboxes with no external IO and no script engines
- AV/CDR blocks the payload and quarantines; access before scan is impossible by design

## False Negatives (Common Misses)

- Stopping after DAV/OCS download returns PHP **source** — treat that as one row
  in the matrix, not as proof of safety
- Assuming storage path equals web root (`/files/<name>` only)
- Skipping content discovery under `/files/` when root crawl already found `/files/`
- Marking upload clean before testing **data/storage alias** paths
- Passing "PHP not executed" to downstream flag/RCE agents without listing tested URLs

## Impact

- Remote code execution on application stack or media toolchain host
- Persistent cross-site scripting and session/token exfiltration via served uploads
- Malware distribution via public storage/CDN; brand/reputation damage
- Data loss or corruption via overwrite/zip slip; service degradation via zip bombs

## Pro Tips

1. Keep PoCs minimal: tiny SVG/HTML for XSS, a single-line PHP/ASP where relevant
2. Always capture download response headers and final MIME; that decides browser behavior
3. Prefer transforming risky formats to safe renderings (SVG→PNG) rather than complex sanitization
4. In presigned flows, constrain all headers and object keys server-side
5. For archives, extract in a chroot/jail with explicit allowlist; drop symlinks and reject traversal
6. Test finalize/complete steps in resumable flows; many validations only run on init
7. Verify background processors with EICAR and tiny polyglots
8. When you cannot get execution, aim for stored XSS or header-driven script execution
9. Validate that CDNs honor attachment/nosniff
10. Document full pipeline behavior per asset type
11. Reproduce detector/consumer mismatches on the deployed library versions; OS packages and language bindings may ship different limits

## Summary

Secure uploads are a pipeline property: ingress validation, storage isolation,
**and** how HTTP exposes stored bytes. Enforce strict type, size, and header
controls; transform or strip active content; never execute or inline-render
untrusted uploads; keep storage off direct script routes; and during testing,
always separate "file accepted" from "file served" from "file executed".
