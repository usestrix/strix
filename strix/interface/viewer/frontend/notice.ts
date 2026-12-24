import type { Plugin } from "vite";

// The Apache License asks for a notice in modified files (section 4b). The built
// files are compiled from modified Strix code, so each one starts with it. It is
// added last, because the minifier removes comments.
const NOTICE =
  "/* Modified for amberowl, © 2026 Jakob Kretz. Original: Strix, © 2025 OmniSecure Inc. (Apache-2.0) */\n";

export function notice(): Plugin {
  return {
    name: "amberowl-notice",
    enforce: "post",
    generateBundle(_options, bundle) {
      for (const [name, file] of Object.entries(bundle)) {
        if (file.type === "chunk") file.code = NOTICE + file.code;
        else if (name.endsWith(".css")) file.source = NOTICE + String(file.source);
      }
    },
  };
}
