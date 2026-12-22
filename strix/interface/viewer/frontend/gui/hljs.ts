import hljs from "../src/lib/hljs";

const MAX_CODE = 20_000;

const escapeHtml = (code: string) =>
  code.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");

/**
 * Stands in for the viewer's highlighter (see vite.gui.config.ts). Guessing the
 * language of long text takes seconds, and the scanned target decides how much
 * text there is: it could freeze the page until an approval times out.
 */
const quick = {
  getLanguage: hljs.getLanguage,
  highlight: (code: string, options: { language: string; ignoreIllegals?: boolean }) =>
    code.length > MAX_CODE ? { value: escapeHtml(code) } : hljs.highlight(code, options),
  highlightAuto: (code: string) => ({ value: escapeHtml(code) }),
};

export function highlightCode(code: string, language?: string | null): string {
  return language && hljs.getLanguage(language)
    ? quick.highlight(code, { language, ignoreIllegals: true }).value
    : escapeHtml(code);
}

export default quick;
