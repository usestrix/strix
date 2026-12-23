export { default as texts } from "./texts.json";

/** Puts values into the {markers} of a text. */
export const fill = (text: string, values: Record<string, string | number>) =>
  text.replace(/\{(\w+)\}/g, (marker, name: string) => String(values[name] ?? marker));
