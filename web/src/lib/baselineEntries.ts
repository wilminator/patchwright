import type { BaselineEntry } from "../api/types.ts";

/** One "name version [arch]" per line. */
export function parseEntries(text: string): BaselineEntry[] {
  return text
    .split("\n")
    .map((l) => l.trim())
    .filter((l) => l && !l.startsWith("#"))
    .map((l) => {
      const [name, version, arch] = l.split(/\s+/);
      return { name, version: version ?? "", ...(arch ? { arch } : {}) };
    });
}

export function entriesText(es: BaselineEntry[]): string {
  return es.map((e) => [e.name, e.version, e.arch].filter(Boolean).join(" ")).join("\n");
}

