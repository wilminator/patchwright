import type { BaselineEntry } from "../api/types.ts";

/** One "name version [arch] [@release]" per line. */
export function parseEntries(text: string): BaselineEntry[] {
  return text
    .split("\n")
    .map((l) => l.trim())
    .filter((l) => l && !l.startsWith("#"))
    .map((l) => {
      const [name, version, ...rest] = l.split(/\s+/);
      const os = rest.find((t) => t.startsWith("@"))?.slice(1);
      const arch = rest.find((t) => !t.startsWith("@"));
      return { name, version: version ?? "", ...(arch ? { arch } : {}), ...(os ? { os } : {}) };
    });
}

export function entriesText(es: BaselineEntry[]): string {
  return es.map((e) => [e.name, e.version, e.arch, e.os && `@${e.os}`].filter(Boolean).join(" ")).join("\n");
}

