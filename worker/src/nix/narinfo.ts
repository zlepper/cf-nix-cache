import { fullPath } from "./storepath";

export interface NarInfo {
  storePath: string; // full path
  narHash: string; // sha256:<nix32>
  narSize: number;
  fileHash: string; // nix32 (no prefix)
  fileSize: number;
  compression: string;
  references: string[]; // basenames, sorted
  deriver: string | null; // basename
  ca: string | null;
  sig: string;
}

const EXTENSIONS: Record<string, string> = {
  zstd: ".zst",
  xz: ".xz",
  bzip2: ".bz2",
  gzip: ".gz",
  br: ".br",
  none: "",
};

export const SUPPORTED_COMPRESSIONS = Object.keys(EXTENSIONS);

export function narFileName(fileHash: string, compression: string): string {
  const ext = EXTENSIONS[compression];
  if (ext === undefined) throw new Error(`unsupported compression '${compression}'`);
  return `${fileHash}.nar${ext}`;
}

/** R2 object key. Content-addressed by the compressed file's hash; extension-free. */
export function narR2Key(fileHash: string): string {
  return `nar/${fileHash}`;
}

const NAR_FILE = /^([0-9a-df-np-sv-z]{52})\.nar(\.[a-z0-9]+)?$/;

/** Parse "<nix32 filehash>.nar[.ext]" from a request path. */
export function parseNarFileName(name: string): { fileHash: string; ext: string } | null {
  const m = NAR_FILE.exec(name);
  return m ? { fileHash: m[1], ext: m[2] ?? "" } : null;
}

export function extensionFor(compression: string): string | undefined {
  return EXTENSIONS[compression];
}

/**
 * The string Nix signs (libstore/path-info.cc ValidPathInfo::fingerprint):
 *   1;<storePath>;<narHash>;<narSize>;<comma-separated full reference paths>
 * References must be sorted; Nix keeps them in an ordered set.
 */
export function fingerprint(
  storePath: string,
  narHash: string,
  narSize: number,
  referenceBasenames: string[],
): string {
  const refs = [...referenceBasenames].sort().map(fullPath).join(",");
  return `1;${storePath};${narHash};${narSize};${refs}`;
}

export function renderNarInfo(info: NarInfo): string {
  const lines = [
    `StorePath: ${info.storePath}`,
    `URL: nar/${narFileName(info.fileHash, info.compression)}`,
    `Compression: ${info.compression}`,
    `FileHash: sha256:${info.fileHash}`,
    `FileSize: ${info.fileSize}`,
    `NarHash: ${info.narHash}`,
    `NarSize: ${info.narSize}`,
    `References: ${[...info.references].sort().join(" ")}`,
  ];
  if (info.deriver) lines.push(`Deriver: ${info.deriver}`);
  lines.push(`Sig: ${info.sig}`);
  if (info.ca) lines.push(`CA: ${info.ca}`);
  return lines.join("\n") + "\n";
}
