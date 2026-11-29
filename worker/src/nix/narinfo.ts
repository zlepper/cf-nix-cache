import { fullPath } from "./storepath";

export interface NarInfo {
  storePath: string; // full path
  narHash: string; // sha256:<nix32>
  narSize: number;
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

/**
 * Compressions whose independently compressed chunks still form a valid stream when concatenated
 * (zstd frames), so a NAR can be served as its chunks back to back.
 */
export const CONCATENABLE_COMPRESSIONS = ["zstd", "none"];

/** "<nix32 narhash>.nar[.ext]" for a canonical "sha256:<nix32>" narHash: NARs are addressed by content. */
export function narFileName(narHash: string, compression: string): string {
  const ext = EXTENSIONS[compression];
  if (ext === undefined) throw new Error(`unsupported compression '${compression}'`);
  return `${narHash.slice("sha256:".length)}.nar${ext}`;
}

/** R2 object key of a chunk, by the hash of its uncompressed bytes. */
export function chunkR2Key(chunkHash: string): string {
  return `chunk/${chunkHash}`;
}

const NAR_FILE = /^([0-9a-df-np-sv-z]{52})\.nar(\.[a-z0-9]+)?$/;

/** Parse "<nix32 narhash>.nar[.ext]" from a request path. */
export function parseNarFileName(name: string): { narHash: string; ext: string } | null {
  const m = NAR_FILE.exec(name);
  return m ? { narHash: `sha256:${m[1]}`, ext: m[2] ?? "" } : null;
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

/**
 * No FileHash: the served file is the NAR's chunks concatenated, which has no stable hash (chunks
 * are shared with other NARs and may have been compressed by different pushes). FileHash is
 * optional in Nix, which verifies the signed NarHash instead.
 */
export function renderNarInfo(info: NarInfo): string {
  const lines = [
    `StorePath: ${info.storePath}`,
    `URL: nar/${narFileName(info.narHash, info.compression)}`,
    `Compression: ${info.compression}`,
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
