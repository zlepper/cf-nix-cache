export const STORE_DIR = "/nix/store";

const HASH_RE = "[0-9a-df-np-sv-z]{32}";
const NAME_RE = "[A-Za-z0-9+\\-_?=][A-Za-z0-9+\\-._?=]{0,210}";

export const STORE_HASH = new RegExp(`^${HASH_RE}$`);
const BASENAME = new RegExp(`^(${HASH_RE})-(${NAME_RE})$`);

export interface StorePath {
  hash: string;
  name: string;
  basename: string;
}

/** Accepts either a full /nix/store/... path or a basename. */
export function parseStorePath(input: string): StorePath {
  const basename = input.startsWith(`${STORE_DIR}/`) ? input.slice(STORE_DIR.length + 1) : input;
  const m = BASENAME.exec(basename);
  if (!m) throw new Error(`invalid store path '${input}'`);
  return { hash: m[1], name: m[2], basename };
}

export function fullPath(basename: string): string {
  return `${STORE_DIR}/${basename}`;
}

export function isStoreHash(s: string): boolean {
  return STORE_HASH.test(s);
}
