-- Committed store paths. A row here is what makes <hash>.narinfo visible.
CREATE TABLE narinfo (
  hash          TEXT PRIMARY KEY,           -- 32-char nix32 store path hash
  store_path    TEXT NOT NULL,              -- /nix/store/<hash>-<name>
  nar_hash      TEXT NOT NULL,              -- sha256:<nix32>
  nar_size      INTEGER NOT NULL,
  file_size     INTEGER NOT NULL,           -- sum of the NAR's compressed chunk sizes
  compression   TEXT NOT NULL,              -- shared by all of the NAR's chunks
  deriver       TEXT,                       -- basename of the .drv, if known
  ca            TEXT,
  sig           TEXT NOT NULL,              -- <keyname>:<base64 ed25519 signature>
  pushed_by     TEXT NOT NULL,
  created_at    INTEGER NOT NULL,           -- unix seconds
  last_accessed INTEGER NOT NULL            -- unix seconds, bumped at most daily
);
CREATE INDEX narinfo_nar_hash ON narinfo(nar_hash);
CREATE INDEX narinfo_last_accessed ON narinfo(last_accessed);

-- References of committed paths. ref_hash may point at a path that only exists upstream.
CREATE TABLE refs (
  referrer TEXT NOT NULL,                   -- narinfo.hash
  ref_hash TEXT NOT NULL,
  ref_name TEXT NOT NULL,                   -- basename <hash>-<name>
  PRIMARY KEY (referrer, ref_hash)
);
CREATE INDEX refs_ref_hash ON refs(ref_hash);

-- Content-defined chunks of NARs, one R2 object each. Each chunk is compressed on its own (one
-- zstd frame), so a NAR is served by concatenating its chunks. A chunk that no manifest
-- references is "staged": invisible to the cache protocol and garbage collected after a grace
-- period.
CREATE TABLE chunks (
  hash        TEXT PRIMARY KEY,             -- nix32 sha256 of the uncompressed bytes
  r2_key      TEXT NOT NULL,                -- chunk/<hash>
  size        INTEGER NOT NULL,             -- uncompressed
  file_size   INTEGER NOT NULL,             -- compressed (the R2 object)
  compression TEXT NOT NULL,
  created_at  INTEGER NOT NULL
) WITHOUT ROWID;

-- NAR manifests: the ordered chunks of each NAR. Written at commit, and shared by every narinfo
-- with the same nar_hash.
CREATE TABLE nar_chunks (
  nar_hash   TEXT NOT NULL,                 -- sha256:<nix32>, as in narinfo.nar_hash
  seq        INTEGER NOT NULL,
  chunk_hash TEXT NOT NULL,
  PRIMARY KEY (nar_hash, seq)
) WITHOUT ROWID;
CREATE INDEX nar_chunks_chunk ON nar_chunks(chunk_hash);

-- SSH keys enrolled in addition to the GitHub user's keys (e.g. host keys).
CREATE TABLE keys (
  fingerprint TEXT PRIMARY KEY,             -- SHA256:<base64>
  public_key  TEXT NOT NULL,                -- "<type> <base64>"
  role        TEXT NOT NULL CHECK (role IN ('read', 'push')),
  name        TEXT NOT NULL,
  created_by  TEXT NOT NULL,
  created_at  INTEGER NOT NULL
);

CREATE TABLE pins (
  name       TEXT PRIMARY KEY,
  updated_by TEXT NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE pin_paths (
  pin  TEXT NOT NULL REFERENCES pins(name) ON DELETE CASCADE,
  hash TEXT NOT NULL,
  PRIMARY KEY (pin, hash)
);

CREATE TABLE logs (
  drv        TEXT PRIMARY KEY,              -- basename of the .drv
  created_at INTEGER NOT NULL
);

CREATE TABLE audit (
  id     INTEGER PRIMARY KEY AUTOINCREMENT,
  at     INTEGER NOT NULL,
  actor  TEXT NOT NULL,
  action TEXT NOT NULL,
  detail TEXT NOT NULL
);
CREATE INDEX audit_at ON audit(at);
