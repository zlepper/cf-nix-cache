-- D1 bills every B-tree row a write touches, index entries included. refs cost three rows per
-- reference (table, primary-key autoindex, refs_ref_hash); as a JSON column on narinfo they cost
-- nothing beyond the narinfo row. Nothing ever looked references up in reverse.

-- Reference basenames (<hash>-<name>), sorted, as a JSON array.
ALTER TABLE narinfo ADD COLUMN refs TEXT NOT NULL DEFAULT '[]';
UPDATE narinfo SET refs = (
  SELECT json_group_array(ref_name)
  FROM (SELECT ref_name FROM refs WHERE referrer = narinfo.hash ORDER BY ref_name)
);
DROP TABLE refs;

-- Only served GC's roots scan, which walks the whole live set anyway; cost a write per touch.
DROP INDEX narinfo_last_accessed;
-- Never queried (listAudit orders by id).
DROP INDEX audit_at;

-- logs: one row per upload instead of two (no autoindex).
CREATE TABLE logs_new (
  drv        TEXT PRIMARY KEY,              -- basename of the .drv
  created_at INTEGER NOT NULL
) WITHOUT ROWID;
INSERT INTO logs_new (drv, created_at) SELECT drv, created_at FROM logs;
DROP TABLE logs;
ALTER TABLE logs_new RENAME TO logs;
