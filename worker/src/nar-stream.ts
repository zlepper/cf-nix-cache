// Serving a NAR as its chunks' R2 objects back to back. Each chunk is an independent zstd frame
// (or uncompressed), so the concatenation is itself a valid compressed NAR; the Worker only pipes
// native streams and never touches the bytes, which keeps it within the Workers CPU limits.

import type { NarChunk } from "./store/db";

/** R2 reads issued ahead of the chunk being streamed, so per-chunk latency doesn't add up. */
const PREFETCH = 2;

export interface ByteRange {
  start: number;
  end: number; // inclusive
}

/**
 * Parse a single-range `Range` header against a file of `size` bytes. Returns null when the
 * whole file should be served (no header, or a form we don't support such as multiple ranges,
 * which HTTP allows a server to ignore) and "unsatisfiable" for a range outside the file.
 */
export function parseRange(header: string | undefined, size: number): ByteRange | "unsatisfiable" | null {
  if (!header) return null;
  const m = /^bytes=(\d*)-(\d*)$/.exec(header.trim());
  if (!m || (m[1] === "" && m[2] === "")) return null;
  if (m[1] === "") {
    const suffix = Number(m[2]);
    return suffix === 0 ? "unsatisfiable" : { start: Math.max(0, size - suffix), end: size - 1 };
  }
  const start = Number(m[1]);
  const end = m[2] === "" ? size - 1 : Math.min(Number(m[2]), size - 1);
  if (m[2] !== "" && Number(m[2]) < start) return null; // syntactically invalid: ignore it
  if (start >= size) return "unsatisfiable";
  return { start, end };
}

export interface Piece {
  key: string;
  /** Part of the R2 object to read; undefined for all of it. */
  range?: { offset: number; length: number };
  length: number;
}

/** The R2 reads that produce bytes [range.start, range.end] of the chunks' concatenation. */
export function piecesFor(chunks: NarChunk[], range: ByteRange): Piece[] {
  const pieces: Piece[] = [];
  let offset = 0;
  for (const c of chunks) {
    const first = offset;
    const last = offset + c.file_size - 1;
    offset += c.file_size;
    if (last < range.start || first > range.end) continue;
    const from = Math.max(range.start, first) - first;
    const to = Math.min(range.end, last) - first;
    const length = to - from + 1;
    pieces.push({ key: c.r2_key, range: length === c.file_size ? undefined : { offset: from, length }, length });
  }
  return pieces;
}

function get(bucket: R2Bucket, piece: Piece): Promise<R2ObjectBody | null> {
  return bucket.get(piece.key, piece.range ? { range: piece.range } : undefined);
}

/**
 * Stream the pieces back to back. A single piece is the R2 body itself. Otherwise the body has a
 * fixed length, so if a read fails midway the client sees a truncated download, never a short
 * file that looks complete.
 */
export async function streamPieces(bucket: R2Bucket, pieces: Piece[]): Promise<ReadableStream | null> {
  if (pieces.length === 1) return (await get(bucket, pieces[0]))?.body ?? null;

  const total = pieces.reduce((n, p) => n + p.length, 0);
  const { readable, writable } = new FixedLengthStream(total);
  const pending: Promise<R2ObjectBody | null>[] = [];
  let next = 0;
  const fetchNext = () => {
    if (next < pieces.length) pending.push(get(bucket, pieces[next++]));
  };
  while (next < Math.min(PREFETCH + 1, pieces.length)) fetchNext();

  // Not awaited: the response streams while this fills it. The Worker stays alive while its
  // response body is being streamed.
  void (async () => {
    try {
      for (const piece of pieces) {
        const object = await pending.shift()!;
        fetchNext();
        if (!object) throw new Error(`${piece.key} is missing from R2`);
        await object.body.pipeTo(writable, { preventClose: true });
      }
      await writable.close();
    } catch (e) {
      console.error("streaming NAR failed", e);
      await writable.abort(e).catch(() => {});
      for (const p of pending) void p.then((o) => o?.body.cancel()).catch(() => {});
    }
  })();
  return readable;
}
