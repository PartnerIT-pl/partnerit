// Independent verifier of a partnerit-audit log. Plain Node, no dependencies; shows that the hash definition can be
// implemented from the bytes of each line alone (this is what the server does).
//
// Usage: node verify_chain.mjs <log-file> [expected-head.json]
// Exit 0 and one line "OK count=<n> last_seq=<n> last_hash=<hex>" when the chain is intact,
// exit 1 and "FAIL line=<n> kind=<kind>" otherwise. Kinds are the ones of the Rust ProblemKind, in snake_case.
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

const SUFFIX_OPEN = Buffer.from(',"hash":"', 'latin1');
const SUFFIX_LEN = 9 + 64 + 2;
const sha256 = (buf) => createHash('sha256').update(buf).digest('hex');
const genesis = (device) => sha256(Buffer.from('partnerit-audit-genesis-v1:' + device, 'utf8'));

// Returns {hash} or {error: 'unparseable' | 'broken_hash'} for one line without its newline.
function checkLine(line) {
  if (line.length < SUFFIX_LEN + 2) return { error: 'unparseable' };
  const body = line.subarray(0, line.length - SUFFIX_LEN);
  const suffix = line.subarray(line.length - SUFFIX_LEN);
  const hex = suffix.subarray(9, 9 + 64).toString('latin1');
  if (!suffix.subarray(0, 9).equals(SUFFIX_OPEN) || suffix.subarray(73).toString('latin1') !== '"}' || !/^[0-9a-f]{64}$/.test(hex)) {
    return { error: 'unparseable' };
  }
  return sha256(body) === hex ? { hash: hex } : { error: 'broken_hash' };
}

function parse(buf, start, end, terminated) {
  if (!terminated) return { error: 'unparseable' };
  const line = buf.subarray(start, end - 1);
  const c = checkLine(line);
  if (c.error) return c;
  try {
    const rec = JSON.parse(line.toString('utf8'));
    if (rec.v !== 1) return { error: 'unsupported_version' };
    return { rec };
  } catch {
    return { error: 'unparseable' };
  }
}

export function verify(buf, expected) {
  let pos = 0, lineNo = 0, lastSeq = 0, lastHash = '', device = null, pending = null, hashAtExpected = null;
  let endsWithNewline = true;
  const starts = [];
  while (pos < buf.length) {
    let nl = buf.indexOf(0x0a, pos);
    const terminated = nl !== -1;
    const end = terminated ? nl + 1 : buf.length;
    starts.push([pos, end, terminated]);
    pos = end;
  }
  for (let i = 0; i < starts.length; i++) {
    const [start, end, terminated] = starts[i];
    lineNo = i + 1;
    endsWithNewline = terminated;
    const r = parse(buf, start, end, terminated);
    if (r.error) {
      if (pending) pending.end = end; else pending = { start, end, no: lineNo, kind: r.error };
      continue;
    }
    const rec = r.rec;
    if (pending) {
      const region = buf.subarray(pending.start, pending.end);
      const e = rec.kind === 'log_recovered' ? rec.data : null;
      const ok = e && e.offset === pending.start && e.length === region.length && e.sha256 === sha256(region);
      if (!ok) return { line: e ? lineNo : pending.no, kind: e ? 'bad_recovery' : pending.kind };
      pending = null;
    }
    if (device === null) device = rec.device;
    else if (device !== rec.device) return { line: lineNo, kind: 'device_changed' };
    const want = lastSeq + 1;
    if (rec.seq !== want) {
      let kind = 'sequence_gap';
      if (rec.seq < want) kind = 'reordered';
      else if (i + 1 < starts.length) {
        const n = parse(buf, ...starts[i + 1]);
        if (n.rec && n.rec.seq === want) kind = 'reordered';
      }
      return { line: lineNo, kind };
    }
    if (rec.prev !== (lastSeq === 0 ? genesis(rec.device) : lastHash)) return { line: lineNo, kind: 'broken_link' };
    lastSeq = rec.seq;
    lastHash = checkLine(buf.subarray(start, end - 1)).hash;
    if (expected && expected.last_seq === lastSeq) hashAtExpected = lastHash;
  }
  if (pending) return { line: pending.no, kind: endsWithNewline ? pending.kind : 'torn_tail' };
  if (expected) {
    if (lastSeq < expected.last_seq) return { line: lineNo + 1, kind: 'truncated' };
    if (expected.last_seq > 0 && hashAtExpected !== expected.last_hash) return { line: lineNo + 1, kind: 'head_mismatch' };
  }
  return { head: { count: lastSeq, last_seq: lastSeq, last_hash: lastHash } };
}

// pathToFileURL: a Windows path is no URL path as it is (`C:\...`).
if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  const [file, headFile] = process.argv.slice(2);
  const expected = headFile ? JSON.parse(readFileSync(headFile, 'utf8')) : null;
  const res = verify(readFileSync(file), expected);
  if (res.head) {
    console.log(`OK count=${res.head.count} last_seq=${res.head.last_seq} last_hash=${res.head.last_hash}`);
  } else {
    console.log(`FAIL line=${res.line} kind=${res.kind}`);
    process.exit(1);
  }
}
