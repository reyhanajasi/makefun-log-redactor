// Fastest Log Secret Redactor: mask keys, emails and card numbers in a log.
// Reads the single file in /input, writes /output/<id>.out.
// Optional argv[2]/argv[3] override the input/output directories (local tests).
//
// The input is valid UTF-8 and every pattern character is ASCII, so the whole
// pipeline runs on a latin1 (one-byte) string: bytes map 1:1 to code points
// 0-255, non-ASCII bytes pass through untouched, and no UTF-8 decode/encode
// is paid. Pass order and semantics are exactly the brief's three replaces:
//   1. /(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g            -> [KEY]
//   2. /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g -> [EMAIL]
//   3. /\b(?:\d{4}[- ]?){3}\d{4}\b/g                -> [CARD]
// Passes 1 and 3 use the native regex engine (pass 1 with the equivalent
// non-capturing prefix (?:mfk|[sp]k), pass 3 unrolled). Pass 2 is an
// @-anchored scan equivalent to the email regex, which otherwise rescans
// and backtracks at nearly every position of the log:
//   - matches are found left to right, resuming after the previous match;
//   - for each '@', the local part is the maximal run of local-part
//     characters ending just before it (clipped at the resume point), which
//     gives the leftmost start that can pair with this '@';
//   - the domain is the maximal run of domain characters after the '@';
//     the regex's greedy domain class backtracks to the last dot that is
//     preceded by at least one domain character and followed by at least
//     two letters, and the TLD then takes the whole following letter run.
const { readdirSync, readFileSync, writeFileSync } = process.getBuiltinModule('node:fs');
const inDir = process.argv[2] || '/input';
const outDir = process.argv[3] || '/output';
const name = readdirSync(inDir)[0];
let s = readFileSync(inDir + '/' + name, 'latin1');

s = s.replace(/(?:mfk|[sp]k)_[A-Za-z0-9_-]{12,}/g, '[KEY]');

// One bitmask table for the email scan: 1 = local-part char
// [A-Za-z0-9._%+-], 2 = domain char [A-Za-z0-9.-], 4 = letter [A-Za-z].
// Letters carry all three bits, digits local+domain, '.'/'-' local+domain,
// '_'/'%'/'+' local only. Range fills build it without string iteration.
const T = new Uint8Array(256);
for (let c = 65; c < 91; c++) T[c] = 7; // A-Z
for (let c = 97; c < 123; c++) T[c] = 7; // a-z
for (let c = 48; c < 58; c++) T[c] = 3; // 0-9
T[46] = 3; T[95] = 1; T[37] = 1; T[43] = 1; T[45] = 3; // . _ % + -
{
  const n = s.length;
  // Output accumulates as a concat rope instead of a parts array + join:
  // measured on practice, the scan itself drops ~2.1 -> ~0.8 ms warm and
  // scan+card-pass (which flattens the rope) stays ahead of parts+join.
  let out = null;
  let last = 0;
  let resume = 0;
  let at = s.indexOf('@');
  while (at >= 0) {
    if (at >= resume) {
      let start = at;
      while (start > resume && (T[s.charCodeAt(start - 1)] & 1)) start--;
      if (start < at) {
        let dEnd = at + 1;
        while (dEnd < n && (T[s.charCodeAt(dEnd)] & 2)) dEnd++;
        let end = -1;
        for (let k = dEnd - 1; k > at + 1; k--) {
          if (s.charCodeAt(k) !== 46) continue; // '.'
          let t = k + 1;
          while (t < dEnd && (T[s.charCodeAt(t)] & 4)) t++;
          if (t - k >= 3) { end = t; break; } // dot + at least 2 letters
        }
        if (end > 0) {
          out = (out === null ? '' : out) + s.slice(last, start) + '[EMAIL]';
          last = end;
          resume = end;
          at = s.indexOf('@', end);
          continue;
        }
      }
    }
    at = s.indexOf('@', at + 1);
  }
  if (out !== null) s = out + s.slice(last);
}

s = s.replace(/\b\d{4}[- ]?\d{4}[- ]?\d{4}[- ]?\d{4}\b/g, '[CARD]');

writeFileSync(outDir + '/' + name.slice(0, -3) + '.out', s, 'latin1');
process.exit(0);
