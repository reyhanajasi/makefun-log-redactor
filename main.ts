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

const LOCAL = new Uint8Array(256);
const DOMAIN = new Uint8Array(256);
const ALPHA = new Uint8Array(256);
for (const c of 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._%+-') LOCAL[c.charCodeAt(0)] = 1;
for (const c of 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789.-') DOMAIN[c.charCodeAt(0)] = 1;
for (const c of 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz') ALPHA[c.charCodeAt(0)] = 1;
{
  const n = s.length;
  let parts = null;
  let last = 0;
  let resume = 0;
  let at = s.indexOf('@');
  while (at >= 0) {
    if (at >= resume) {
      let start = at;
      while (start > resume && LOCAL[s.charCodeAt(start - 1)]) start--;
      if (start < at) {
        let dEnd = at + 1;
        while (dEnd < n && DOMAIN[s.charCodeAt(dEnd)]) dEnd++;
        let end = -1;
        for (let k = dEnd - 1; k > at + 1; k--) {
          if (s.charCodeAt(k) !== 46) continue; // '.'
          let t = k + 1;
          while (t < dEnd && ALPHA[s.charCodeAt(t)]) t++;
          if (t - k >= 3) { end = t; break; } // dot + at least 2 letters
        }
        if (end > 0) {
          if (!parts) parts = [];
          parts.push(s.slice(last, start), '[EMAIL]');
          last = end;
          resume = end;
          at = s.indexOf('@', end);
          continue;
        }
      }
    }
    at = s.indexOf('@', at + 1);
  }
  if (parts) {
    parts.push(s.slice(last));
    s = parts.join('');
  }
}

s = s.replace(/\b\d{4}[- ]?\d{4}[- ]?\d{4}[- ]?\d{4}\b/g, '[CARD]');

writeFileSync(outDir + '/' + name.slice(0, -3) + '.out', s, 'latin1');
process.exit(0);
