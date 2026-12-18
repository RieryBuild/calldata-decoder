// Minimal ABI type parser + calldata decoder. No dependencies.
// Supports: address, bool, uintN/intN, bytesN, bytes, string,
// fixed/dynamic arrays, and nested tuples.
const { toChecksumAddress } = require('./keccak');

// Parse "transfer(address to, uint256 amount)" into {name, params:[{type,name}], canonical}
function parseSignature(sig) {
  const open = sig.indexOf('(');
  if (open < 0 || !sig.trimEnd().endsWith(')')) throw new Error(`bad signature: ${sig}`);
  const name = sig.slice(0, open).trim();
  const inner = sig.slice(open + 1, sig.lastIndexOf(')'));
  const params = splitTopLevel(inner).filter(s => s.trim()).map(parseParam);
  const canonical = `${name}(${params.map(p => canonicalType(p.type)).join(',')})`;
  return { name, params, canonical };
}

function splitTopLevel(s) {
  const out = []; let depth = 0, cur = '';
  for (const ch of s) {
    if (ch === '(') depth++;
    if (ch === ')') depth--;
    if (ch === ',' && depth === 0) { out.push(cur); cur = ''; } else cur += ch;
  }
  if (cur.trim()) out.push(cur);
  return out;
}

// A param is "<type> [name]"; type may be a tuple "(uint256,address)[]"
function parseParam(text) {
  const t = text.trim();
  let typeEnd;
  if (t.startsWith('(')) {
    let depth = 0; typeEnd = 0;
    for (let i = 0; i < t.length; i++) {
      if (t[i] === '(') depth++;
      if (t[i] === ')' && --depth === 0) { typeEnd = i + 1; break; }
    }
    while (t[typeEnd] === '[') typeEnd = t.indexOf(']', typeEnd) + 1;
  } else {
    const m = t.match(/^[a-zA-Z0-9]+(\[\d*\])*/);
    typeEnd = m[0].length;
  }
  const type = parseType(t.slice(0, typeEnd));
  const name = t.slice(typeEnd).trim() || null;
  return { type, name };
}

// Type node: {kind:'base',name} | {kind:'array',elem,length|null} | {kind:'tuple',components:[{type,name}]}
function parseType(text) {
  const t = text.trim();
  const arr = t.match(/^(.*)\[(\d*)\]$/s);
  if (arr && !t.startsWith('(') || (arr && matchingParen(t) < t.length)) {
    return { kind: 'array', elem: parseType(arr[1]), length: arr[2] === '' ? null : Number(arr[2]) };
  }
  if (t.startsWith('(')) {
    const inner = t.slice(1, matchingParen(t));
    return { kind: 'tuple', components: splitTopLevel(inner).filter(s => s.trim()).map(parseParam) };
  }
  return { kind: 'base', name: normalizeBase(t) };
}
function matchingParen(t) {
  let depth = 0;
  for (let i = 0; i < t.length; i++) {
    if (t[i] === '(') depth++;
    if (t[i] === ')' && --depth === 0) return i;
  }
  throw new Error(`unbalanced parens: ${t}`);
}
function normalizeBase(t) {
  if (t === 'uint') return 'uint256';
  if (t === 'int') return 'int256';
  if (t === 'byte') return 'bytes1';
  return t;
}
function canonicalType(type) {
  if (type.kind === 'base') return type.name;
  if (type.kind === 'array') return canonicalType(type.elem) + `[${type.length ?? ''}]`;
  return `(${type.components.map(c => canonicalType(c.type)).join(',')})`;
}
function isDynamic(type) {
  if (type.kind === 'base') return type.name === 'bytes' || type.name === 'string';
  if (type.kind === 'array') return type.length === null || isDynamic(type.elem);
  return type.components.some(c => isDynamic(c.type));
}
function staticSize(type) {
  if (type.kind === 'base') return 32;
  if (type.kind === 'array') return type.length * staticSize(type.elem);
  return type.components.reduce((n, c) => n + (isDynamic(c.type) ? 32 : staticSize(c.type)), 0);
}

const word = (buf, off) => {
  if (off + 32 > buf.length) throw new Error(`calldata truncated at byte ${off} (length ${buf.length})`);
  return buf.subarray(off, off + 32);
};
const wordBig = (buf, off) => BigInt('0x' + word(buf, off).toString('hex'));

// Decode a sequence of params whose head starts at `base`.
function decodeParams(params, buf, base) {
  const out = [];
  let head = base;
  for (const p of params) {
    if (isDynamic(p.type)) {
      const rel = Number(wordBig(buf, head));
      out.push({ name: p.name, type: canonicalType(p.type), value: decodeValue(p.type, buf, base + rel) });
      head += 32;
    } else {
      out.push({ name: p.name, type: canonicalType(p.type), value: decodeValue(p.type, buf, head) });
      head += staticSize(p.type);
    }
  }
  return out;
}

function decodeValue(type, buf, off) {
  if (type.kind === 'array') {
    let len = type.length, start = off;
    if (len === null) { len = Number(wordBig(buf, off)); start = off + 32; }
    if (len > 100000) throw new Error(`implausible array length ${len}`);
    const fake = Array.from({ length: len }, () => ({ type: type.elem, name: null }));
    return decodeParams(fake, buf, start).map(x => x.value);
  }
  if (type.kind === 'tuple') {
    const vals = decodeParams(type.components, buf, off);
    const obj = {};
    vals.forEach((v, i) => { obj[v.name || `_${i}`] = v.value; });
    return obj;
  }
  const w = word(buf, off);
  const n = type.name;
  if (n === 'address') return toChecksumAddress('0x' + w.subarray(12).toString('hex'));
  if (n === 'bool') return wordBig(buf, off) !== 0n;
  if (/^uint\d+$/.test(n)) return wordBig(buf, off).toString();
  if (/^int\d+$/.test(n)) {
    const bits = BigInt(n.slice(3));
    let v = wordBig(buf, off) & ((1n << bits) - 1n);
    if (v >= (1n << (bits - 1n))) v -= (1n << bits);
    return v.toString();
  }
  if (/^bytes\d+$/.test(n)) return '0x' + w.subarray(0, Number(n.slice(5))).toString('hex');
  if (n === 'bytes' || n === 'string') {
    const len = Number(wordBig(buf, off));
    if (off + 32 + len > buf.length) throw new Error(`calldata truncated in ${n} of length ${len}`);
    const data = buf.subarray(off + 32, off + 32 + len);
    return n === 'bytes' ? '0x' + data.toString('hex') : data.toString('utf8');
  }
  throw new Error(`unsupported type: ${n}`);
}

module.exports = { parseSignature, parseType, canonicalType, decodeParams, isDynamic };
