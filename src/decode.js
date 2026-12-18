const { parseSignature, decodeParams } = require('./abi');
const { bySelector } = require('./signatures');
const { selectorOf } = require('./keccak');

const MAX_UINT256 = (1n << 256n) - 1n;
const MAX_UINT160 = (1n << 160n) - 1n;

function normalizeHex(input) {
  let hex = String(input).trim().toLowerCase();
  if (!hex.startsWith('0x')) hex = '0x' + hex;
  if (!/^0x[0-9a-f]*$/.test(hex) || hex.length % 2 !== 0) throw new Error('input is not valid hex calldata');
  return hex;
}

// Decode calldata. Options: {signature} to force a signature, {abi} array of
// ABI entries to match by selector. Returns a plain object (JSON-safe).
function decodeCalldata(input, opts = {}) {
  const hex = normalizeHex(input);
  const buf = Buffer.from(hex.slice(2), 'hex');
  if (buf.length === 0) return { selector: null, note: 'empty calldata (plain native transfer or fallback call)', warnings: [] };
  if (buf.length < 4) return { selector: hex, note: 'calldata shorter than a 4-byte selector', warnings: [] };
  const selector = '0x' + buf.subarray(0, 4).toString('hex');
  const body = buf.subarray(4);

  let candidates = [];
  let source = 'builtin';
  if (opts.signature) {
    candidates = [parseSignature(opts.signature)];
    source = 'provided signature';
    const expected = selectorOf(candidates[0].canonical);
    if (expected !== selector) {
      return { selector, error: `signature ${candidates[0].canonical} has selector ${expected}, calldata starts with ${selector}`, warnings: [] };
    }
  } else if (opts.abi) {
    source = 'provided ABI';
    for (const entry of opts.abi) {
      if (entry.type !== 'function' || !entry.name) continue;
      const params = (entry.inputs || []).map(i => ({
        type: abiType(i), name: i.name || null,
      }));
      const { canonicalType } = require('./abi');
      const canonical = `${entry.name}(${params.map(p => canonicalType(p.type)).join(',')})`;
      if (selectorOf(canonical) === selector) candidates.push({ name: entry.name, params, canonical });
    }
  } else {
    candidates = bySelector.get(selector) || [];
  }

  if (candidates.length === 0) {
    return { selector, unknown: true, bodyBytes: body.length, source,
      note: 'selector not in the built-in database. Try --online (4byte.directory) or --sig "name(type,...)" or --abi file.json',
      warnings: [] };
  }

  // Try each candidate; keep the first that decodes cleanly (same selector
  // can collide across standards, e.g. safeTransferFrom ERC-721 vs 1155).
  let lastError = null;
  for (const cand of candidates) {
    try {
      const params = decodeParams(cand.params, body, 0);
      const result = {
        selector, function: cand.name, signature: cand.canonical, source,
        params: params.map(p => ({ name: p.name, type: p.type, value: p.value })),
        warnings: warningsFor(cand, params),
      };
      attachNested(result, cand, params);
      return result;
    } catch (e) { lastError = e; }
  }
  return { selector, function: candidates[0].name, signature: candidates[0].canonical, source,
    error: `matched ${candidates[0].canonical} but decoding failed: ${lastError.message}`, warnings: [] };
}

function abiType(input) {
  const { parseType } = require('./abi');
  if (input.type.startsWith('tuple')) {
    const suffix = input.type.slice(5);
    const inner = (input.components || []).map(c => `${abiTypeText(c)} ${c.name || ''}`.trim()).join(',');
    return parseType(`(${inner})${suffix}`);
  }
  return parseType(input.type);
}
function abiTypeText(input) {
  if (input.type.startsWith('tuple')) {
    const inner = (input.components || []).map(c => `${abiTypeText(c)} ${c.name || ''}`.trim()).join(',');
    return `(${inner})${input.type.slice(5)}`;
  }
  return input.type;
}

// Recursively decode multicall payloads and any bytes param that itself
// looks like calldata with a known selector.
function attachNested(result, cand, params) {
  const nested = [];
  const walk = (value, label) => {
    if (typeof value === 'string' && /^0x[0-9a-f]{8,}$/.test(value)) {
      const sel = value.slice(0, 10);
      if (bySelector.has(sel)) nested.push({ label, decoded: decodeCalldata(value) });
    } else if (Array.isArray(value)) value.forEach((v, i) => walk(v, `${label}[${i}]`));
    else if (value && typeof value === 'object') Object.entries(value).forEach(([k, v]) => walk(v, `${label}.${k}`));
  };
  params.forEach(p => walk(p.value, p.name || p.type));
  if (nested.length) result.nested = nested;
}

function warningsFor(cand, params) {
  const warnings = [];
  const get = (name) => params.find(p => p.name === name)?.value;
  const sig = cand.canonical;
  if (sig === 'approve(address,uint256)' && get('amount') === MAX_UINT256.toString()) {
    warnings.push('UNLIMITED APPROVAL: spender can move your entire token balance, forever, until you revoke. This is the classic drainer signature.');
  } else if (sig.startsWith('approve(') && get('amount') === MAX_UINT160.toString()) {
    warnings.push('UNLIMITED Permit2 approval (uint160 max). Check the expiration and spender.');
  }
  if (sig === 'setApprovalForAll(address,bool)' && get('approved') === true) {
    warnings.push('setApprovalForAll(true): operator can move EVERY NFT in this collection from your wallet. Drainer favourite.');
  }
  if (sig.startsWith('permit(')) warnings.push('Permit: this grants an allowance by signature, no on-chain approve needed. Check spender, value and deadline.');
  if (sig.startsWith('upgradeTo')) warnings.push('Proxy upgrade: contract logic is being replaced. Only the admin should ever send this.');
  if (sig === 'transferOwnership(address)') warnings.push('Ownership transfer: control of the contract changes hands.');
  const deadline = get('deadline');
  if (deadline !== undefined && /^\d+$/.test(String(deadline))) {
    const now = Math.floor(Date.now() / 1000);
    if (Number(deadline) > 0 && Number(deadline) < now) warnings.push(`deadline ${deadline} is in the past (${new Date(Number(deadline) * 1000).toISOString()}), this call would revert or is a replay of an old one.`);
  }
  return warnings;
}

module.exports = { decodeCalldata, normalizeHex };
