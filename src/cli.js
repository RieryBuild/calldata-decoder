#!/usr/bin/env node
// calldata-decoder: decode Ethereum/EVM transaction input data (calldata)
// without an ABI. Built-in signatures for ERC-20/721/1155, approvals,
// Permit2, Uniswap V2/V3 and multicall; nested multicall payloads are
// decoded recursively; unlimited approvals are flagged loudly.
const fs = require('fs');
const { decodeCalldata } = require('./decode');

function usage() {
  console.log(`calldata-decoder - decode EVM transaction calldata without an ABI

Usage:
  node src/cli.js <calldata-hex> [--json]
  node src/cli.js <calldata-hex> --sig "transfer(address,uint256)"
  node src/cli.js <calldata-hex> --abi ./Contract.json
  node src/cli.js <calldata-hex> --online     # look unknown selectors up on 4byte.directory
  echo <calldata-hex> | node src/cli.js -     # read from stdin

Exit codes: 0 decoded, 2 unknown selector, 64 usage/error.`);
}

async function main(argv) {
  const args = argv.slice(2);
  const opts = {};
  let input = null, json = false, online = false;
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === '--json') json = true;
    else if (a === '--online') online = true;
    else if (a === '--sig') opts.signature = args[++i];
    else if (a === '--abi') {
      const raw = JSON.parse(fs.readFileSync(args[++i], 'utf8'));
      opts.abi = Array.isArray(raw) ? raw : raw.abi;
    }
    else if (a === '-h' || a === '--help') { usage(); return 0; }
    else if (!input) input = a;
    else { usage(); return 64; }
  }
  if (input === '-' || !input) {
    if (process.stdin.isTTY && !input) { usage(); return 64; }
    input = fs.readFileSync(0, 'utf8').trim().split(/\s+/)[0];
  }

  let result = decodeCalldata(input, opts);
  if (result.unknown && online) {
    let looked = [];
    try { looked = await lookup4byte(result.selector); }
    catch (e) { result.note += ` (online lookup failed: ${e.message})`; }
    if (looked.length) {
      for (const sig of looked) {
        const attempt = decodeCalldata(input, { signature: sig });
        if (!attempt.error) { result = { ...attempt, source: '4byte.directory' }; break; }
      }
      if (result.unknown) result.note = `4byte.directory knows ${looked.join(', ')} but none decoded cleanly`;
    }
  }

  if (json) console.log(JSON.stringify(result, null, 2));
  else print(result, 0);
  if (result.error) return 64;
  if (result.unknown) return 2;
  return 0;
}

async function lookup4byte(selector) {
  const res = await fetch(`https://www.4byte.directory/api/v1/signatures/?hex_signature=${selector}`, { signal: AbortSignal.timeout(10000) });
  if (!res.ok) throw new Error(`4byte.directory returned HTTP ${res.status}`);
  const data = await res.json();
  return (data.results || []).map(r => r.text_signature);
}

function print(r, indent) {
  const pad = '  '.repeat(indent);
  if (r.note && !r.function) console.log(`${pad}${r.selector || ''} ${r.note}`);
  if (r.error) { console.log(`${pad}ERROR: ${r.error}`); return; }
  if (!r.function) return;
  console.log(`${pad}${r.signature}  [selector ${r.selector}, via ${r.source}]`);
  for (const p of r.params) {
    console.log(`${pad}  ${p.name || '?'} (${p.type}) = ${formatValue(p.value, indent + 2)}`);
  }
  for (const w of r.warnings || []) console.log(`${pad}  !! ${w}`);
  for (const n of r.nested || []) {
    console.log(`${pad}  nested call in ${n.label}:`);
    print(n.decoded, indent + 2);
  }
}
function formatValue(v, indent) {
  if (Array.isArray(v)) return '[\n' + v.map(x => '  '.repeat(indent) + formatValue(x, indent + 1)).join(',\n') + '\n' + '  '.repeat(indent - 1) + ']';
  if (v && typeof v === 'object') return '{\n' + Object.entries(v).map(([k, x]) => '  '.repeat(indent) + `${k}: ${formatValue(x, indent + 1)}`).join(',\n') + '\n' + '  '.repeat(indent - 1) + '}';
  return String(v);
}

if (require.main === module) {
  main(process.argv).then(code => process.exit(code)).catch(e => { console.error(`error: ${e.message}`); process.exit(64); });
}
module.exports = { main };
