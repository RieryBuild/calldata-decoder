const { test } = require('node:test');
const assert = require('node:assert');
const { keccak256, selectorOf, toChecksumAddress } = require('../src/keccak');
const { parseSignature } = require('../src/abi');
const { decodeCalldata } = require('../src/decode');

const word = (hex) => hex.replace(/^0x/, '').padStart(64, '0');
const addr = (a) => word(a);
const num = (n) => word(BigInt(n).toString(16));

test('keccak256 empty string matches the known vector', () => {
  assert.strictEqual(keccak256('').toString('hex'),
    'c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470');
});

test('famous selectors are pinned', () => {
  assert.strictEqual(selectorOf('transfer(address,uint256)'), '0xa9059cbb');
  assert.strictEqual(selectorOf('approve(address,uint256)'), '0x095ea7b3');
  assert.strictEqual(selectorOf('transferFrom(address,address,uint256)'), '0x23b872dd');
  assert.strictEqual(selectorOf('setApprovalForAll(address,bool)'), '0xa22cb465');
  assert.strictEqual(selectorOf('multicall(bytes[])'), '0xac9650d8');
  assert.strictEqual(selectorOf('swapExactTokensForTokens(uint256,uint256,address[],address,uint256)'), '0x38ed1739');
  assert.strictEqual(selectorOf('exactInputSingle((address,address,uint24,address,uint256,uint256,uint160))'), '0x04e45aaf');
  assert.strictEqual(selectorOf('upgradeToAndCall(address,bytes)'), '0x4f1ef286');
});

test('EIP-55 checksum address', () => {
  assert.strictEqual(toChecksumAddress('0xde0b295669a9fd93d5f28d9ec85e40f4cb697bae'),
    '0xde0B295669a9FD93d5F28D9Ec85E40f4cb697BAe');
});

test('signature parser strips names and normalizes uint', () => {
  assert.strictEqual(parseSignature('foo(uint amount,address to)').canonical, 'foo(uint256,address)');
  assert.strictEqual(parseSignature('bar((uint256 x,address y)[] items)').canonical, 'bar((uint256,address)[])');
});

test('decodes ERC-20 transfer with checksum address', () => {
  const r = decodeCalldata('0xa9059cbb' + addr('0xde0b295669a9fd93d5f28d9ec85e40f4cb697bae') + num(10n ** 18n));
  assert.strictEqual(r.function, 'transfer');
  assert.strictEqual(r.params[0].value, '0xde0B295669a9FD93d5F28D9Ec85E40f4cb697BAe');
  assert.strictEqual(r.params[1].value, '1000000000000000000');
  assert.deepStrictEqual(r.warnings, []);
});

test('flags unlimited approval', () => {
  const r = decodeCalldata('0x095ea7b3' + addr('0x7a250d5630b4cf539739df2c5dacb4c659f2488d') + 'f'.repeat(64));
  assert.strictEqual(r.function, 'approve');
  assert.match(r.warnings[0], /UNLIMITED APPROVAL/);
});

test('flags setApprovalForAll(true) but not false', () => {
  const on = decodeCalldata('0xa22cb465' + addr('0x000000000000000000000000000000000000dead') + num(1));
  const off = decodeCalldata('0xa22cb465' + addr('0x000000000000000000000000000000000000dead') + num(0));
  assert.match(on.warnings[0], /setApprovalForAll/);
  assert.deepStrictEqual(off.warnings, []);
});

test('decodes dynamic address[] path in a V2 swap', () => {
  const weth = '0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2';
  const usdc = '0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48';
  const data = '0x38ed1739' + num(10n ** 18n) + num(3000000000n) + num(160) +
    addr('0xde0b295669a9fd93d5f28d9ec85e40f4cb697bae') + num(9999999999n) +
    num(2) + addr(weth) + addr(usdc);
  const r = decodeCalldata(data);
  assert.strictEqual(r.function, 'swapExactTokensForTokens');
  assert.strictEqual(r.params[2].value.length, 2);
  assert.strictEqual(r.params[2].value[1].toLowerCase(), usdc);
});

test('decodes nested tuple exactInputSingle (SwapRouter02)', () => {
  const data = '0x04e45aaf' +
    addr('0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2') + addr('0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48') +
    num(3000) + addr('0xde0b295669a9fd93d5f28d9ec85e40f4cb697bae') + num(10n ** 18n) + num(0) + num(0);
  const r = decodeCalldata(data);
  assert.strictEqual(r.function, 'exactInputSingle');
  assert.strictEqual(r.params[0].value.fee, '3000');
  assert.strictEqual(r.params[0].value.amountIn, '1000000000000000000');
});

test('recursively decodes multicall(bytes[])', () => {
  const inner1 = 'a9059cbb' + addr('0xde0b295669a9fd93d5f28d9ec85e40f4cb697bae') + num(5);
  const inner2 = '095ea7b3' + addr('0x7a250d5630b4cf539739df2c5dacb4c659f2488d') + 'f'.repeat(64);
  const encBytes = (hex) => num(hex.length / 2) + hex.padEnd(Math.ceil(hex.length / 64) * 64, '0');
  const head = num(32) + num(2);
  const off1 = 64, off2 = 64 + encBytes(inner1).length / 2;
  const data = '0xac9650d8' + head + num(off1) + num(off2) + encBytes(inner1) + encBytes(inner2);
  const r = decodeCalldata(data);
  assert.strictEqual(r.function, 'multicall');
  assert.strictEqual(r.nested.length, 2);
  assert.strictEqual(r.nested[0].decoded.function, 'transfer');
  assert.strictEqual(r.nested[1].decoded.function, 'approve');
  assert.match(r.nested[1].decoded.warnings[0], /UNLIMITED/);
});

test('unknown selector is reported, not guessed', () => {
  const r = decodeCalldata('0xdeadbeef' + num(1));
  assert.strictEqual(r.unknown, true);
  assert.strictEqual(r.selector, '0xdeadbeef');
});

test('forced signature with wrong selector errors', () => {
  const r = decodeCalldata('0xa9059cbb' + addr('0xde0b295669a9fd93d5f28d9ec85e40f4cb697bae') + num(1),
    { signature: 'approve(address,uint256)' });
  assert.match(r.error, /selector/);
});

test('decodes string and signed int via forced signature', () => {
  const sel = selectorOf('setLabel(string,int256)');
  const str = Buffer.from('hello', 'utf8').toString('hex').padEnd(64, '0');
  const data = sel + num(64) + 'f'.repeat(64) + num(5) + str;
  const r = decodeCalldata(data, { signature: 'setLabel(string label,int256 delta)' });
  assert.strictEqual(r.params[0].value, 'hello');
  assert.strictEqual(r.params[1].value, '-1');
});

test('decodes via provided ABI including tuple components', () => {
  const abi = [{ type: 'function', name: 'configure', inputs: [
    { name: 'cfg', type: 'tuple', components: [
      { name: 'limit', type: 'uint256' }, { name: 'active', type: 'bool' }] },
  ] }];
  const sel = selectorOf('configure((uint256,bool))');
  const r = decodeCalldata(sel + num(42) + num(1), { abi });
  assert.strictEqual(r.function, 'configure');
  assert.strictEqual(r.params[0].value.limit, '42');
  assert.strictEqual(r.params[0].value.active, true);
});

test('empty calldata and garbage input', () => {
  assert.match(decodeCalldata('0x').note, /empty/);
  assert.throws(() => decodeCalldata('not hex!!'), /not valid hex/);
});

test('truncated calldata for a known selector errors clearly', () => {
  const r = decodeCalldata('0xa9059cbb' + num(1));
  assert.match(r.error, /truncated/);
});
