# calldata-decoder

**Calldata decoder CLI: decode Ethereum / EVM transaction input data
without an ABI, right in your terminal.** Paste the hex a wallet or a
block explorer shows you and get the function name, every parameter with
its name and type, nested multicall payloads unpacked recursively, and a
loud warning when the call is an unlimited approval or a
`setApprovalForAll(true)`, the two signatures drainers live on. This is
an ABI decoder and transaction decoder for the calls people actually
sign: ERC-20, ERC-721, ERC-1155, Permit2, Uniswap V2/V3 swaps, multicall,
proxy upgrades. Zero dependencies, works offline, read-only: it never
touches a wallet and never sends anything.

## Run it in one minute

Requires Node 18+. No install step, no dependencies.

```bash
git clone https://github.com/RieryBuild/calldata-decoder
cd calldata-decoder

# Decode calldata directly
node src/cli.js 0xa9059cbb000000000000000000000000de0b295669a9fd93d5f28d9ec85e40f4cb697bae0000000000000000000000000000000000000000000000000de0b6b3a7640000

# Ready-made examples (transfer, unlimited approve, multicall, V2 swap)
node src/cli.js "$(cat examples/multicall.txt)"

# Unknown selector? Ask 4byte.directory, or supply the signature / ABI
node src/cli.js <calldata> --online
node src/cli.js <calldata> --sig "setLabel(string label,int256 delta)"
node src/cli.js <calldata> --abi ./MyContract.json

# Machine-readable, or pipe it in
node src/cli.js <calldata> --json
echo <calldata> | node src/cli.js -
```

Exit codes for scripting: `0` decoded, `2` unknown selector, `64` error.

## Real examples

### The approval you should never sign blind

```text
$ node src/cli.js "$(cat examples/unlimited-approve.txt)"
approve(address,uint256)  [selector 0x095ea7b3, via builtin]
  spender (address) = 0x7a250d5630B4cF539739dF2C5dAcb4c659F2488D
  amount (uint256) = 115792089237316195423570985008687907853269984665640564039457584007913129639935
  !! UNLIMITED APPROVAL: spender can move your entire token balance, forever, until you revoke. This is the classic drainer signature.
```

### Multicall, unpacked recursively

Multicall is where blind signing hides: one innocent-looking call, five
real ones inside. Nested payloads with known selectors are decoded in
place, warnings included:

```text
$ node src/cli.js "$(cat examples/multicall.txt)"
multicall(bytes[])  [selector 0xac9650d8, via builtin]
  data (bytes[]) = [ ... ]
  nested call in data[0]:
    transfer(address,uint256)  [selector 0xa9059cbb, via builtin]
      to (address) = 0xde0B295669a9FD93d5F28D9Ec85E40f4cb697BAe
      amount (uint256) = 1000000000000000000
  nested call in data[1]:
    approve(address,uint256)  [selector 0x095ea7b3, via builtin]
      spender (address) = 0x7a250d5630B4cF539739dF2C5dAcb4c659F2488D
      amount (uint256) = 115792089237316195423570985008687907853269984665640564039457584007913129639935
      !! UNLIMITED APPROVAL: spender can move your entire token balance, forever, until you revoke. This is the classic drainer signature.
```

### Uniswap V2 swap, path and all

```text
$ node src/cli.js "$(cat examples/uniswap-v2-swap.txt)"
swapExactTokensForTokens(uint256,uint256,address[],address,uint256)  [selector 0x38ed1739, via builtin]
  amountIn (uint256) = 1000000000000000000
  amountOutMin (uint256) = 3000000000
  path (address[]) = [
    0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2,
    0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48
  ]
  to (address) = 0xde0B295669a9FD93d5F28D9Ec85E40f4cb697BAe
  deadline (uint256) = 9999999999
```

## What it knows

Built-in signatures (selectors computed at load with a bundled pure-JS
keccak-256, so the table cannot silently drift from the real selectors;
the test suite pins the famous ones):

- ERC-20: `transfer`, `transferFrom`, `approve`, allowance helpers,
  EIP-2612 `permit`, `mint`, `burn`
- ERC-721 / ERC-1155: `safeTransferFrom` (both), `setApprovalForAll`,
  `safeBatchTransferFrom`
- Uniswap V2 router swaps and liquidity, V3 `exactInputSingle` /
  `exactInput` / `exactOutput` (both SwapRouter and SwapRouter02 tuple
  shapes), `unwrapWETH9`, `sweepToken`, `refundETH`
- Multicall family: `multicall(bytes[])`, `multicall(uint256,bytes[])`,
  Multicall3 `aggregate`, `tryAggregate`, `aggregate3`
- Permit2: `approve`, `permit` (PermitSingle), `permitTransferFrom`,
  `transferFrom`
- Proxy admin: `upgradeTo`, `upgradeToAndCall`, `changeAdmin`
- Ownable / AccessControl, staking, merkle `claim` shapes, `execute`

Warnings fire on: unlimited ERC-20 approval, unlimited Permit2 approval,
`setApprovalForAll(true)`, any `permit`, proxy upgrades, ownership
transfer, and deadlines already in the past.

## How decoding works

- Full ABI decoder written from scratch: `address` (EIP-55 checksummed),
  `bool`, `uintN` / `intN`, `bytesN`, dynamic `bytes` / `string`,
  fixed and dynamic arrays, nested tuples. No ethers, no web3.js.
- Pure-JS keccak-256 (Node's crypto ships sha3-256, which is a different
  padding and gives wrong selectors).
- Unknown selector: reported as unknown, never guessed. `--online`
  resolves it through 4byte.directory and only accepts a candidate that
  actually decodes; `--sig` and `--abi` cover private contracts.
- Same-selector collisions across standards (ERC-721 vs ERC-1155
  `safeTransferFrom`) are tried in order until one decodes cleanly.

## Tests

```bash
node --test   # 16 tests, no dependencies
```

Covers the keccak test vector, pinned selectors, EIP-55 checksums,
dynamic arrays, nested tuples, recursive multicall, warning triggers,
ABI-file decoding, and truncated/garbage input.

## Limits

- A selector only identifies a function signature, not the contract:
  `transfer(address,uint256)` on a scam token is still a scam token.
  Pair this with a contract check before you sign.
- 4byte.directory is community-submitted; a malicious signature can be
  registered for a selector. The decoder shows which source a match came
  from (`builtin`, `provided signature`, `provided ABI`,
  `4byte.directory`) so you can judge trust.
- Amounts are raw base units. The tool does not know token decimals.

## License

MIT
