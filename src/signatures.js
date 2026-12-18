// Built-in signatures for the calls people actually paste into a decoder:
// ERC-20/721/1155, approvals, Permit2, Uniswap V2/V3, multicall, WETH,
// proxy admin, ownable. Selectors are computed at load with our own
// keccak-256, so a typo here cannot silently map to the wrong selector:
// the test suite pins the famous ones (transfer 0xa9059cbb, approve
// 0x095ea7b3, multicall 0xac9650d8, ...).
const { parseSignature } = require('./abi');
const { selectorOf } = require('./keccak');

const SIGNATURES = [
  // ERC-20
  'transfer(address to,uint256 amount)',
  'transferFrom(address from,address to,uint256 amount)',
  'approve(address spender,uint256 amount)',
  'increaseAllowance(address spender,uint256 addedValue)',
  'decreaseAllowance(address spender,uint256 subtractedValue)',
  'permit(address owner,address spender,uint256 value,uint256 deadline,uint8 v,bytes32 r,bytes32 s)',
  'mint(address to,uint256 amount)',
  'burn(uint256 amount)',
  'burnFrom(address account,uint256 amount)',
  // ERC-721 / 1155
  'safeTransferFrom(address from,address to,uint256 tokenId)',
  'safeTransferFrom(address from,address to,uint256 tokenId,bytes data)',
  'setApprovalForAll(address operator,bool approved)',
  'safeTransferFrom(address from,address to,uint256 id,uint256 amount,bytes data)',
  'safeBatchTransferFrom(address from,address to,uint256[] ids,uint256[] amounts,bytes data)',
  // WETH / native wrap
  'deposit()',
  'withdraw(uint256 amount)',
  // Uniswap V2 router
  'swapExactTokensForTokens(uint256 amountIn,uint256 amountOutMin,address[] path,address to,uint256 deadline)',
  'swapTokensForExactTokens(uint256 amountOut,uint256 amountInMax,address[] path,address to,uint256 deadline)',
  'swapExactETHForTokens(uint256 amountOutMin,address[] path,address to,uint256 deadline)',
  'swapTokensForExactETH(uint256 amountOut,uint256 amountInMax,address[] path,address to,uint256 deadline)',
  'swapExactTokensForETH(uint256 amountIn,uint256 amountOutMin,address[] path,address to,uint256 deadline)',
  'swapETHForExactTokens(uint256 amountOut,address[] path,address to,uint256 deadline)',
  'addLiquidity(address tokenA,address tokenB,uint256 amountADesired,uint256 amountBDesired,uint256 amountAMin,uint256 amountBMin,address to,uint256 deadline)',
  'addLiquidityETH(address token,uint256 amountTokenDesired,uint256 amountTokenMin,uint256 amountETHMin,address to,uint256 deadline)',
  'removeLiquidity(address tokenA,address tokenB,uint256 liquidity,uint256 amountAMin,uint256 amountBMin,address to,uint256 deadline)',
  // Uniswap V3 SwapRouter / SwapRouter02
  'exactInputSingle((address tokenIn,address tokenOut,uint24 fee,address recipient,uint256 deadline,uint256 amountIn,uint256 amountOutMinimum,uint160 sqrtPriceLimitX96) params)',
  'exactInputSingle((address tokenIn,address tokenOut,uint24 fee,address recipient,uint256 amountIn,uint256 amountOutMinimum,uint160 sqrtPriceLimitX96) params)',
  'exactOutputSingle((address tokenIn,address tokenOut,uint24 fee,address recipient,uint256 deadline,uint256 amountOut,uint256 amountInMaximum,uint160 sqrtPriceLimitX96) params)',
  'exactInput((bytes path,address recipient,uint256 deadline,uint256 amountIn,uint256 amountOutMinimum) params)',
  'exactInput((bytes path,address recipient,uint256 amountIn,uint256 amountOutMinimum) params)',
  'exactOutput((bytes path,address recipient,uint256 deadline,uint256 amountOut,uint256 amountInMaximum) params)',
  'unwrapWETH9(uint256 amountMinimum,address recipient)',
  'sweepToken(address token,uint256 amountMinimum,address recipient)',
  'refundETH()',
  // Multicall family
  'multicall(bytes[] data)',
  'multicall(uint256 deadline,bytes[] data)',
  'aggregate((address target,bytes callData)[] calls)',
  'tryAggregate(bool requireSuccess,(address target,bytes callData)[] calls)',
  'aggregate3((address target,bool allowFailure,bytes callData)[] calls)',
  // Permit2
  'approve(address token,address spender,uint160 amount,uint48 expiration)',
  'permit(address owner,((address token,uint160 amount,uint48 expiration,uint48 nonce) details,address spender,uint256 sigDeadline) permitSingle,bytes signature)',
  'permitTransferFrom((address token,uint256 amount) permitted,address spender,uint256 nonce,uint256 deadline,bytes signature)',
  'transferFrom(address from,address to,uint160 amount,address token)',
  // Proxy admin / upgrade
  'upgradeTo(address newImplementation)',
  'upgradeToAndCall(address newImplementation,bytes data)',
  'changeAdmin(address newAdmin)',
  'initialize(address owner)',
  // Ownable / access
  'transferOwnership(address newOwner)',
  'renounceOwnership()',
  'grantRole(bytes32 role,address account)',
  'revokeRole(bytes32 role,address account)',
  // Staking / claims people sign blind
  'stake(uint256 amount)',
  'unstake(uint256 amount)',
  'claim()',
  'claim(address account,uint256 amount,bytes32[] merkleProof)',
  'claim(uint256 index,address account,uint256 amount,bytes32[] merkleProof)',
  'withdraw(uint256 amount,address recipient)',
  'execute(address target,uint256 value,bytes data)',
  'executeBatch(address[] targets,uint256[] values,bytes[] datas)',
];

const bySelector = new Map();
for (const text of SIGNATURES) {
  const parsed = parseSignature(text);
  const sel = selectorOf(parsed.canonical);
  if (!bySelector.has(sel)) bySelector.set(sel, []);
  bySelector.get(sel).push(parsed);
}

module.exports = { SIGNATURES, bySelector };
