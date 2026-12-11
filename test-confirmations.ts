import assert from 'node:assert/strict';
import { classifyUtxo, MIN_CONFIRMATIONS } from './calculate-bitcoin-addresses';

// Offline checks of the confirmation-depth rule. Run with: npm test
const TIP = 1000;
const utxo = (confirmed: boolean, block_height?: number) => ({
  txid: 'aa'.repeat(32),
  vout: 0,
  value: 1000,
  status: { confirmed, block_height },
});

assert.equal(MIN_CONFIRMATIONS, 3);

// Depth is tip - height + 1, so the boundary is height = tip - 2.
assert.equal(classifyUtxo(utxo(true, TIP), TIP), 'pending'); // 1 confirmation
assert.equal(classifyUtxo(utxo(true, TIP - 1), TIP), 'pending'); // 2 confirmations
assert.equal(classifyUtxo(utxo(true, TIP - 2), TIP), 'confirmed'); // 3 confirmations
assert.equal(classifyUtxo(utxo(true, TIP - 50), TIP), 'confirmed');

// Not mined: pending, whatever the height field says.
assert.equal(classifyUtxo(utxo(false), TIP), 'pending');

// Mined but no block height: depth cannot be verified, never confirmed.
assert.equal(classifyUtxo(utxo(true, undefined), TIP), 'unverified');

console.log('✅ confirmation-depth checks passed');
