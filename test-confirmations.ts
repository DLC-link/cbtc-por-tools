import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { AddressInfo } from 'node:net';
import BIP32Factory from 'bip32';
import * as bitcoin from 'bitcoinjs-lib';
import * as ecc from 'tiny-secp256k1';
import {
  calculateTaprootAddress,
  classifyUtxo,
  MIN_CONFIRMATIONS,
  ReserveVerificationError,
  verifyAndCalculateReserve,
} from './calculate-bitcoin-addresses';

// Offline checks of the confirmation-depth rule. Run with: npm test
const TIP = 1000;
// `height` is unknown so that tests can pass the malformed values an API could return.
const utxo = (confirmed: boolean, height?: unknown) => ({
  txid: 'aa'.repeat(32),
  vout: 0,
  value: 1000,
  status: { confirmed, block_height: height as number | undefined },
});

function checkDepthRule() {
  assert.equal(MIN_CONFIRMATIONS, 3);

  // Depth is tip - height + 1, so the boundary is height = tip - 2.
  assert.equal(classifyUtxo(utxo(true, TIP), TIP), 'pending'); // 1 confirmation
  assert.equal(classifyUtxo(utxo(true, TIP - 1), TIP), 'pending'); // 2 confirmations
  assert.equal(classifyUtxo(utxo(true, TIP - 2), TIP), 'confirmed'); // 3 confirmations
  assert.equal(classifyUtxo(utxo(true, TIP - 50), TIP), 'confirmed');

  // Not mined: pending, whatever the height field says.
  assert.equal(classifyUtxo(utxo(false), TIP), 'pending');

  // Mined but no usable block height: depth cannot be verified, never confirmed.
  for (const height of [undefined, null, '900', '', -1, 900.5, NaN, true, []]) {
    assert.equal(classifyUtxo(utxo(true, height), TIP), 'unverified', `height ${JSON.stringify(height)}`);
  }
}

// One deposit account with a correctly derived address, so that a run reaches the
// UTXO lookup whenever the tip height is valid.
const network = bitcoin.networks.regtest;
const node = BIP32Factory(ecc).fromSeed(Buffer.alloc(32, 1), network).neutered();
const id = '00'.repeat(32);
const address = calculateTaprootAddress(id, node.publicKey.slice(1) as Buffer, network);
const addressData = {
  bitcoin_network: 'regtest',
  chains: [{ chain: 'test', xpub: node.toBase58(), addresses: [{ id, address_for_verification: address }] }],
};

/** Run the verifier against a local Esplora that answers the tip lookup with `tip`. */
async function runVerifier(tip: { status: number; body: string }) {
  const requests: string[] = [];
  const server = createServer((req, res) => {
    requests.push(req.url ?? '');
    if (req.url === '/data') {
      res.end(JSON.stringify(addressData));
    } else if (req.url === '/blocks/tip/height') {
      res.writeHead(tip.status).end(tip.body);
    } else if (req.url === `/address/${address}/utxo`) {
      res.end(JSON.stringify([utxo(true, TIP - 2), utxo(true, TIP), utxo(true, null)]));
    } else {
      res.writeHead(404).end();
    }
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;

  const previousEsplora = process.env.ESPLORA_API;
  const originalLog = console.log;
  const lines: string[] = [];
  process.env.ESPLORA_API = base;
  console.log = (...args: unknown[]) => void lines.push(args.join(' '));
  let error: unknown;
  try {
    await verifyAndCalculateReserve(`${base}/data`);
  } catch (e) {
    error = e;
  } finally {
    console.log = originalLog;
    if (previousEsplora === undefined) delete process.env.ESPLORA_API;
    else process.env.ESPLORA_API = previousEsplora;
    server.closeAllConnections();
    server.close();
  }
  return { error, output: lines.join('\n'), utxoLookups: requests.filter((r) => r.startsWith('/address/')).length };
}

async function checkVerifier() {
  // A valid tip reaches the UTXO lookup and counts only the 3-confirmation output.
  const ok = await runVerifier({ status: 200, body: String(TIP) });
  assert.equal(ok.error, undefined);
  assert.equal(ok.utxoLookups, 1);
  assert.match(ok.output, /Total BTC in Reserve \(3\+ conf\): 0\.00001000 BTC/);
  assert.match(ok.output, /Total BTC NOT counted \(depth unverified\): 0\.00001000 BTC/);

  // A failed or malformed tip aborts before any UTXO lookup or reserve total.
  const badTips = [
    { status: 404, body: 'not found' },
    ...['null', '"1000"', '-1', '1000.5', '{}', '[1000]', 'true'].map((body) => ({ status: 200, body })),
  ];
  for (const tip of badTips) {
    const run = await runVerifier(tip);
    const label = `tip ${tip.status} ${tip.body}`;
    assert.ok(run.error instanceof ReserveVerificationError, label);
    assert.match(run.error.message, /block height/, label);
    assert.equal(run.utxoLookups, 0, label);
    assert.doesNotMatch(run.output, /Total BTC/, label);
  }
}

async function main() {
  checkDepthRule();
  await checkVerifier();
  console.log('✅ confirmation-depth checks passed');
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
