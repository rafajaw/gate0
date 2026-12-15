// The Ledger device flow, shared by the one-page signer and the panel's on-demand module. It asks the
// Ledger Bitcoin app (2.6.0 or newer) to sign the exact line as a BIP-322 generic signed message and returns the "smp"
// proof gate0 verifies. It holds no key: it talks to the device over WebHID and checks the device's signature itself.
import TransportWebHID from "@ledgerhq/hw-transport-webhid";
import { AppClient, DefaultWalletPolicy } from "@ledgerhq/ledger-bitcoin";
import * as bitcoin from "bitcoinjs-lib";
import { COMPRESSED_PUBLIC_KEY_BYTES, EXTENDED_KEY_PUBLIC_KEY_OFFSET, HARDENED, MAXIMUM_SHOWN_MESSAGE_BYTES, SIMPLE_PROOF_PREFIX, buildMessagePsbt, buildToSign, buildToSpend, decodeBase58Check, decodeHex, encodeBase64, encodeWitness, isSameBytes, verifyDeviceSignature } from "./bip322.js";

export const DEFAULT_ACCOUNT = 0;
export const DEFAULT_SEARCH_DEPTH = 50;

// The line is signed byte for byte. A message the device cannot show as text is reported before anything is signed.
export function encodeLineForDevice(line, report) {
  if (line.length === 0) throw new Error("There is no line to sign.");
  const bytes = new TextEncoder().encode(line);
  const isPrintableAscii = Array.from(bytes).every((byte) => byte >= 0x20 && byte <= 0x7e);
  if (isPrintableAscii === false || bytes.length > MAXIMUM_SHOWN_MESSAGE_BYTES) report("The Ledger will show this message's hash, not its text: check it before signing.", "warn");
  return bytes;
}

async function findAddressPath(app, policy, address, depth) {
  for (let index = 0; index < depth; index += 1) {
    for (const change of [0, 1]) {
      if (await app.getWalletAddress(policy, null, change, index, false) === address) return { change, index };
    }
  }
  return null;
}

// Returns the proof for `line` signed by `address`, or throws with what to do. `report(text, kind)` shows each step.
export async function signLineWithLedger({ line, address, account = DEFAULT_ACCOUNT, depth = DEFAULT_SEARCH_DEPTH, report }) {
  const messageBytes = encodeLineForDevice(line, report);
  const normalizedAddress = address.trim().toLowerCase();
  if (normalizedAddress.startsWith("bc1q") === false) throw new Error("The Ledger signs for a native SegWit address (bc1q…), as the policy file names it.");
  const scriptPubKey = bitcoin.address.toOutputScript(normalizedAddress, bitcoin.networks.bitcoin);
  if (Number.isInteger(account) === false || account < 0) throw new Error(`The account must be a whole number from 0, not ${account}.`);
  if (Number.isInteger(depth) === false || depth < 1 || depth > 1000) throw new Error(`The search depth must be from 1 to 1000, not ${depth}.`);
  if (navigator.hid === undefined) throw new Error("This browser has no WebHID. Use Chrome, Chromium, Edge or Brave.");

  report("Choose the Ledger in the browser's list. Ledger Live must be closed, and the Bitcoin app open on the device.");
  const transport = await TransportWebHID.create();
  try {
    const app = new AppClient(transport);
    const fingerprintHex = await app.getMasterFingerprint();
    const accountPath = `m/84'/0'/${account}'`;
    const accountXpub = await app.getExtendedPubkey(accountPath);
    const policy = new DefaultWalletPolicy("wpkh(@0/**)", `[${fingerprintHex}/84'/0'/${account}']${accountXpub}`);
    report(`Connected: master fingerprint ${fingerprintHex}, account ${accountPath}. Looking for ${normalizedAddress} among the first ${depth} receive and change addresses…`);

    const found = await findAddressPath(app, policy, normalizedAddress, depth);
    if (found === null) throw new Error(`${normalizedAddress} is not among the first ${depth} receive or change addresses of account ${account} on this device: check the account number or raise the search depth.`);
    const keyPath = `${accountPath}/${found.change}/${found.index}`;
    report(`Found the address at ${keyPath}.`);

    const publicKey = decodeBase58Check(await app.getExtendedPubkey(keyPath)).slice(EXTENDED_KEY_PUBLIC_KEY_OFFSET, EXTENDED_KEY_PUBLIC_KEY_OFFSET + COMPRESSED_PUBLIC_KEY_BYTES);
    const toSpend = buildToSpend(scriptPubKey, messageBytes);
    const toSign = buildToSign(toSpend);
    const path = [84 + HARDENED, HARDENED, account + HARDENED, found.change, found.index];
    const psbt = buildMessagePsbt(messageBytes, scriptPubKey, toSpend, publicKey, decodeHex(fingerprintHex), path);

    report("Now check the Ledger's screen: it must show a message signature for this account, this address, and exactly the line shown here. Approve only if all three match.", "act");
    const signatures = await app.signPsbt(psbt, policy, null);
    const partial = signatures.find(([inputIndex]) => inputIndex === 0)?.[1];
    if (partial === undefined) throw new Error("The device returned no signature for the message.");
    if (isSameBytes(Uint8Array.from(partial.pubkey), publicKey) === false) throw new Error("The device signed with another key than the address's.");
    const signature = Uint8Array.from(partial.signature);
    if (verifyDeviceSignature(toSign, scriptPubKey, publicKey, signature) === false) throw new Error("The device's signature does not verify for this line and address: do not use it.");

    report("Signed, and the signature verifies here for this line and address.", "done");
    return SIMPLE_PROOF_PREFIX + encodeBase64(encodeWitness([signature, publicKey]));
  } finally {
    await transport.close();
  }
}
