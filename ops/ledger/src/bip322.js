// The pure BIP-322 half of the Ledger signer: message hash, to_spend and to_sign, the PSBT the Ledger Bitcoin
// app (2.6.0 or newer) signs as a message, the "smp" proof and the check of the device's signature. The browser page and
// the node test both import it, so the test covers exactly the code the page runs.
import { PsbtV2 } from "@ledgerhq/ledger-bitcoin";
import * as bitcoin from "bitcoinjs-lib";
import * as ecc from "@bitcoinerlab/secp256k1";

export const PSBT_GLOBAL_GENERIC_SIGNED_MESSAGE = 0x09;
const BIP322_MESSAGE_TAG = "BIP0322-signed-message";
export const SIMPLE_PROOF_PREFIX = "smp";
export const SIGHASH_ALL = 0x01;
const OP_RETURN = 0x6a;
export const HARDENED = 0x80000000;
export const MAXIMUM_SHOWN_MESSAGE_BYTES = 640;
export const EXTENDED_KEY_PUBLIC_KEY_OFFSET = 45;
export const COMPRESSED_PUBLIC_KEY_BYTES = 33;
const BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const BASE58_CHECKSUM_BYTES = 4;

export function concatBytes(...parts) {
  const joined = new Uint8Array(parts.reduce((total, part) => total + part.length, 0));
  let offset = 0;
  for (const part of parts) { joined.set(part, offset); offset += part.length; }
  return joined;
}

export function encodeCompactSize(value) {
  if (value < 0xfd) return Uint8Array.of(value);
  if (value <= 0xffff) return Uint8Array.of(0xfd, value & 0xff, value >> 8);
  throw new Error("a witness item is too large");
}

// BIP-322 "simple": the witness stack, consensus encoded as a vector of byte vectors.
export function encodeWitness(items) {
  return concatBytes(encodeCompactSize(items.length), ...items.flatMap((item) => [encodeCompactSize(item.length), item]));
}

export function encodeBase64(bytes) { return btoa(Array.from(bytes, (byte) => String.fromCharCode(byte)).join("")); }
export function decodeHex(text) { return Uint8Array.from(text.match(/../g), (pair) => parseInt(pair, 16)); }
export function isSameBytes(first, second) { return first.length === second.length && first.every((byte, index) => byte === second[index]); }

export function computeTaggedHash(tag, data) {
  const tagHash = bitcoin.crypto.sha256(new TextEncoder().encode(tag));
  return bitcoin.crypto.sha256(concatBytes(tagHash, tagHash, data));
}

// The device returns extended public keys in base58check; the checksum is the first four bytes of the payload's hash256.
export function decodeBase58Check(text) {
  let value = 0n;
  for (const character of text) {
    const digit = BASE58_ALPHABET.indexOf(character);
    if (digit < 0) throw new Error("the device returned a key that is not base58");
    value = value * 58n + BigInt(digit);
  }
  const bytes = [];
  for (; value > 0n; value >>= 8n) bytes.unshift(Number(value & 0xffn));
  const leadingZeros = text.length - text.replace(/^1+/, "").length;
  const decoded = concatBytes(new Uint8Array(leadingZeros), Uint8Array.from(bytes));
  const payload = decoded.slice(0, decoded.length - BASE58_CHECKSUM_BYTES);
  const checksum = bitcoin.crypto.hash256(payload).slice(0, BASE58_CHECKSUM_BYTES);
  if (isSameBytes(checksum, decoded.slice(decoded.length - BASE58_CHECKSUM_BYTES)) === false) throw new Error("the device returned a key with a bad checksum");
  return payload;
}

// BIP-322: to_spend commits to the message and to the address's script; to_sign spends it to a single empty OP_RETURN.
export function buildToSpend(scriptPubKey, messageBytes) {
  const transaction = new bitcoin.Transaction();
  transaction.version = 0;
  transaction.locktime = 0;
  transaction.addInput(new Uint8Array(32), 0xffffffff, 0, concatBytes(Uint8Array.of(0x00, 0x20), computeTaggedHash(BIP322_MESSAGE_TAG, messageBytes)));
  transaction.addOutput(scriptPubKey, 0n);
  return transaction;
}

export function buildToSign(toSpend) {
  const transaction = new bitcoin.Transaction();
  transaction.version = 0;
  transaction.locktime = 0;
  transaction.addInput(toSpend.getHash(), 0, 0);
  transaction.addOutput(Uint8Array.of(OP_RETURN), 0n);
  return transaction;
}

export function buildMessagePsbt(messageBytes, scriptPubKey, toSpend, publicKey, fingerprint, path) {
  const psbt = new PsbtV2();
  psbt.setGlobalTxVersion(0);
  psbt.setGlobalFallbackLocktime(0);
  psbt.setGlobalInputCount(1);
  psbt.setGlobalOutputCount(1);
  psbt.setGlobalPsbtVersion(2);
  psbt.setGlobal(PSBT_GLOBAL_GENERIC_SIGNED_MESSAGE, Buffer.from(messageBytes));
  psbt.setInputPreviousTxId(0, Buffer.from(toSpend.getHash()));
  psbt.setInputOutputIndex(0, 0);
  psbt.setInputSequence(0, 0);
  psbt.setInputWitnessUtxo(0, 0, Buffer.from(scriptPubKey));
  psbt.setInputNonWitnessUtxo(0, Buffer.from(toSpend.toBuffer()));
  psbt.setInputSighashType(0, SIGHASH_ALL);
  psbt.setInputBip32Derivation(0, Buffer.from(publicKey), Buffer.from(fingerprint), path);
  psbt.setOutputAmount(0, 0);
  psbt.setOutputScript(0, Buffer.from([OP_RETURN]));
  return psbt;
}

// *SECURITY*  -  The proof leaves this page only after the device's signature verifies here, over the BIP-143 hash of
// to_sign for this exact line and this address's key, so a wrong or swapped signature is never handed to gate0.
export function verifyDeviceSignature(toSign, scriptPubKey, publicKey, signature) {
  const decoded = bitcoin.script.signature.decode(signature);
  const scriptCode = bitcoin.payments.p2pkh({ hash: scriptPubKey.slice(2) }).output;
  const sighash = toSign.hashForWitnessV0(0, scriptCode, 0n, decoded.hashType);
  return decoded.hashType === SIGHASH_ALL && ecc.verify(sighash, publicKey, decoded.signature);
}

