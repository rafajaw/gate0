// The panel's Ledger module. gate0 serves it at /ledger-signer.js, and the panel fetches and runs it only when
// an operator picks the Ledger; until then not one line of Ledger's code runs. The panel's CSP allows exactly these
// bytes by their hash. It adds one function and touches nothing else on the page.
import { DEFAULT_ACCOUNT, DEFAULT_SEARCH_DEPTH, signLineWithLedger } from "./device.js";

globalThis.gate0Ledger = Object.freeze({ signLine: signLineWithLedger, defaultAccount: DEFAULT_ACCOUNT, defaultSearchDepth: DEFAULT_SEARCH_DEPTH });
