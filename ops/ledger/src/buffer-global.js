// The Ledger client and its transport call Node's global Buffer; browsers have none, so the bundle injects this first.
import { Buffer } from "buffer";

globalThis.Buffer = Buffer;
