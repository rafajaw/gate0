// gate0's one-page BIP-322 signer for a Ledger: the exact line gate0 prints goes in, the "smp" proof gate0
// verifies comes out. The device flow is shared with the panel's on-demand module (src/device.js). No network access.
import { signLineWithLedger } from "./device.js";

const byId = (id) => document.getElementById(id);

function report(text, kind) {
  const line = document.createElement("div");
  line.textContent = text;
  if (kind) line.className = kind;
  byId("log").append(line);
}

// A trailing newline from a copy is removed and reported; nothing else in the line is changed.
function readLine() {
  const raw = byId("message").value;
  const line = raw.replace(/\r?\n+$/, "");
  if (line !== raw) report("A trailing newline was removed from the message; the line itself is unchanged.");
  if (line.length === 0) throw new Error("Paste the exact line gate0 printed (gate0 policy-to-sign, or the panel's approval line).");
  return line;
}

async function signFromPage() {
  byId("log").replaceChildren();
  byId("proof").value = "";
  const proof = await signLineWithLedger({ line: readLine(), address: byId("address").value, account: Number(byId("account").value), depth: Number(byId("depth").value), report });
  byId("proof").value = proof;
  report("Copy the proof below.");
}

byId("sign").addEventListener("click", () => {
  byId("sign").disabled = true;
  signFromPage().catch((error) => report(String(error && error.message ? error.message : error), "error")).finally(() => { byId("sign").disabled = false; });
});
byId("copy").addEventListener("click", () => navigator.clipboard.writeText(byId("proof").value).then(() => report("Proof copied."), () => report("Select the proof and copy it by hand.")));
