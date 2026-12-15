"use strict";
// The strip's page: everything it shows is set as inert text, with invisible and direction-changing characters made visible.
const invoke = window.__TAURI__.core.invoke;
const POLL_INTERVAL_MS = 2000;
const ARM_DELAY_MS = 900;
const PRESENCE_GAP_MS = 20000;
const SLIDE_MS = 240;
const HIDDEN_CHARACTERS = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F­͏؜ᅟᅠ឴឵᠋-᠏​-‏‪-‮⁠-⁯ㅤ︀-️﻿ﾠ￰-￸\u{1BCA0}-\u{1BCA3}\u{1D173}-\u{1D17A}\u{E0000}-\u{E0FFF}\uD800-\uDFFF]/gu;
const state = { item: null, expanded: false, visible: false, armTimer: null, lastPresenceMs: 0, deciding: false, dialogOpen: false, themeOverride: null, holding: false, handOff: false, count: 0, beepOnDelayedAction: false, announcedDelays: new Set() };
const HOLD_TO_CONFIRM_MS = 800;
const QUICK_CLICKS_MS = 500;
const NOTICE_MS = 2200;
const CONFIRM_MS = 600;
const SLIDE_OUT_MS = 220;
const SLIDE_IN_MS = 260;
const ROLL_MS = 320;
const REDUCED_MOTION = window.matchMedia("(prefers-reduced-motion: reduce)");
const wait = (milliseconds) => new Promise((resolve) => setTimeout(resolve, milliseconds));
const POP_MS = 450;
const SYSTEM_PREFERS_DARK = window.matchMedia("(prefers-color-scheme: dark)");
const COPIED_FEEDBACK_MS = 1600;
const byId = (id) => document.getElementById(id);

function makeVisible(text) { return String(text).replace(HIDDEN_CHARACTERS, (character) => "⟦U+" + character.codePointAt(0).toString(16).toUpperCase().padStart(4, "0") + "⟧"); }
function setText(id, text) { byId(id).textContent = makeVisible(text === undefined || text === null ? "" : text); }
// A copy button says on itself that the copy worked, since the strip's toast can sit outside the dialog's view.
function copyWithFeedback(button, text) {
  const label = button.textContent;
  const show = (feedback, isCopied) => {
    button.textContent = feedback;
    button.classList.toggle("copied", isCopied);
    setTimeout(() => { button.textContent = label; button.classList.remove("copied"); }, COPIED_FEEDBACK_MS);
  };
  navigator.clipboard.writeText(text).then(() => show("Copied ✓", true), () => show("Copy failed: select it by hand", false));
}

// The strip's look: the desktop's light or dark setting at start and whenever it changes; the toggle
// switches it until then, and nothing is stored.
function applyTheme() {
  const isDark = state.themeOverride ? state.themeOverride === "dark" : SYSTEM_PREFERS_DARK.matches;
  document.documentElement.dataset.theme = isDark ? "dark" : "light";
  document.querySelectorAll("[data-theme-toggle]").forEach((button) => {
    button.classList.toggle("is-dark", isDark);
    button.setAttribute("aria-pressed", String(isDark));
    button.title = isDark ? "Switch to the light look" : "Switch to the dark look";
  });
}

function toggleTheme(button) {
  state.themeOverride = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
  applyTheme();
  button.classList.remove("popping");
  void button.offsetWidth;
  button.classList.add("popping");
  setTimeout(() => button.classList.remove("popping"), POP_MS);
}

function createTextElement(tag, className, text) { const element = document.createElement(tag); element.className = className; element.textContent = makeVisible(text); return element; }

// The body's top-level members as exact text, each value cut out without parsing (the same edges gate0 finds), so the
// action shows as sent and its context can be shown apart. Null when the body is not a plain JSON object.
function readTopLevelMembers(text) {
  const isSpace = (character) => character === " " || character === "\t" || character === "\n" || character === "\r";
  const skipSpace = (position) => { while (position < text.length && isSpace(text[position])) position++; return position; };
  const findStringEnd = (start) => { let position = start + 1; while (position < text.length) { if (text[position] === "\\") position += 2; else if (text[position] === "\"") return position + 1; else position++; } return -1; };
  const findValueEnd = (start) => {
    if (text[start] === "\"") return findStringEnd(start);
    if (text[start] === "{" || text[start] === "[") {
      let depth = 0;
      for (let position = start; position < text.length; position++) {
        if (text[position] === "\"") { position = findStringEnd(position) - 1; if (position < 0) return -1; continue; }
        if (text[position] === "{" || text[position] === "[") depth++;
        if (text[position] === "}" || text[position] === "]") { depth--; if (depth === 0) return position + 1; }
      }
      return -1;
    }
    let position = start;
    while (position < text.length && !",}] \t\n\r".includes(text[position])) position++;
    return position;
  };
  let position = skipSpace(0);
  if (text[position] !== "{") return null;
  position = skipSpace(position + 1);
  const members = [];
  while (position < text.length && text[position] !== "}") {
    const keyEnd = findValueEnd(position);
    if (keyEnd < 0 || text[position] !== "\"") return null;
    const key = text.slice(position, keyEnd);
    position = skipSpace(keyEnd);
    if (text[position] !== ":") return null;
    const valueStart = skipSpace(position + 1);
    const valueEnd = findValueEnd(valueStart);
    if (valueEnd <= valueStart) return null;
    members.push({ key: key, value: text.slice(valueStart, valueEnd) });
    position = skipSpace(valueEnd);
    if (text[position] === ",") position = skipSpace(position + 1);
  }
  return members;
}

// Each earlier step of the session in its own box, newest first, so the steps read apart and the nearest comes first.
function renderTrail(steps) {
  const list = byId("trail");
  if (!steps || !steps.length) { list.replaceChildren(createTextElement("div", "text muted", "(the first action of the session)")); return; }
  const boxes = steps.map((step, index) => {
    const box = document.createElement("div");
    box.className = "step";
    const head = document.createElement("div");
    head.className = "step-head";
    const decision = step.decision || "pending";
    head.append(createTextElement("span", "step-number", "#" + (index + 1)), createTextElement("span", "tool", step.tool || "(unnamed tool)"), createTextElement("span", "chip " + decision, decision));
    box.append(head, createTextElement("pre", "block-text", layOutExactJson(String(step.args || ""))));
    return box;
  });
  list.replaceChildren(...boxes.reverse());
}

// A message shows in the bar's middle while the bar is in view, since the window is no taller than the bar; the setup form
// and the signing dialog, which have room, keep the line at the bottom.
function showNotice(message, isWarning, milliseconds) {
  const notice = byId("notice");
  notice.textContent = makeVisible(message);
  notice.title = message;
  notice.className = "notice" + (isWarning ? " warning" : "");
  clearTimeout(showNotice.timer);
  showNotice.timer = setTimeout(() => notice.classList.add("hidden"), milliseconds || NOTICE_MS);
}

function showToast(message) {
  if (!byId("bar").classList.contains("hidden") && !state.dialogOpen) { showNotice(message, true, 6000); return; }
  setText("toast", message);
  byId("toast").classList.remove("hidden");
  clearTimeout(showToast.timer);
  showToast.timer = setTimeout(() => byId("toast").classList.add("hidden"), 6000);
}

// The window fits what it shows: an open panel's whole content, which scrolls only past the screen's height. The details
// and the signing dialog sit below the bar, in the space their CSS leaves for it.
const BAR_SPACE = 66;
const PANEL_FOR_MODE = { expanded: { id: "details", below: BAR_SPACE }, wallet: { id: "wallet", below: BAR_SPACE }, setup: { id: "setup", below: 0 } };

async function place(mode) {
  const panel = PANEL_FOR_MODE[mode];
  const contentHeight = panel ? panel.below + byId(panel.id).scrollHeight : null;
  await invoke("place_strip", { mode: mode, contentHeight: contentHeight });
}

function setArmed(isArmed) { byId("block").disabled = !isArmed; byId("approve").disabled = !isArmed; }

function playOnce(element, className) {
  element.classList.remove(className);
  void element.offsetWidth;
  element.classList.add(className);
  element.addEventListener("animationend", () => element.classList.remove(className), { once: true });
}

// The badge's number rolls to the new count: up when an action arrives, down when one is decided.
function showCount(count) {
  const badge = byId("count");
  const previous = state.count;
  state.count = count;
  if (count === 0) return;
  badge.classList.remove("hidden");
  if (previous === 0 || previous === count || REDUCED_MOTION.matches) { badge.textContent = String(count); return; }
  const roll = document.createElement("span");
  roll.className = "roll " + (count > previous ? "up" : "down");
  roll.append(createTextElement("span", "roll-old", String(previous)), createTextElement("span", "roll-new", String(count)));
  badge.replaceChildren(roll);
  setTimeout(() => { if (state.count === count) badge.textContent = String(count); }, ROLL_MS);
  if (count > previous) playOnce(badge, "bump");
}

function setButtonLabel(button, label) { button.firstChild.nodeValue = label; }
function setHoldProgress(button, progress) { button.querySelector(".hold").style.setProperty("--progress", (progress * 100) + "%"); }
function drainHold(button) {
  button.classList.add("draining");
  setHoldProgress(button, 0);
  setTimeout(() => button.classList.remove("draining"), 240);
}

function resetDecideButtons() {
  byId("bar").classList.remove("deciding");
  for (const verdict of ["block", "approve"]) {
    const button = byId(verdict);
    button.classList.remove("sending", "confirmed");
    setButtonLabel(button, verdict === "approve" ? "APPROVE" : "BLOCK");
    setHoldProgress(button, 0);
  }
}

// A new item arrives disarmed; the buttons arm only after a short delay, so a click already on its way cannot decide it.
// With no generated description, the bar shows the call's own arguments as their exact text on one line, so a person sees
// what would run without opening the details.
function describeArgumentsInOneLine(bodyText) {
  const members = readTopLevelMembers(bodyText);
  const args = members ? members.find((member) => member.key === "\"args\"") : null;
  if (!args) return "";
  const argumentMembers = readTopLevelMembers(args.value);
  const exact = argumentMembers ? argumentMembers.map((member) => member.key + ": " + member.value).join(", ") : args.value;
  // A raw tab or line break is only ever JSON's own spacing, never inside a string, so it folds into one space.
  return exact.replace(/[\t\r\n]+\s*/g, " ");
}

function fillItem(item) {
  const riskLevel = item.scores && item.scores.risk_level ? item.scores.risk_level : "";
  byId("shell").classList.toggle("high", riskLevel === "high");
  byId("shell").classList.toggle("medium", riskLevel === "medium");
  byId("risk-level").className = "chip " + riskLevel;
  setText("risk-level", riskLevel ? riskLevel + " risk" : "waiting");
  // The actor comes from the executor key gate0 verified, never from the action's text, so a practice actor and a real one
  // read apart on every card.
  setText("actor", item.actor || "(no actor)");
  setText("tool", item.tool || "(unnamed tool)");
  const bodyText = String(item.body || "");
  setText("summary", item.summary || describeArgumentsInOneLine(bodyText) || "no description yet");
  setText("full-summary", item.summary || "no description yet");
  renderTrail(item.session_trail);
  const members = readTopLevelMembers(bodyText);
  const context = members ? members.find((member) => member.key === "\"context\"") : null;
  const shown = members ? "{" + members.filter((member) => member !== context).map((member) => member.key + ":" + member.value).join(",") + "}" : bodyText;
  setText("body", layOutExactJson(shown));
  let contextText = context ? context.value : "";
  try { const parsed = JSON.parse(contextText); if (typeof parsed === "string") contextText = parsed; } catch (error) { /* Shown as sent. */ }
  setText("context", contextText);
  byId("context-section").classList.toggle("hidden", !context);
  setArmed(false);
  clearTimeout(state.armTimer);
  state.armTimer = setTimeout(() => setArmed(true), ARM_DELAY_MS);
}

function updateCountdown() {
  if (!state.item || !state.item.review_deadline_ms) { setText("countdown", ""); return; }
  const remaining = Math.max(0, Math.round((state.item.review_deadline_ms - Date.now()) / 1000));
  setText("countdown", Math.floor(remaining / 60) + ":" + String(remaining % 60).padStart(2, "0"));
}

// Two short beeps when an action is delayed, if the policy asks for it (beep_on_delayed_action). A webview may keep
// sound off until the operator has clicked the strip once.
function playAlertSound() {
  try {
    const audio = new (window.AudioContext || window.webkitAudioContext)();
    [0, 0.22].forEach((offset) => {
      const oscillator = audio.createOscillator();
      const gain = audio.createGain();
      oscillator.frequency.value = 880;
      gain.gain.setValueAtTime(0.0001, audio.currentTime + offset);
      gain.gain.exponentialRampToValueAtTime(0.25, audio.currentTime + offset + 0.02);
      gain.gain.exponentialRampToValueAtTime(0.0001, audio.currentTime + offset + 0.18);
      oscillator.connect(gain).connect(audio.destination);
      oscillator.start(audio.currentTime + offset);
      oscillator.stop(audio.currentTime + offset + 0.2);
    });
  } catch (error) { /* no sound device: the pulse still shows */ }
}

// A delayed action is announced once: a beep when the policy asks for it, and a note with the time it runs. Blocking it is done
// in the panel's samples lane.
function announceDelayedActions(delayed) {
  for (const action of delayed) {
    if (state.announcedDelays.has(action.action_id)) continue;
    state.announcedDelays.add(action.action_id);
    if (state.beepOnDelayedAction) playAlertSound();
    const runsAt = action.delayed_until_ms ? new Date(action.delayed_until_ms).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }) : "soon";
    showToast("Delayed, medium risk: " + (action.tool || "an action") + " can run at " + runsAt + " unless someone blocks it in the panel.");
  }
}

async function render(items) {
  if (items.length === 0) {
    if (state.visible) {
      byId("shell").classList.remove("settled");
      byId("shell").classList.remove("shown");
      state.visible = false;
      state.item = null;
      state.count = 0;
      setTimeout(() => { if (!state.visible) { place("hidden"); resetDecideButtons(); byId("count").classList.add("hidden"); } }, SLIDE_MS);
    }
    return;
  }
  const item = items[0];
  const isNewItem = !state.item || state.item.action_id !== item.action_id;
  if (isNewItem) fillItem(item);
  // A new action pulses in a color nothing else uses until the operator's pointer reaches the strip; one that slides in
  // after a decision does not, since the pointer is already there.
  if (isNewItem && !state.handOff) byId("shell").classList.add("alerting");
  else if (!isNewItem && item.summary && item.summary !== state.item.summary) { setText("summary", item.summary); setText("full-summary", item.summary); }
  state.item = item;
  showCount(items.length);
  updateCountdown();
  if (!state.visible) {
    state.visible = true;
    await place(state.expanded ? "expanded" : "collapsed");
    requestAnimationFrame(() => byId("shell").classList.add("shown"));
    setTimeout(() => { if (state.visible) byId("shell").classList.add("settled"); }, SLIDE_MS);
  } else if (isNewItem && state.expanded && !state.dialogOpen) {
    await place("expanded");
  }
}

async function poll() {
  if (state.deciding || state.holding || state.handOff) return;
  try {
    const answer = await invoke("poll_queue");
    state.beepOnDelayedAction = answer.beep_on_delayed_action === true;
    announceDelayedActions(answer.delayed || []);
    render(answer.items);
  } catch (error) { showToast(String(error)); }
}

const FIDO_KEY_TYPE = "sk-ssh-ed25519@openssh.com";
const OUTSIDE_DEVICES = {
  "bip322": { name: "wallet", instructions: "Sign exactly this text as a message in your Bitcoin wallet (BIP-322), with the address the policy file names. Check it on the wallet's screen first, then paste the signature.", send: "Send the signature", needsProof: true },
  "eip191": { name: "wallet", instructions: "Sign exactly this text as a personal message in your Ethereum wallet (personal_sign, EIP-191), with the address the policy file names. Check it on the wallet's screen first, then paste the 0x… signature.", send: "Send the signature", needsProof: true },
  [FIDO_KEY_TYPE]: { name: "security key", instructions: "Sign asks your security key (~/.ssh/id_ed25519_sk, or GATE0_STRIP_SECURITY_KEY) to sign exactly this text. Touch the key when it blinks; nothing to type.", send: "Sign with the security key", needsProof: false },
};

// The full arguments, a field per line: line breaks and indentation are added to the exact text, which is never parsed,
// so every number, escape and repeated key stays as sent.
function layOutExactJson(text) {
  let laidOut = "";
  let depth = 0;
  let isInsideString = false;
  const indent = () => "\n" + "  ".repeat(depth);
  for (let index = 0; index < text.length; index++) {
    const character = text[index];
    if (isInsideString) {
      laidOut += character;
      if (character === "\\") { laidOut += text[index + 1] || ""; index++; }
      else if (character === "\"") isInsideString = false;
      continue;
    }
    const next = text.slice(index + 1).trimStart()[0];
    if (character === "\"") { isInsideString = true; laidOut += character; }
    else if ((character === "{" && next === "}") || (character === "[" && next === "]")) { laidOut += character + next; index = text.indexOf(next, index + 1); }
    else if (character === "{" || character === "[") { depth++; laidOut += character + indent(); }
    else if (character === "}" || character === "]") { depth = Math.max(0, depth - 1); laidOut += indent() + character; }
    else if (character === ",") laidOut += "," + indent();
    else if (character === ":") laidOut += ": ";
    else if (character.trim()) laidOut += character;
  }
  return laidOut;
}

// *SECURITY*  -  What the approval does, from the terms the strip's own Rust side rebuilt from the action: the
// account, the actor, the tool from the body, the arguments as sent and the call's deadline in local time. A cut line adds
// the full arguments, a field per line, the check that this body is the action's, and the exact body to hash elsewhere.
function renderApprovalSummary(prepared) {
  const rows = [];
  const addRow = (label, value, className) => {
    const name = document.createElement("span");
    name.textContent = label;
    const shown = document.createElement("b");
    shown.textContent = makeVisible(value);
    if (className) shown.className = className;
    rows.push(name, shown);
    return shown;
  };
  addRow("Account", prepared.account);
  addRow("Actor", prepared.actor);
  addRow("Decision", "APPROVE this action, once", "allow-text");
  addRow("Tool", prepared.tool);
  if (!prepared.is_cut) addRow("Arguments", prepared.arguments);
  const validUntil = addRow("Valid until", "");
  addRow("Signing key", prepared.key_label);
  byId("wallet-summary").replaceChildren(...rows);
  const showValidUntil = () => {
    const left = prepared.deadline - Math.floor(Date.now() / 1000);
    const countdown = left > 0 ? "in " + (left >= 60 ? Math.floor(left / 60) + " min " : "") + (left % 60) + " s" : "passed";
    validUntil.textContent = new Date(prepared.deadline * 1000).toLocaleTimeString() + " your time (" + countdown + ")";
  };
  showValidUntil();
  const isCopyable = !/[\u0000-\u001f\u007f]/.test(prepared.body);
  byId("wallet-cut").classList.toggle("hidden", !prepared.is_cut);
  if (prepared.is_cut) {
    setText("wallet-arguments", layOutExactJson(prepared.arguments));
    setText("wallet-check", "0x" + String(prepared.sha256 || "") + (prepared.is_exact_body ? " ✓" : " ✗ does not match the body shown"));
    byId("wallet-check").className = "hash " + (prepared.is_exact_body ? "allow-text" : "block-text");
    setText("wallet-copy-body", "Copy the exact body (" + prepared.body_bytes + " bytes)");
    byId("wallet-copy-body").disabled = !isCopyable;
    byId("wallet-copy-body").onclick = () => copyWithFeedback(byId("wallet-copy-body"), prepared.body);
  }
  return { isSafe: prepared.is_exact_body && isCopyable, refresh: showValidUntil };
}

// A wallet signs outside the strip: the strip shows the exact text, the operator signs it on the wallet and
// pastes the proof. A security key signs through the strip itself after the operator reads the same text.
// Polling is paused meanwhile, so the action on screen cannot change under the operator.
function askForOutsideApproval(keyType, title, message, prepared) {
  const device = OUTSIDE_DEVICES[keyType];
  const summary = prepared ? renderApprovalSummary(prepared) : null;
  if (!prepared) { byId("wallet-summary").replaceChildren(); byId("wallet-cut").classList.add("hidden"); }
  byId("wallet-send").disabled = summary ? !summary.isSafe : false;
  return new Promise((resolve, reject) => {
    setText("wallet-title", title);
    setText("wallet-instructions", device.instructions);
    setText("wallet-send", device.send);
    byId("wallet-message").value = message;
    byId("wallet-proof").value = "";
    byId("wallet-proof").classList.toggle("hidden", !device.needsProof);
    // The dialog takes the whole window: the details close while it is open, the details toggle waits, and it scrolls from
    // its top.
    state.dialogOpen = true;
    byId("details").classList.add("hidden");
    byId("wallet").classList.remove("hidden");
    byId("wallet").scrollTop = 0;
    const showRemaining = () => {
      if (summary) summary.refresh();
      if (!prepared) { setText("wallet-remaining", "Sign before the pending token expires (24 hours after the owner created it, unless they chose otherwise)."); return; }
      const left = prepared.deadline - Math.floor(Date.now() / 1000);
      setText("wallet-remaining", left > 0 ? left + " s left to sign and send" : "expired: the actor must send the call again");
    };
    showRemaining();
    const timer = setInterval(showRemaining, 500);
    const finish = (signature, error) => {
      clearInterval(timer);
      byId("wallet").classList.add("hidden");
      state.dialogOpen = false;
      byId("details").classList.toggle("hidden", !state.expanded);
      byId("wallet-send").onclick = null;
      byId("wallet-cancel").onclick = null;
      if (error) reject(error); else resolve(signature);
    };
    byId("wallet-copy").onclick = () => { byId("wallet-message").select(); copyWithFeedback(byId("wallet-copy"), message); };
    byId("wallet-send").onclick = () => {
      if (!device.needsProof) { finish("", null); return; }
      const signature = byId("wallet-proof").value.trim();
      if (!signature) { showToast("Paste the wallet's signature first."); return; }
      finish(signature, null);
    };
    byId("wallet-cancel").onclick = () => finish(null, new Error("Signing cancelled."));
    place("wallet").then(() => (device.needsProof ? byId("wallet-proof") : byId("wallet-send")).focus());
  });
}

// Decides the action the hold began on; a different action on screen by then, or one already being decided, sends nothing.
async function decide(verdict, actionId) {
  const button = byId(verdict);
  if (!state.item || state.item.action_id !== actionId || button.disabled || state.deciding) { drainHold(button); return; }
  state.deciding = true;
  const item = state.item;
  let usedOutsideDevice = false;
  let isDecided = false;
  byId("bar").classList.add("deciding");
  button.classList.add("sending");
  setButtonLabel(button, "SENDING…");
  try {
    let walletApproval = null;
    if (verdict === "approve") {
      // The strip compares gate0's current body with the one shown here, and signs only the terms it froze.
      const prepared = await invoke("prepare_approval", { actionId: item.action_id, shownBody: String(item.body || "") });
      if (OUTSIDE_DEVICES[prepared.signer]) {
        usedOutsideDevice = true;
        const device = OUTSIDE_DEVICES[prepared.signer];
        const signature = await askForOutsideApproval(prepared.signer, "Approve " + prepared.tool + " with your " + device.name, prepared.line, prepared);
        if (device.needsProof) walletApproval = { signature: signature };
        else showToast("Touch your security key when it blinks.");
      }
    }
    const answer = await invoke("decide", { actionId: item.action_id, verdict: verdict, walletApproval: walletApproval });
    if (answer.decoy) showToast(answer.decoy.message);
    isDecided = true;
  } catch (error) {
    resetDecideButtons();
    drainHold(button);
    playOnce(button, "refused");
    showToast(String(error));
  }
  if (usedOutsideDevice && state.visible) await place(state.expanded ? "expanded" : "collapsed");
  if (isDecided) await handOff(button, verdict);
  state.deciding = false;
  poll();
}

// The hand-off: the outcome on the button for CONFIRM_MS; then the next action slides in from the right while
// the count rolls down, or the strip leaves when none waits. The next action's buttons arm only after the slide.
async function handOff(button, verdict) {
  state.handOff = true;
  try {
    button.classList.remove("sending");
    button.classList.add("confirmed");
    setButtonLabel(button, verdict === "approve" ? "✓ APPROVED" : "✕ BLOCKED");
    await wait(REDUCED_MOTION.matches ? 300 : CONFIRM_MS);
    let items = [];
    try { items = (await invoke("poll_queue")).items.filter((candidate) => candidate.action_id !== state.item.action_id); } catch (error) { items = []; }
    state.item = null;
    if (items.length === 0) { render([]); return; }
    const stage = byId("stage");
    if (!REDUCED_MOTION.matches) {
      stage.classList.add("leaving");
      await wait(SLIDE_OUT_MS);
      stage.classList.remove("leaving");
      stage.classList.add("entering");
    }
    resetDecideButtons();
    render(items);
    if (!REDUCED_MOTION.matches) {
      void stage.offsetWidth;
      stage.classList.add("arriving");
      stage.classList.remove("entering");
      await wait(SLIDE_IN_MS);
      stage.classList.remove("arriving");
    }
    setArmed(false);
    clearTimeout(state.armTimer);
    state.armTimer = setTimeout(() => setArmed(true), ARM_DELAY_MS);
  } finally { state.handOff = false; }
}

// *SECURITY*  -  A decision needs the button held until it is full: a click, a double-click or a press that slides off the
// button sends nothing. The pointer is not captured, so leaving the button ends the hold.
function attachHoldToDecide(button, verdict) {
  let hold = null;
  let lastShortPress = 0;
  const stop = () => {
    if (!hold) return false;
    cancelAnimationFrame(hold.frame);
    hold = null;
    state.holding = false;
    drainHold(button);
    return true;
  };
  button.addEventListener("pointerdown", (event) => {
    if (event.button !== 0 || hold || button.disabled || state.deciding || state.handOff || !state.item) return;
    event.preventDefault();
    if (button.hasPointerCapture(event.pointerId)) button.releasePointerCapture(event.pointerId);
    const actionId = state.item.action_id;
    const started = performance.now();
    state.holding = true;
    const animate = () => {
      const progress = Math.min(1, (performance.now() - started) / HOLD_TO_CONFIRM_MS);
      setHoldProgress(button, progress);
      if (progress >= 1) { hold = null; state.holding = false; decide(verdict, actionId); return; }
      hold.frame = requestAnimationFrame(animate);
    };
    hold = { pointerId: event.pointerId, frame: requestAnimationFrame(animate) };
  });
  button.addEventListener("pointerup", (event) => {
    if (!hold || event.pointerId !== hold.pointerId || !stop()) return;
    const now = performance.now();
    const isQuickSecond = now - lastShortPress < QUICK_CLICKS_MS;
    lastShortPress = now;
    if (isQuickSecond) { showNotice("You must hold the click or tap to confirm.", true); playOnce(button, "refused"); }
    else showNotice("Hold " + (verdict === "approve" ? "APPROVE" : "BLOCK") + " to " + verdict + ".", false);
  });
  const end = (event) => { if (hold && event.pointerId === hold.pointerId) stop(); };
  button.addEventListener("pointerleave", end);
  button.addEventListener("pointercancel", end);
  button.addEventListener("pointermove", (event) => {
    if (!hold || event.pointerId !== hold.pointerId) return;
    const rect = button.getBoundingClientRect();
    if (event.clientX < rect.left || event.clientX > rect.right || event.clientY < rect.top || event.clientY > rect.bottom) stop();
  });
  button.addEventListener("contextmenu", (event) => event.preventDefault());
}

async function toggleDetails() {
  if (state.dialogOpen) return;
  state.expanded = !state.expanded;
  byId("details").classList.toggle("hidden", !state.expanded);
  setText("toggle-hint", state.expanded ? "▴ hide details" : "▾ details");
  if (state.visible) await place(state.expanded ? "expanded" : "collapsed");
}

// Hovering is the operator's "I am here": it marks them online for routing, at most every PRESENCE_GAP_MS.
function signalPresence() {
  byId("shell").classList.remove("alerting");
  const now = Date.now();
  if (now - state.lastPresenceMs < PRESENCE_GAP_MS) return;
  state.lastPresenceMs = now;
  invoke("mark_present").catch(() => {});
}

async function showSetup() {
  // The key this device claims with: its id, to match in the owner's list of pending keys, and its full public value, the
  // line the owner adds to the signed policy file.
  invoke("read_status").then((status) => {
    setText("device-kid", status.device_kid);
    byId("copy-device-key").onclick = () => navigator.clipboard.writeText(status.device_key).then(() => showToast("Copied this device's public key."), (error) => showToast(String(error)));
  }).catch((error) => showToast(String(error)));
  byId("setup").classList.remove("hidden");
  byId("bar").classList.add("hidden");
  await place("setup");
  byId("shell").classList.add("shown");
  byId("url").focus();
}

// A wallet or a security key claims its slot before the strip connects, so a failed claim leaves the setup form open. The
// security key signs through ssh-keygen while the operator touches it; a wallet's proof is pasted.
async function claimOutsideKey(claimKind, gate0Url, pendingToken) {
  if (claimKind === "security-key") {
    showToast("Touch your security key when it blinks.");
    await invoke("claim_security_key", { gate0Url: gate0Url, pendingToken: pendingToken });
    return;
  }
  const keyType = claimKind === "ethereum-wallet" ? "eip191" : "bip322";
  const address = byId("wallet-address").value.trim();
  if (!address) throw new Error(keyType === "eip191" ? "Type the wallet's Ethereum address (0x…); gate0 stores only its hash." : "Type the wallet's Bitcoin address; gate0 stores only its hash.");
  const composed = await invoke("compose_wallet_claim", { gate0Url: gate0Url, pendingToken: pendingToken, keyType: keyType });
  try {
    const signature = await askForOutsideApproval(keyType, "Claim the slot with your wallet", composed.message, null);
    await invoke("claim_wallet_key", { gate0Url: gate0Url, pendingToken: pendingToken, keyType: keyType, address: address, signature: signature });
  } finally { await place("setup"); }
}

async function saveSetup() {
  setText("setup-error", "");
  const pendingToken = byId("pending-token").value.trim();
  const claimKind = byId("claim-kind").value;
  try {
    const claimsOutsideKey = pendingToken && claimKind !== "device";
    if (claimsOutsideKey) await claimOutsideKey(claimKind, byId("url").value, pendingToken);
    await invoke("configure", { gate0Url: byId("url").value, token: byId("token").value, pendingToken: claimsOutsideKey ? "" : pendingToken });
    byId("token").value = "";
    byId("pending-token").value = "";
    byId("wallet-address").value = "";
    byId("setup").classList.add("hidden");
    byId("bar").classList.remove("hidden");
    byId("shell").classList.remove("shown");
    await place("hidden");
    startPolling();
  } catch (error) { setText("setup-error", String(error)); }
}

function startPolling() {
  poll();
  setInterval(poll, POLL_INTERVAL_MS);
  setInterval(updateCountdown, 1000);
}

attachHoldToDecide(byId("block"), "block");
attachHoldToDecide(byId("approve"), "approve");
byId("middle").addEventListener("click", toggleDetails);
byId("shell").addEventListener("mouseenter", signalPresence);
byId("shell").addEventListener("mousemove", signalPresence);
byId("save").addEventListener("click", saveSetup);
byId("claim-kind").addEventListener("change", () => {
  const claimKind = byId("claim-kind").value;
  byId("wallet-address").classList.toggle("hidden", claimKind !== "wallet" && claimKind !== "ethereum-wallet");
  byId("wallet-address").placeholder = claimKind === "ethereum-wallet" ? "wallet address 0x…" : "wallet address bc1…";
});
byId("token").addEventListener("keydown", (event) => { if (event.key === "Enter") saveSetup(); });

document.querySelectorAll("[data-theme-toggle]").forEach((button) => button.addEventListener("click", () => toggleTheme(button)));
SYSTEM_PREFERS_DARK.addEventListener("change", () => { state.themeOverride = null; applyTheme(); });
applyTheme();

invoke("read_status").then((status) => { if (status.configured) startPolling(); else showSetup(); }).catch((error) => showToast(String(error)));
