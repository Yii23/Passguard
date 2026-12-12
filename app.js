import { strength, breachCount, passphrase, digest } from "./core.js";
import words from "./words.js";

const $ = id => document.getElementById(id);

$("password").oninput = () => {
  const { bits, label, tips } = strength($("password").value);
  $("meter").value = Math.min(bits, 100);
  $("strength").textContent = label && `${label} (about ${bits} bits)`;
  $("tips").replaceChildren(...tips.map(t => Object.assign(document.createElement("li"), { textContent: t })));
  $("breach-result").textContent = "";
};
$("show").onchange = () => ($("password").type = $("show").checked ? "text" : "password");

$("breach").onclick = async () => {
  const password = $("password").value;
  if (!password) return;
  $("breach-result").textContent = "Checking...";
  let message;
  try {
    const count = await breachCount(password);
    message = count
      ? `Found ${count.toLocaleString()} times in breaches. Change it everywhere you use it.`
      : "Not found in known breaches. That alone does not make it strong.";
  } catch {
    message = "Could not reach the breach service. Try again later.";
  }
  if (password === $("password").value) $("breach-result").textContent = message;
};

const generate = () => { $("phrase").textContent = passphrase(words); $("copy").textContent = "Copy"; };
$("generate").onclick = generate;
$("copy").onclick = async () => {
  try { await navigator.clipboard.writeText($("phrase").textContent); $("copy").textContent = "Copied"; }
  catch { $("copy").textContent = "Select and copy manually"; }
};
generate();

let job = 0;
async function checkFile() {
  const id = ++job;
  const file = $("file").files[0];
  if (!file) return void ($("hash").textContent = "");
  if (file.size > 500e6) return void ($("hash").textContent = "That file is too large.");
  $("hash").textContent = "Hashing...";
  try {
    const actual = await digest("SHA-256", await file.arrayBuffer());
    if (id !== job) return;
    const expected = $("expected").value.trim().toLowerCase();
    const verdict = !expected ? "" : expected === actual ? "\n✅ Match" : "\n❌ Does not match. Do not open this file.";
    $("hash").textContent = actual + verdict;
  } catch {
    $("hash").textContent = "Could not read that file.";
  }
}
$("file").onchange = checkFile;
$("expected").oninput = checkFile;
