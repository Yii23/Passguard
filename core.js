// Security logic, kept separate from the page so it can be tested.
const COMMON = ["password", "123456", "123456789", "qwerty", "111111", "abc123", "letmein", "iloveyou", "admin", "welcome", "monkey", "football"];

export function strength(password) {
  if (!password) return { bits: 0, label: "", tips: [] };
  const pool = [[/[a-z]/, 26], [/[A-Z]/, 26], [/[0-9]/, 10], [/[^a-zA-Z0-9]/, 33]]
    .reduce((sum, [re, size]) => sum + (re.test(password) ? size : 0), 0);
  let bits = password.length * Math.log2(pool);
  const tips = [];
  const plain = password.toLowerCase().replace(/@/g, "a").replace(/0/g, "o").replace(/\$/g, "s");
  const lower = password.toLowerCase();
  if (COMMON.some(c => lower.startsWith(c) || plain.startsWith(c))) {
    bits = Math.min(bits, 20);
    tips.push("It is built on a very common password.");
  }
  if (/(.)\1\1/.test(password)) { bits *= 0.75; tips.push("Avoid repeated characters."); }
  if (/012|123|234|345|456|567|678|789|abc|qwe|asd/i.test(password)) { bits *= 0.75; tips.push("Avoid keyboard or number sequences."); }
  if (/(19|20)\d\d/.test(password)) { bits *= 0.85; tips.push("Years are easy to guess."); }
  if (password.length < 12) tips.push("Use at least 12 characters. A passphrase works well.");
  bits = Math.round(bits);
  const label = bits < 36 ? "Weak" : bits < 60 ? "Fair" : bits < 80 ? "Good" : "Strong";
  return { bits, label, tips };
}

export async function digest(algorithm, data) {
  const hash = await crypto.subtle.digest(algorithm, data);
  return [...new Uint8Array(hash)].map(b => b.toString(16).padStart(2, "0")).join("");
}

// k-anonymity: only the first 5 characters of the SHA-1 hash are sent.
export async function breachCount(password, fetcher = fetch) {
  const hash = (await digest("SHA-1", new TextEncoder().encode(password))).toUpperCase();
  const response = await fetcher("https://api.pwnedpasswords.com/range/" + hash.slice(0, 5), { headers: { "Add-Padding": "true" } });
  if (!response.ok) throw new Error("Breach service unavailable");
  const line = (await response.text()).split("\n").find(l => l.startsWith(hash.slice(5) + ":"));
  return line ? Number(line.split(":")[1]) : 0;
}

// Unbiased random integer in [0, max) from the browser's secure generator.
export function randomInt(max) {
  const limit = Math.floor(2 ** 32 / max) * max;
  const box = new Uint32Array(1);
  do crypto.getRandomValues(box); while (box[0] >= limit);
  return box[0] % max;
}

export function passphrase(words, count = 6) {
  return Array.from({ length: count }, () => words[randomInt(words.length)]).join("-");
}
