// Kintoun-Shomer front end -- sends the message to POST /analyze and shows the verdict.
// SECURITY: the email text is attacker-controlled, so everything is shown with textContent,
// never innerHTML -- a <script> hidden in an email shows up as plain text and never runs (no XSS).
const $ = (id) => document.getElementById(id);
const MAX = 10000;

$("msg").addEventListener("input", () => {
  $("count").textContent = `${$("msg").value.length.toLocaleString()} / 10,000`;
});

$("file").addEventListener("change", () => {
  const f = $("file").files[0];
  if (!f) return;
  $("error").hidden = true;
  if (!/\.(txt|eml|pdf)$/i.test(f.name)) return showError("Only .txt, .eml and .pdf files can be checked.");
  if (f.size > 5 * 1024 * 1024) return showError("That file is larger than 5 MB.");
  if (/\.(pdf|eml)$/i.test(f.name)) return checkFile(f);   // read on the server (in memory, never saved): PDFs, and emails that need decoding
  const reader = new FileReader();             // .txt is read in the browser; the file itself is never uploaded
  reader.onload = () => {
    $("msg").value = String(reader.result).slice(0, MAX);
    $("msg").dispatchEvent(new Event("input"));
    if (String(reader.result).length > MAX) showError("The file was longer than 10,000 characters, so only the start was loaded.");
  };
  reader.readAsText(f);
});

$("check").addEventListener("click", async () => {
  const text = $("msg").value;
  $("error").hidden = true;
  $("result").hidden = true;
  if (!text.trim()) return showError("Paste a message or open a file first.");
  $("check").disabled = true;
  try {
    const r = await fetch("/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text }),
    });
    const body = await r.json().catch(() => ({}));
    if (!r.ok) return showError(body.error || `The check failed (${r.status}).`);
    showResult(body);
  } catch {
    showError("Could not reach the checker. Is app.py running?");
  } finally {
    $("check").disabled = false;
  }
});

async function checkFile(f) {
  $("result").hidden = true;
  $("msg").value = "";
  $("msg").dispatchEvent(new Event("input"));
  const form = new FormData();
  form.append("file", f);
  $("check").disabled = true;
  try {
    const r = await fetch("/analyze-file", { method: "POST", body: form });
    const body = await r.json().catch(() => ({}));
    if (!r.ok) return showError(body.error || `The check failed (${r.status}).`);
    showResult(body);
    if (body.truncated) showError("The file was longer than 10,000 characters, so only the start was checked.");
  } catch {
    showError("Could not reach the checker. Is app.py running?");
  } finally {
    $("check").disabled = false;
    $("file").value = "";
  }
}

function showResult(res) {
  // FR-24: when part of the tool is off, say so and don't show a clean result in green
  const clean = /^(NO WARNING SIGNS|VERY LOW)$/.test(res.tier);
  $("tier").textContent = res.notice ? `${res.tier} (LIMITED CHECK)` : res.tier;
  $("tier").className = "tier " + (res.notice && clean ? "MODERATE" : String(res.tier).split(" ")[0]);
  $("score").textContent = `Risk score: ${res.score}`;
  $("message").textContent = [res.notice, res.message].filter(Boolean).join(" ");
  const list = $("findings");
  list.replaceChildren();
  for (const f of res.findings) {
    const li = document.createElement("li");
    li.className = f.severity;
    const rule = document.createElement("div");
    rule.className = "rule";
    rule.textContent = `${f.severity.toUpperCase()} · ${f.description}`;
    const why = document.createElement("p");
    why.className = "why";
    why.textContent = f.explanation;
    const matched = document.createElement("div");
    matched.className = "matched";
    matched.textContent = `Matched: "${f.matched_text}"  (${f.rule_id})`;
    li.append(rule, why, matched);
    list.append(li);
  }
  $("result").hidden = false;
}

function showError(msg) {
  $("error").textContent = msg;
  $("error").hidden = false;
}
