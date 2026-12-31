// Kintoun-Shomer front end -- sends the message to POST /analyze and shows the verdict.
// SECURITY: the email text is attacker-controlled, so everything is shown with textContent,
// never innerHTML -- a <script> hidden in an email shows up as plain text and never runs (no XSS).
const $ = (id) => document.getElementById(id);
const MAX = 10000;
let audience = "public";   // "public" = everyone, "pro" = cyber students and professionals
let lastResult = null;

function setAudience(a) {
  audience = a;
  $("aud-public").setAttribute("aria-pressed", String(a === "public"));
  $("aud-pro").setAttribute("aria-pressed", String(a === "pro"));
  if (lastResult) showResult(lastResult);
}
$("aud-public").addEventListener("click", () => setAudience("public"));
$("aud-pro").addEventListener("click", () => setAudience("pro"));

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
  lastResult = res;
  $("tier").textContent = res.tier;
  $("tier").className = "tier " + String(res.tier).split(" ")[0];
  drawDash(res);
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
    const isMl = f.rule_id === "NG-ML01";
    // Everyone view leaves out anything about how the tool works (rule IDs, the ML score) — Billy, Dec 24
    const desc = audience === "pro" ? f.description : f.description.replace(/\s*\(ML model\)/, "");
    rule.textContent = `${f.severity.toUpperCase()} · ${desc}`;
    const why = document.createElement("p");
    why.className = "why";
    why.textContent = (isMl && audience !== "pro")
      ? "The wording of this message closely matches known scam emails."
      : f.explanation;
    const matched = document.createElement("div");
    matched.className = "matched";
    if (!(isMl && audience !== "pro")) {
      // the flagged words get the same yellow highlight as the lessons so they stand out
      const words = document.createElement("mark");
      words.textContent = `"${f.matched_text}"`;
      matched.append(isMl ? "Score: " : "Found in your message: ", words);
      if (audience === "pro") {
        const ruleId = document.createElement("strong");
        ruleId.textContent = f.rule_id;
        matched.append("  (", ruleId, ")");
      }
    }
    li.append(rule, why, matched);
    list.append(li);
  }
  // FR-17: what to do next
  const actions = $("actions");
  actions.replaceChildren();
  for (const text of (res.actions && res.actions[audience]) || []) {
    const li = document.createElement("li");
    li.textContent = text;
    actions.append(li);
  }
  // FR-18: one short lesson per tactic found
  const lessons = $("lessons");
  lessons.replaceChildren();
  for (const l of res.lessons || []) {
    const box = document.createElement("div");
    box.className = "lesson";
    const h = document.createElement("h3");
    h.textContent = l.title;
    const p = document.createElement("p");
    // {found} = the words flagged in the user's own message, shown highlighted (still textContent only)
    const parts = String(l[audience]).split("{found}");
    parts.forEach((part, i) => {
      p.append(document.createTextNode(part));
      if (i < parts.length - 1) {
        (l.found || []).forEach((w, j) => {
          if (j) p.append(document.createTextNode(", "));
          const m = document.createElement("mark");
          m.textContent = `"${w}"`;
          p.append(m);
        });
      }
    });
    // reference links (pro view): open in a new tab; noopener/noreferrer so the other site
    // can't control this page or see where the visitor came from
    const refs = document.createElement("div");
    // pro view: the exact MITRE ATT&CK (sub-)technique for each finding first, then reference links
    const allLinks = (l.mitre || []).map((m) => ({ label: `MITRE ATT&CK ${m.id}`, url: m.url }))
      .concat(l.links || []);
    if (audience === "pro" && allLinks.length) {
      refs.className = "refs";
      allLinks.forEach((ln, j) => {
        if (!/^https:\/\//.test(ln.url)) return;           // only https links are ever shown
        if (j) refs.append(document.createTextNode(" · "));
        const a = document.createElement("a");
        a.href = ln.url;
        a.target = "_blank";
        a.rel = "noopener noreferrer";
        a.textContent = ln.label;
        refs.append(a);
      });
    }
    box.append(h, p);
    if (refs.childNodes.length) box.append(refs);
    if (audience === "pro") {                 // rule IDs only in the Cyber pro view
      const r = document.createElement("div");
      r.className = "rules";
      r.textContent = `Found by: ${l.rules.join(", ")}`;
      box.append(r);
    }
    lessons.append(box);
  }
  $("lessons-panel").hidden = !(res.lessons && res.lessons.length);
  $("result").hidden = false;
  $("entry").hidden = true;   // go straight to the results (Billy, Dec 24)
  window.scrollTo(0, 0);
}

function showError(msg) {
  $("error").textContent = msg;
  $("error").hidden = false;
}

// --- dashboard dials (Billy's sketch, Dec 24): all text via textContent ---
const TIER_ZONE = { "NO WARNING SIGNS": 0, "VERY LOW": 0, "LOW": 0, "MODERATE": 1, "HIGH": 2, "CRITICAL": 3 };
const ZONE_TOP = [5, 10, 20, 40];      // score where each meter zone ends (same cut points as the scorer)
function needleAngle(score, tier) {
  const z = TIER_ZONE[tier] ?? 1;
  const lo = z ? ZONE_TOP[z - 1] : 0;
  const frac = Math.min(1, Math.max(0, (score - lo) / (ZONE_TOP[z] - lo)));
  return -90 + 45 * z + 45 * frac;      // four equal zones across the half circle
}
function drawDash(res) {
  const pro = audience === "pro";
  const n = (res.lessons || []).length;
  $("tactic-count").textContent = String(n);
  $("tactic-ring").className = "ring lv" + Math.min(4, n);
  $("tactic-label").textContent = pro ? "Tactics (MITRE ATT&CK)" : "Tricks used";
  const ids = [...new Set((res.lessons || []).flatMap((l) => (l.mitre || []).map((m) => m.id)))];
  $("tactic-note").textContent = pro ? ids.join(", ") : "";
  const levels = ["Very Low", "Low", "Moderate", "High", "Very High"];
  const nist = res.nist || { level: "—" };
  $("nist-level").textContent = nist.level;
  $("nist-ring").className = "ring lv" + Math.max(0, levels.indexOf(nist.level));
  $("nist-label").textContent = pro ? "NIST SP 800-30 risk" : "Risk level";
  $("nist-note").textContent = pro && nist.likelihood ? `Likelihood ${nist.likelihood} · Impact ${nist.impact}` : "";
  // one combined readout (Billy, Dec 24): "KS meter: CRITICAL" with the tier lit in the meter's colour, then the score
  const zone = ["low", "mod", "high", "crit"][TIER_ZONE[res.tier] ?? 1];
  const tierWord = document.createElement("span");
  tierWord.className = "tier-word z-" + zone;
  tierWord.textContent = res.tier;
  $("meter-label").replaceChildren("KS meter: ", tierWord);
  $("meter-score").textContent = String(res.score);
  $("meter-score").className = "meter-score z-" + zone;   // big number in the same hue as the meter zone
  $("meter-score").setAttribute("aria-label", `Score ${res.score}`);   // exact score under the meter (it pins at 40+)
  const needle = $("needle");
  const cloud = $("tipcloud");                            // counter-rotates so the KS cloud stays upright
  needle.style.transform = "rotate(-90deg)";            // sweep up from the left each time (CSSOM, allowed by the CSP)
  cloud.style.transform = "rotate(90deg)";
  requestAnimationFrame(() => requestAnimationFrame(() => {
    const a = needleAngle(res.score, res.tier);
    needle.style.transform = `rotate(${a}deg)`;
    cloud.style.transform = `rotate(${-a}deg)`;
  }));
}

$("again").addEventListener("click", () => {
  $("result").hidden = true;
  $("error").hidden = true;
  $("entry").hidden = false;
  $("msg").focus();
});
