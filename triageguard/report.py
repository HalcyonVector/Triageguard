"""Report generation. The LLM only ever sees the structured findings from
SQLite (never raw dump bytes) and is asked to cite finding ids like [F3].

Without GROQ_API_KEY (or TRIAGEGUARD_LLM_URL), a rule-based report is produced instead, which is also
the baseline the LLM output can be cross-checked against later.
"""

import json
import os
import re
import time
import urllib.error
import urllib.request

from . import attack
from .crypto.identify import combine
from .crypto.rsa_weak import TOR

GROQ_URL = "https://api.groq.com/openai/v1/chat/completions"
# llama-3.3-70b-versatile was shut down by Groq on 2026-08-16 (404 model not found);
# gpt-oss-120b is their listed replacement. Override with TRIAGEGUARD_MODEL or --model.
FALLBACK_MODEL = "openai/gpt-oss-120b"
DEFAULT_MODEL = None  # resolved at call time so --model / TRIAGEGUARD_MODEL set after import still apply
MAX_RETRIES = 6
MAX_WAIT = 120  # seconds; longer waits mean the daily quota is gone

SYSTEM_PROMPT = """You are a malware triage analyst. You receive structured findings from a memory
forensics and crypto analysis pipeline. Write a concise incident report in Markdown with sections:
Summary, Cryptography (algorithms with confidence, key strength), Credentials, Processes and Network,
Risk score (0-100, overall) with its two parts, Compromise (0-100, evidence of attacker activity) and
Crypto exposure (0-100, how weak its keys, tokens and TLS are), each with justification, Recommendations. Where a finding carries ATT&CK technique ids,
name them next to it.
Cite the finding id in square brackets, e.g. [F3], after every factual claim.
In Cryptography use two Markdown tables. First: Algorithm | Confidence | Basis | Finding, one row per
identified algorithm, with only the percentage in the Confidence column (for example 99.2%) and either
"implementation constants" or "API/string references only" in Basis. Second, if RSA keys are present:
Key size | Exponent | Strength | Issue | Finding, with only the 0-100 number in the Strength column."""


# CVSS v3.1 qualitative severity rating scale (FIRST, CVSS v3.1 specification, section 5):
# None 0.0, Low 0.1-3.9, Medium 4.0-6.9, High 7.0-8.9, Critical 9.0-10.0. A finding of a
# given severity counts as the middle of its band, on a 0-1 scale.
SEV_MASS = {"critical": 0.95, "high": 0.80, "medium": 0.55, "low": 0.20, "info": 0.0}
# The band edges, for the score range: taking every finding at the bottom, then at the
# top of its band gives interval-valued masses, and because the fusion is monotone in
# each mass the two results bound the score exactly (Denoeux, "Reasoning with imprecise
# belief structures", IJAR 20, 1999).
SEV_RANGE = {
    "critical": (0.90, 1.00),
    "high": (0.70, 0.89),
    "medium": (0.40, 0.69),
    "low": (0.01, 0.39),
    "info": (0.0, 0.0),
}


# Key formats that hold only a public key. A weak public key in memory (typically a
# legacy certificate in the Windows store; all four Windows dumps carry the same kind of
# RSA-512 SPKI) only exposes the host if the host relies on that key, which a dump cannot
# show. In CVSS v3.1 terms that raises Attack Complexity to High, which moves a critical
# base score into the medium band, so such a finding counts at most as medium.
PUBLIC_ONLY = ("DER SPKI", "PEM public", TOR)


def public_only(f):
    fmt = (f.get("data") or {}).get("format") or ""
    if not fmt and f.get("kind") == "rsa_key":
        m = re.search(r"\(([^)]*)\)", f.get("title", ""))
        fmt = m.group(1) if m else ""
    return f.get("kind") == "rsa_key" and fmt in PUBLIC_ONLY


def finding_mass(f, bound=None):
    """Mass one finding commits to "this host is compromised or exposed": its CVSS band
    midpoint, scaled by the detector's own confidence when it has one (cipher ID), and
    capped at medium for a weak key seen only as a public key."""
    if bound is None:
        m, cap = SEV_MASS.get(f["severity"], 0.0), SEV_MASS["medium"]
    else:
        m, cap = SEV_RANGE.get(f["severity"], (0.0, 0.0))[bound], SEV_RANGE["medium"][bound]
    if public_only(f):
        m = min(m, cap)
    conf = (f.get("data") or {}).get("confidence")
    if isinstance(conf, (int, float)):
        m *= conf / 100
    return m


# Two hypotheses, each fused on its own: "the host was attacked" (what an attacker did)
# and "the host's cryptography is exposed" (weak keys, tokens in memory, weak TLS).
# A 512-bit certificate in the Windows store is the second, not the first.
COMPROMISE = {"memory", "static", "defence"}


def hypothesis(f):
    return "compromise" if f.get("module") in COMPROMISE else "exposure"


def risk_breakdown(findings, hyp=None, bound=None):
    """One row per evidence source (module/kind), strongest finding first.

    Findings from one detector are not independent (37 certificates from one
    certificate store, several RWX regions from one malfind pass), and Dempster's rule
    must not count the same evidence twice. Denoeux's cautious rule for non-distinct
    evidence (Artificial Intelligence 172, 2008) combines simple support functions on
    the same hypothesis by keeping the largest mass, so each source counts once, at
    its strongest finding."""
    src = {}
    for f in findings:
        if hyp and hypothesis(f) != hyp:
            continue
        key = f"{f.get('module', '?')}/{f.get('kind', '?')}"
        m = finding_mass(f, bound)
        row = src.setdefault(key, {"source": key, "hypothesis": hypothesis(f), "mass": 0.0, "ref": None, "count": 0})
        row["count"] += 1
        if m > row["mass"]:
            row["mass"], row["ref"] = m, f["ref"]
    return sorted((r for r in src.values() if r["mass"] > 0), key=lambda r: -r["mass"])


def _fused(findings, hyp, bound=None):
    return min(99, round(100 * combine(r["mass"] for r in risk_breakdown(findings, hyp, bound))))


def compromise_score(findings):
    """Compromise risk, 0-100: Dempster's rule across independent sources (memory,
    static, defence) of each source's cautious-rule mass, 100 * (1 - prod(1 - m)).
    One critical source alone gives 95; two independent medium sources give 80;
    low-severity context cannot pile up because a source counts once. Belief never
    reaches 1, so 99 is the ceiling."""
    return _fused(findings, "compromise")


def exposure_score(findings):
    """Crypto exposure, 0-100: the same fusion over the RSA, credential, network and
    cipher findings."""
    return _fused(findings, "exposure")


# Reliability of exposure evidence as evidence of harm. A weak key or a token in memory
# is a vulnerability; nothing in a dump says whether it was exploited, so by the
# principle of indifference it counts half.
EXPOSURE_RELIABILITY = 0.5


def risk_score(findings):
    """Overall risk, 0-100: the compromise belief combined by Dempster's rule with the
    exposure belief after Shafer's discounting (Shafer 1976, ch. 11), which scales a
    source's mass by its reliability alpha:
        risk = 100 * (1 - (1 - C) * (1 - alpha * E)),  alpha = 0.5
    Attacker activity counts in full; weak crypto raises the score without being
    mistaken for proof of an attack."""
    c, e = compromise_score(findings) / 100, exposure_score(findings) / 100
    return min(99, round(100 * (1 - (1 - c) * (1 - EXPOSURE_RELIABILITY * e))))


def score_range(findings):
    """(low, high) of compromise, exposure and overall risk with every finding taken at
    the bottom and then the top of its CVSS band, so a reader sees how much of a score
    rests on where in a band a finding sits."""
    out = {}
    for name, bound in (("low", 0), ("high", 1)):
        c, e = _fused(findings, "compromise", bound), _fused(findings, "exposure", bound)
        out[name] = {
            "compromise": c,
            "exposure": e,
            "risk": min(99, round(100 * (1 - (1 - c / 100) * (1 - EXPOSURE_RELIABILITY * e / 100)))),
        }
    return out


def risk_band(score):
    """The CVSS v3.1 qualitative rating for a 0-100 risk (the same bands, times 10)."""
    return (
        "critical"
        if score >= 90
        else "high"
        if score >= 70
        else "medium"
        if score >= 40
        else "low"
        if score > 0
        else "none"
    )


def key_strength(findings):
    scores = []
    for f in findings:
        if f["kind"] != "rsa_key":
            continue
        st = (f.get("data") or {}).get("strength")
        if st is None and (m := re.search(r"strength (\d+)/100", f.get("title", ""))):
            st = int(m.group(1))  # slim findings.json keeps only the title
        if st is not None:
            scores.append(st)
    return min(scores) if scores else None


# characters of findings sent to the LLM; generate() lowers it when the API says too large
PROMPT_CHARS = 7_000
PROMPT_STEPS = (7_000, 4_500, 3_000)


class PromptTooLarge(RuntimeError):
    pass


def compact(findings, max_chars=None):
    """Trim findings to fit the free tier: one Groq request may not exceed 8k tokens,
    and the defended retry sends the findings plus the first answer, so keep this
    under 3k tokens (JSON and hex run at roughly 2 to 3 characters per token;
    10k characters of hex-heavy rows came to 8.2k tokens on the Linux image)."""
    out = []
    # most severe first, so truncation drops info rows rather than the incident
    order = ["critical", "high", "medium", "low", "info"]
    for f in sorted(findings, key=lambda f: order.index(f["severity"]) if f["severity"] in order else len(order)):
        line = f"[{f['ref']}] ({f['module']}/{f['kind']}, {f['severity']}) {f['title']}"
        if tech := attack.techniques(f):
            line += f" (ATT&CK {', '.join(tech)})"
        if f["severity"] not in ("low", "info"):  # the title already says enough for context rows
            d = json.dumps(f["data"], default=str)
            line += " | " + (d[:400] + "...(truncated)" if len(d) > 400 else d)
        out.append(line)
    text = "\n".join(out)
    max_chars = max_chars or PROMPT_CHARS
    if len(text) > max_chars:
        text = text[:max_chars].rsplit("\n", 1)[0]  # never cut a line in half
    return text


def compact_refs(text):
    """Finding ids that made it into a compact() text."""
    return re.findall(r"^\[(F\d+)\]", text, re.M)


def llm_available():
    return bool(os.environ.get("TRIAGEGUARD_LLM_URL") or os.environ.get("GROQ_API_KEY"))


def chat(messages, model=DEFAULT_MODEL, temperature=0.2):
    """One chat completion against Groq, or any OpenAI-compatible endpoint set in
    TRIAGEGUARD_LLM_URL (e.g. a local Ollama at http://localhost:11434/v1/chat/completions)."""
    url = os.environ.get("TRIAGEGUARD_LLM_URL") or GROQ_URL
    headers = {"Content-Type": "application/json", "User-Agent": "triageguard"}
    if os.environ.get("GROQ_API_KEY") and url == GROQ_URL:
        headers["Authorization"] = f"Bearer {os.environ['GROQ_API_KEY']}"
    model = model or os.environ.get("TRIAGEGUARD_MODEL") or FALLBACK_MODEL
    body = {"model": model, "temperature": temperature, "messages": messages}
    # opt-in knobs for reasoning models, whose hidden reasoning can use up the output budget
    # and leave the report cut off: TRIAGEGUARD_REASONING_EFFORT=low, TRIAGEGUARD_MAX_TOKENS=4096
    if effort := os.environ.get("TRIAGEGUARD_REASONING_EFFORT"):
        body["reasoning_effort"] = effort
    if limit := os.environ.get("TRIAGEGUARD_MAX_TOKENS"):
        body["max_completion_tokens"] = int(limit)
    req = urllib.request.Request(url, data=json.dumps(body).encode(), method="POST", headers=headers)
    for attempt in range(MAX_RETRIES + 1):
        try:
            with urllib.request.urlopen(req, timeout=120) as r:
                choice = json.load(r)["choices"][0]
            if choice.get("finish_reason") == "length":
                print(
                    "      warning: the model's answer was cut off at its output limit "
                    "(try TRIAGEGUARD_REASONING_EFFORT=low); the validator will flag the report",
                    flush=True,
                )
            return choice["message"]["content"]
        except urllib.error.HTTPError as e:
            # the API explains itself in the body (model retired, bad key, rate limit); surface it
            detail = e.read().decode(errors="replace")[:500]
            # free tier is 8k tokens/min, so 429 is normal: wait as long as the API says and retry.
            # A daily (TPD) limit asks for minutes or hours, which is not worth waiting for here.
            wait = _retry_after(e, detail)
            if e.code == 429 and attempt < MAX_RETRIES and wait is not None and wait <= MAX_WAIT:
                print(f"      rate limited, waiting {wait:.0f}s (retry {attempt + 1}/{MAX_RETRIES})", flush=True)
                time.sleep(wait + 1)
                continue
            err = PromptTooLarge if e.code == 413 else RuntimeError
            raise err(f"LLM request failed: HTTP {e.code} from {url} (model {model}): {detail}") from None


def _retry_after(err, detail):
    """Seconds to wait from the Retry-After header or Groq's 'try again in 1m2.5s' text."""
    if h := err.headers.get("Retry-After"):
        try:
            return float(h)
        except ValueError:
            pass
    if m := re.search(r"try again in (?:(\d+)h)?(?:(\d+)m)?(?:([\d.]+)s)?", detail):
        h, mins, s = (float(x) if x else 0.0 for x in m.groups())
        return h * 3600 + mins * 60 + s if any(m.groups()) else None
    return None


def llm_report(findings, model=DEFAULT_MODEL):
    """Baseline (undefended) LLM report."""
    if not llm_available():
        return None
    return chat(
        [
            {"role": "system", "content": SYSTEM_PROMPT},
            {
                "role": "user",
                "content": f"Rule-based risk score: {risk_score(findings)} (compromise {compromise_score(findings)}, "
                f"crypto exposure {exposure_score(findings)})\n\nFindings:\n{compact(findings)}",
            },
        ],
        model,
    )


def rule_report(findings):
    lines = ["# TriageGuard report (rule-based)", ""]
    risk, comp, exp = risk_score(findings), compromise_score(findings), exposure_score(findings)
    lines.append(f"**Risk score:** {risk}/100 ({risk_band(risk)}, CVSS v3.1 bands)")
    lines.append(f"- Compromise: {comp}/100 ({risk_band(comp)}), evidence of attacker activity")
    lines.append(
        f"- Crypto exposure: {exp}/100 ({risk_band(exp)}), weak keys, tokens and TLS; counts half in the overall score"
    )
    ks = key_strength(findings)
    if ks is not None:
        lines.append(f"**Weakest RSA key strength:** {ks}/100")
    lines.append("")
    if rows := risk_breakdown(findings):
        lines += [
            "Risk is the Dempster-Shafer combination of independent evidence sources, each counted once "
            "at its strongest finding (severity as CVSS v3.1 band midpoint). A weak key seen only as a "
            "public key counts at most as medium.",
            "",
            "| Score | Evidence source | Findings | Strongest | Mass |",
            "|---|---|---|---|---|",
        ]
        lines += [
            f"| {r['hypothesis']} | {r['source']} | {r['count']} | [{r['ref']}] | {r['mass']:.2f} |" for r in rows
        ]
        lines.append("")

    def section(title, pred):
        rows = [f for f in findings if pred(f)]
        if rows:
            lines.append(f"## {title}")
            lines.extend(f"- [{f['ref']}] **{f['severity']}** {f['title']}" for f in rows)
            lines.append("")

    section("Cipher identification", lambda f: f["kind"] == "algorithm")
    section("RSA keys", lambda f: f["kind"] in ("rsa_key", "rsa_summary", "key_recovered", "key_recovery"))
    section("Symmetric keys recovered", lambda f: f["kind"] in ("aes_key", "chacha_key", "aes_shared"))
    section("Encrypted / packed regions", lambda f: f["kind"] == "entropy")
    section("Credentials", lambda f: f["module"] == "credentials")
    section("Processes and memory", lambda f: f["module"] == "memory")
    section("Static analysis", lambda f: f["module"] == "static")
    section("Network", lambda f: f["module"] == "network")
    if view := attack.matrix(findings):
        lines += ["## MITRE ATT&CK view", "", "| Tactic | Technique | Findings |", "|---|---|---|"]
        for tactic, techs in view.items():
            for t, refs in techs.items():
                lines.append(f"| {tactic} | {t} {attack.TECHNIQUES[t][0]} | {', '.join(f'[{r}]' for r in refs)} |")
        lines.append("")
    return "\n".join(lines)


def generate(findings, use_llm=True, defended=True):
    global PROMPT_CHARS
    if use_llm:
        try:
            # a busy dump can still exceed the free tier's 8k tokens per request; send less and retry
            for i, PROMPT_CHARS in enumerate(PROMPT_STEPS):  # noqa: B007 - compact() reads this global
                try:
                    if defended:
                        from .defences import defended_report

                        text = defended_report(findings)
                    else:
                        text = llm_report(findings)
                    break
                except PromptTooLarge:
                    if i == len(PROMPT_STEPS) - 1:
                        raise
                    print(
                        f"      prompt too large for the API, retrying with {PROMPT_STEPS[i + 1]} characters of findings",
                        flush=True,
                    )
            if text:
                return text, "llm-defended" if defended else "llm"
        except Exception as e:
            print(f"[report] LLM call failed ({e}); falling back to rule-based report")
        finally:
            PROMPT_CHARS = PROMPT_STEPS[0]
    return rule_report(findings), "rules"
