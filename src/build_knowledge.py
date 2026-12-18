"""Download the knowledge sources if absent, then cut them into citable passages.

Wording is never changed: only markup, citation marks, page breaks and line
wrapping are removed.

Usage: python src/build_knowledge.py
"""
import hashlib
import html
import json
import re
import urllib.request
from datetime import date

from config import KNOWLEDGE

MITRE = ("MITRE ATT&CK terms of use", "© 2026 The MITRE Corporation. This work is reproduced and distributed with the "
                                      "permission of The MITRE Corporation.")
OWASP = ("CC BY-SA 4.0", "OWASP Foundation")
IETF = ("IETF Trust Legal Provisions 5.0", "Unmodified excerpt, attributed to the IETF and the RFC named")
ZEEK = ("CC BY 4.0 (zeek-docs repository)", "The Zeek Project")
ATTACK_URL, OWASP_URL = "https://attack.mitre.org/techniques/", "https://community.owasp.org/attacks/"

# id: (file, title, URL, (licence, attribution))
SOURCES = {
    "T1498.001": ("attack_T1498.001.html", "MITRE ATT&CK T1498.001 Network Denial of Service: Direct Network Flood", ATTACK_URL + "T1498/001/", MITRE),
    "T1499.001": ("attack_T1499.001.html", "MITRE ATT&CK T1499.001 Endpoint Denial of Service: OS Exhaustion Flood", ATTACK_URL + "T1499/001/", MITRE),
    "T1499.002": ("attack_T1499.002.html", "MITRE ATT&CK T1499.002 Endpoint Denial of Service: Service Exhaustion Flood", ATTACK_URL + "T1499/002/", MITRE),
    "T1110": ("attack_T1110.html", "MITRE ATT&CK T1110 Brute Force", ATTACK_URL + "T1110/", MITRE),
    "T1110.001": ("attack_T1110.001.html", "MITRE ATT&CK T1110.001 Brute Force: Password Guessing", ATTACK_URL + "T1110/001/", MITRE),
    "T1190": ("attack_T1190.html", "MITRE ATT&CK T1190 Exploit Public-Facing Application", ATTACK_URL + "T1190/", MITRE),
    "T1595.003": ("attack_T1595.003.html", "MITRE ATT&CK T1595.003 Active Scanning: Wordlist Scanning", ATTACK_URL + "T1595/003/", MITRE),
    "T1046": ("attack_T1046.html", "MITRE ATT&CK T1046 Network Service Discovery", ATTACK_URL + "T1046/", MITRE),
    "OWASP-SQLI": ("owasp_sql_injection.html", "OWASP SQL Injection", OWASP_URL + "SQL_Injection", OWASP),
    "OWASP-XSS": ("owasp_xss.html", "OWASP Cross Site Scripting (XSS)", OWASP_URL + "xss/", OWASP),
    "OWASP-FB": ("owasp_forced_browsing.html", "OWASP Forced Browsing", OWASP_URL + "Forced_browsing", OWASP),
    "RFC4987": ("rfc4987.txt", "RFC 4987 TCP SYN Flooding Attacks and Common Mitigations", "https://www.rfc-editor.org/rfc/rfc4987.txt", IETF),
    "RFC4732": ("rfc4732.txt", "RFC 4732 Internet Denial-of-Service Considerations", "https://www.rfc-editor.org/rfc/rfc4732.txt", IETF),
    "RFC792": ("rfc792.txt", "RFC 792 Internet Control Message Protocol", "https://www.rfc-editor.org/rfc/rfc792.txt", IETF),
    "ZEEK": ("zeek_conn.html", "Zeek conn.log documentation", "https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html", ZEEK),
}
OWASP_SECTIONS = {"overview", "description", "risk-factors", "threat-modeling", "reflected-and-stored-xss-attacks"}
RFC_SECTIONS = {  # only the parts about recognising, explaining or mitigating an attack
    "RFC4987": ["2.2.", "3.1."],
    "RFC4732": ["2.1.2.", "2.1.3.", "2.7.", "4.4.2.1.", "4.4.2.2."],
}
ICMP_SECTIONS = ["Destination Unreachable Message", "Time Exceeded Message", "Echo or Echo Reply Message"]
TARGET_WORDS = 110


def clean(fragment):
    fragment = re.sub(r"<(sup|script|style)\b.*?</\1>|<a class=\"headerlink\".*?</a>", "", fragment, flags=re.S)
    return re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", "", fragment))).strip()


def paragraphs(region):
    return [t for t in (clean(m) for m in re.findall(r"<(?:p|li)\b[^>]*>(.*?)(?=</p>|</li>)", region, re.S)) if t]


def chunk(texts):
    """Join short neighbours and split long paragraphs at sentence ends."""
    pieces = []
    for text in texts:
        pieces += re.split(r"(?<=[.!?]) (?=[A-Z])", text) if len(text.split()) > 1.5 * TARGET_WORDS else [text]
    out = []
    for piece in pieces:
        if out and len(out[-1].split()) + len(piece.split()) <= TARGET_WORDS:
            out[-1] += " " + piece
        else:
            out.append(piece)
    return out


def from_attack(page):
    start = page.index('<div class="description-body">')
    yield "Description", chunk(paragraphs(page[start:page.index("</div>", start)]))
    start = page.find("Mitigations</h2>")
    rows = re.findall(r"<tr>(.*?)</tr>", page[start:page.index("</table>", start)], re.S) if start > 0 else []
    cells = [[clean(c) for c in re.findall(r"<td[^>]*>(.*?)</td>", row, re.S)] for row in rows]
    yield "Mitigations", chunk([f"{c[1]}: {c[2]}" for c in cells if len(c) == 3 and c[2]])


def from_owasp(page):
    main = page[page.index("id='sec-main'"):page.index("</main>")]
    parts = re.split(r'<h[23] id="([^"]+)"[^>]*>(.*?)</h[23]>', main, flags=re.S)
    for anchor, heading, body in zip(parts[1::3], parts[2::3], parts[3::3]):
        if anchor in OWASP_SECTIONS:
            yield clean(heading), chunk(paragraphs(body))


def rfc_paragraphs(text):
    text = re.sub(r"\n[^\n]*\[Page \d+\]\s*(?:RFC \d+ [^\n]*\d{4}\n|(?:[A-Z][a-z]+ \d{4}\s+|RFC \d+\s+){2})?", "\n\n", text)
    text = re.sub(r"(\w-)\s*\n\s*(\w)", r"\1\2", text)
    blocks = [re.sub(r"\s+", " ", b).strip() for b in re.split(r"\n\s*\n", text)]
    out = []
    for block in blocks:  # joins a paragraph cut by a page break, and a heading to its paragraph
        if out and block and (block[:1].islower() or out[-1][-1] not in ".:;!?)"):
            out[-1] += " " + block
        elif block:
            out.append(block)
    return out


def from_rfc(text, wanted):
    heads = list(re.finditer(r"^(\d+(?:\.\d+)*\.)  (\S.*)$", text, re.M))
    for i, head in enumerate(heads):
        if head[1] in wanted:
            end = heads[i + 1].start() if i + 1 < len(heads) else len(text)
            yield f"Section {head[1]} {head[2].strip()}", chunk(rfc_paragraphs(text[head.end():end]))


def from_icmp(text):
    for name in ICMP_SECTIONS:
        start = re.search(rf"^{name}\s*$", text, re.M).end()
        start = text.index("Description", start) + len("Description")
        end = re.search(r"^[A-Z][A-Za-z ]+ Message\s*$|^Summary of Message Types", text[start:], re.M).start() + start
        yield name, chunk(rfc_paragraphs(text[start:end]))


def from_zeek(page):
    states = page[page.index("Possible <em>conn_state</em> values"):]
    yield "Connection state (conn_state) values", chunk(paragraphs(states[:states.index("</ul>")]))
    history = page[page.index('id="field-Conn::Info$history"'):]
    intro = clean(re.search(r"<p>(Records the state.*?)</p>", history, re.S)[1])
    rows = re.findall(r"<tr[^>]*>(.*?)</tr>", history[:history.index("</table>")], re.S)
    letters = [": ".join(clean(c) for c in re.findall(r"<td[^>]*>(.*?)</td>", r, re.S)) for r in rows]
    after = paragraphs(history[history.index("</table>"):history.index("</dd>")])
    yield "Connection history letters", [" ".join([intro, "; ".join(x for x in letters if x) + "."]), *chunk(after)]


def sections(key, text):
    if key.startswith("T1"):
        return from_attack(text)
    if key.startswith("OWASP"):
        return from_owasp(text)
    if key == "ZEEK":
        return from_zeek(text)
    return from_icmp(text) if key == "RFC792" else from_rfc(text, RFC_SECTIONS[key])


def main():
    folder = KNOWLEDGE / "sources"
    folder.mkdir(parents=True, exist_ok=True)
    manifest_path = KNOWLEDGE / "sources.json"
    earlier = json.loads(manifest_path.read_text(encoding="utf-8")) if manifest_path.exists() else {}
    passages, manifest = [], {}
    for key, (file, title, url, (licence, attribution)) in SOURCES.items():
        path = folder / file
        if not path.exists():
            request = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
            path.write_bytes(urllib.request.urlopen(request, timeout=90).read())
        count = 0
        for heading, texts in sections(key, path.read_text(encoding="utf-8").replace("\r\n", "\n")):
            for text in texts:
                count += 1
                passages.append({"passage_id": f"{key}-P{count}", "text": text,
                                 "source_title": f"{title}, {heading}", "source_reference": url})
        assert count, f"no passages from {key}"
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        known = earlier.get(key, {})
        manifest[key] = {"title": title, "url": url, "licence": licence, "attribution": attribution,
                         "retrieved": known["retrieved"] if known.get("sha256") == digest else date.today().isoformat(),
                         "sha256": digest, "passages": count}
    (KNOWLEDGE / "passages.jsonl").write_text(
        "".join(json.dumps(p, ensure_ascii=False) + "\n" for p in passages), encoding="utf-8")
    manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")
    for key in ("RFC4987", "RFC4732", "RFC792"):
        used = sum(len(p["text"].split()) for p in passages if p["passage_id"].startswith(key + "-"))
        print(f"{key}: {used / len((folder / SOURCES[key][0]).read_text(encoding='utf-8').split()):.1%} of the text used")
    words = [len(p["text"].split()) for p in passages]
    print(f"{len(passages)} passages from {len(manifest)} sources; words per passage: "
          f"min {min(words)}, median {sorted(words)[len(words) // 2]}, max {max(words)}")


if __name__ == "__main__":
    main()
