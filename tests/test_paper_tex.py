import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
PAPER_TEX = REPO_ROOT / "paper.tex"

_MINTED_RE = re.compile(r"\\begin\{mintedbox\}\{[^}]+\}.*?\\end\{mintedbox\}", re.DOTALL)
_URL_CMD_RE = re.compile(r"\\(?:url|href)\{[^}]*\}(?:\{[^}]*\})?")
_FIGURE_RE = re.compile(r"\\begin\{figure\}(.*?)\\end\{figure\}", re.DOTALL)


def _read_tex() -> str:
    return PAPER_TEX.read_text(encoding="utf-8")


def _strip_minted(tex: str) -> str:
    return _MINTED_RE.sub("", tex)


def _strip_code_and_comments(tex: str) -> str:
    no_minted = _strip_minted(tex)
    no_urls = _URL_CMD_RE.sub("", no_minted)
    return re.sub(r"(?m)^\s*%.*$", "", no_urls)


def test_paper_tex_hierarchy_floats_listings_and_academic_voice():
    tex = _read_tex()

    # 1. Section comes before first subsection under \chapter, and no \subsubsection
    first_chap = tex.index(r"\chapter{")
    first_sec = tex.index(r"\section{", first_chap)
    first_sub = tex.index(r"\subsection{", first_chap)
    assert first_sec < first_sub
    assert r"\subsubsection{" not in tex

    # 2. Balanced \begin{...} / \end{...} with strict LIFO nesting
    env_tokens = re.findall(r"\\(begin|end)\{([^}]+)\}", tex)
    stack: list[str] = []
    for kind, name in env_tokens:
        if kind == "begin":
            stack.append(name)
        else:
            assert stack and stack[-1] == name, f"Mismatched \\end{{{name}}}, stack={stack}"
            stack.pop()
    assert not stack, f"Unclosed environments: {stack}"

    # 3. Fixed mintedbox, labels, figure references, and factual bugs
    assert r"\begin{mintedbox}{xml}" not in tex
    assert r"\begin{mintedbox}{yaml}" in tex
    assert r"\${{" not in tex and r"\$ANY_IP" not in tex
    assert "${{ secrets.SNYK_TOKEN }}" in tex
    assert "snyk/actions/nodemaster" not in tex
    assert "snyk/actions/node@master" in tex
    assert "fig:enter-label" not in tex
    assert "Výsledek trénování neuronové sítě (MultinomialNB)" not in tex
    assert r"\caption*" not in tex
    assert r"\newpage" not in tex

    figures = _FIGURE_RE.findall(tex)
    assert len(figures) >= 3
    for fig_body in figures:
        assert fig_body.lstrip().startswith("[htbp]")
        assert r"\centering" in fig_body
        assert r"\includegraphics[" in fig_body
        assert r"\caption{" in fig_body
        assert r"\label{fig:" in fig_body
        # Ensure no stray prose outside figure directives
        stripped = fig_body.strip()[len("[htbp]") :]
        stripped = re.sub(r"\\centering", "", stripped)
        stripped = re.sub(r"\\includegraphics\[[^\]]*\]\{[^}]+\}", "", stripped)
        stripped = re.sub(r"\\caption\{(?:[^{}]|\{[^{}]*\})*\}", "", stripped)
        stripped = re.sub(r"\\label\{fig:[^}]+\}", "", stripped)
        assert not stripped.strip(), f"Stray prose inside figure environment: {stripped!r}"

    labels = set(re.findall(r"\\label\{(fig:[^}]+)\}", tex))
    refs = set(re.findall(r"\\ref\{(fig:[^}]+)\}", tex))
    assert len(labels) >= 3 and labels.issubset(refs)

    tab_labels = set(re.findall(r"\\label\{(tab:[^}]+)\}", tex))
    tab_refs = set(re.findall(r"\\ref\{(tab:[^}]+)\}", tex))
    assert tab_labels.issubset(tab_refs)

    # 4. Consistent Czech academic plural / impersonal voice (no 2nd-person or 1st-person singular)
    prose_only = _strip_code_and_comments(tex)
    for forbidden in ("abyste", "abys", "Vytvořil jsem", "rozhodl jsem", "využil jsem", "dosáhl jsem"):
        assert forbidden not in prose_only
    singular_matches = re.findall(
        r"\b(jsem|jsi|jste|můj|moje|mém|mého|mému|mohu|mám|naprogramoval|usoudil)\b",
        prose_only,
        flags=re.IGNORECASE,
    )
    assert not singular_matches, f"Found 1st-person singular or 2nd-person forms: {singular_matches}"


def test_paper_tex_preserves_citations_and_images():
    tex = _read_tex()
    for cite_key in ("Snyk", "Cycle", "fwaf-dataset", "swisskyrepo-no-date", "harper-2018"):
        assert f"\\cite{{{cite_key}}}" in tex

    for img_path in (
        "img/staticAnaOut.png",
        "img/PhishingPerformence.png",
        "img/AIArchitectureWAF.png",
        "img/confusion_matrix.png",
        "img/heretic_confusion_matrix.png",
        "img/fpr_tpr_threshold_curve.png",
    ):
        assert img_path in tex

    for generated_plot in (
        "img/confusion_matrix.png",
        "img/heretic_confusion_matrix.png",
        "img/fpr_tpr_threshold_curve.png",
        "img/training_history.png",
        "img/confidence_histogram.png",
        "img/class_distribution.png",
    ):
        assert (REPO_ROOT / generated_plot).is_file(), f"Missing plot asset: {generated_plot}"

    assert r"\url{https://github.com/bitr13x/quechall}" in tex
    assert r"\url{https://github.com/BitR13x/AI-WAF}" in tex


def test_paper_tex_latex_escaping_braces_and_typography():
    raw_bytes = PAPER_TEX.read_bytes()
    assert b"\r\n" not in raw_bytes, "paper.tex must use LF line endings"
    tex = raw_bytes.decode("utf-8")

    # No ~ inside mintedbox listings or \url{...} / \href{...}
    for block in _MINTED_RE.findall(tex):
        assert "~" not in block, "Do not put ~ inside mintedbox listings"
    for url_cmd in _URL_CMD_RE.findall(tex):
        assert "~" not in url_cmd, "Do not put ~ inside URL commands"

    prose = _strip_code_and_comments(tex)

    # Balanced braces {} outside mintedbox, URLs, and escaped \{ \}
    brace_scan = prose.replace(r"\{", "").replace(r"\}", "")
    depth = 0
    for ch in brace_scan:
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            assert depth >= 0, "Unmatched closing brace '}' in paper.tex"
    assert depth == 0, f"Unclosed opening braces in paper.tex (depth={depth})"

    # No unescaped % in non-comment lines outside mintedbox and URLs
    assert not re.search(r"(?<!\\)%", prose), "Found unescaped '%' outside comments/mintedbox"

    # No unescaped & outside tabular/align environments
    no_tables = re.sub(r"\\begin\{(?:tabular|align\*?)\}.*?\\end\{(?:tabular|align\*?)\}", "", prose, flags=re.DOTALL)
    assert not re.search(r"(?<!\\)&", no_tables), "Found unescaped '&' outside tabular/align"

    # No unescaped _ in prose (strip LaTeX arg commands and math first)
    no_cmd_args = re.sub(
        r"\\(?:includegraphics(?:\[[^\]]*\])?|label|ref|cite|begin|end|mintinline\{[^}]*\})\{[^}]*\}",
        "",
        prose,
    )
    no_math = re.sub(r"\\\[.*?\\\]|\$[^$]+\$", "", no_cmd_args, flags=re.DOTALL)
    assert not re.search(r"(?<!\\)_", no_math), "Found unescaped '_' in prose"

    # No raw double quotes in prose outside mintedbox/URLs (use \uv{...})
    assert '"' not in prose, "Use Czech \\uv{...} quotation marks instead of raw '\"' in prose"
    assert r"\uv{" in prose

    # No raw ASCII spaced hyphens or Unicode en-dashes where LaTeX '--' belongs in Czech prose
    assert " - " not in prose, "Use '--' en-dash instead of ' - ' in Czech prose"
    assert "–" not in prose, "Use '--' instead of raw Unicode en-dash in LaTeX prose"

    # Non-breaking spaces (~) after single-letter Czech prepositions/conjunctions in prose (including headings)
    assert "~" in prose
    prose_text = re.sub(r"\\texttt\{(?:[^{}]|\{[^{}]*\})*\}", "", no_math)
    prose_text = re.sub(r"\\[a-zA-Z]+\*?(?:\[[^\]]*\])?", " ", prose_text)
    dangling = re.findall(r"(?:^|[\s{(])([vszkouiaVSZKOUIA]) (?=[A-Za-zÁČĎÉĚÍŇÓŘŠŤÚŮÝŽáčďéěíňóřšťúůýž0-9\\])", prose_text)
    assert not dangling, f"Found single-letter Czech prepositions/conjunctions without '~': {dangling}"


def test_paper_tex_covers_modular_architecture_and_math():
    tex = _read_tex()

    expected_sections = (
        r"\section{Analýza cílové zranitelné aplikace a~bezpečnosti v~CI/CD}",
        r"\section{Architektura navrženého obranného systému AI-WAF}",
        r"\section{Detekce útoků pomocí strojového učení a~modelu Heretic}",
        r"\section{Logování, telemetrie a~experimentální vyhodnocení}",
        r"\chapter{Závěr}",
    )
    positions = [tex.index(sec) for sec in expected_sections]
    assert positions == sorted(positions)

    required_terms = (
        "quechall",
        "Snyk",
        "CSRF",
        "WAFPipeline",
        "ForwardAuth",
        "/inspect",
        r"block\_requests",
        r"detect\_only",
        r"log\_only",
        "nftables",
        "IPReputationInspector",
        "SignatureInspector",
        "ResponseLeakInspector",
        r"normalize\_text",
        "CountVectorizer",
        "MultinomialNB",
        "soup-cli",
        "heretic-org/Qwen3-4B-Instruct-2507-heretic",
        r"greedy\_soup",
        "ONNX",
        "SoupServerBackend",
        r"waf\_manifest.json",
        r"calibrate\_threshold\_for\_fpr",
        "StructuredAuditLogger",
        "/metrics",
        "Grafana",
        r"\mathrm{Accuracy}",
        r"\mathrm{Precision}",
        r"\mathrm{Recall}",
        r"\mathrm{F1}",
    )
    for term in required_terms:
        assert term in tex, f"Missing required technical term in paper.tex: {term}"
