"""
yara_explainer.py — YARA Rule Explainability Module
====================================================
Generates the academic explainability document for the 187 YARA rules,
answering:
  "How were the YARA rules developed and what does each rule detect?"

This directly supports Section V-A of the paper ("YARA Rules Results")
and the academic requirement to explain the detection methodology.

Rule Development Provenance:
  The combined rules file comes from 5 open-source repositories cited in
  the paper (Section V-A, references [57]–[61]) plus jsunpackn rules:

  Source 1 — jsunpackn (Blake Hartstein, 2010)
    URL: http://jsunpack.jeek.org/
    Focus: JavaScript-based PDF exploits. Rules detect CVE-specific JS
    API calls (e.g. util.printf → CVE-2008-2992) that exploit Adobe
    Reader's JavaScript engine. Rules use 'decodedPDF' modifier meaning
    they fire on decoded/decompressed PDF content.

  Source 2 — ditekshen/detection [57]
    URL: https://github.com/ditekshen/detection
    Focus: General malware detection including shellcode hash patterns,
    obfuscation techniques, and known-bad byte sequences.

  Source 3 — InQuest/yara-rules [58]
    URL: https://github.com/InQuest/yara-rules
    Focus: Threat intelligence rules for file-based attacks including
    embedded executables, XDP-embedded PDFs, and IQY file embedding.

  Source 4 — LPART/static_file_analysis [59]
    URL: https://github.com/lprat/static_file_analysis/pdf.yar
    Focus: PDF-specific structural and behavioral indicators. Rules cover
    invalid structures, action-in-PDF, obfuscation using unescape/eval,
    XFA exploits, shellcode in metadata. These are the core PDF rules.

  Source 5 — YARA-Rules/rules Maldoc_PDF.yar [60]
    URL: https://github.com/Yara-Rules/rules/maldocs/Maldoc_PDF.yar
    Focus: Malicious document detection patterns.

  Source 6 — TyLabs/quicksand quicksand_pdf.yara [61]
    URL: https://github.com/tylabs/quicksand/quicksand_pdf.yara
    Focus: Exploit kit and CVE-specific PDF exploit detection.

Disarm Rule Mapping:
  Each YARA rule category maps to one or more disarm steps from Table 2:
    Category A (CVE exploits)    → Steps 4 (JS), 5 (Embedded), 12 (Functions)
    Category B (JS attacks)      → Step 4 (Dynamic Resources/Scripts)
    Category C (Shellcode)       → Steps 4, 5, 6 (metadata, embedded, streams)
    Category D (Structural)      → Structural normalisation (pikepdf save)
    Category E (Phishing/URI)    → Steps 3 (Links), 9 (Actions)
    Category F (Metadata)        → Step 1 (Metadata sanitisation)
    Category G (Form/XFA)        → Steps 10 (AcroForm), 11 (XFA)
    Category H (Embedded obj)    → Step 5 (Embedded Content)
"""

from __future__ import annotations

import json
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

import sys, os
sys.path.insert(0, str(Path(__file__).parent.parent))

from yara_engine.yara_scanner import (
    YaraRule, YaraRuleParser, RULE_TAXONOMY, CATEGORY_DESCRIPTIONS
)


# ---------------------------------------------------------------------------
# Rule source attribution
# ---------------------------------------------------------------------------

# Maps rule name patterns to their source repository
RULE_SOURCES: Dict[str, str] = {
    # jsunpackn rules (have decodedPDF / decodedOnly tags)
    "Utilprintf":                     "jsunpackn",
    "SpellcustomDictionaryOpen":      "jsunpackn",
    "printSeps":                      "jsunpackn",
    "getAnnots":                      "jsunpackn",
    "mediaNewplayer":                 "jsunpackn",
    "collectEmailInfo":               "jsunpackn",
    "CollabgetIcon":                  "jsunpackn",
    "PDFobfuscation":                 "jsunpackn",
    "UnconfirmedPDFexploit":          "jsunpackn",
    "DecodedGenericCLSID":            "jsunpackn",
    "Alert":                          "jsunpackn",
    "Warning":                        "jsunpackn",
    "ObfuscationPattern":             "jsunpackn",
    "ShellcodePattern":               "jsunpackn",
    # InQuest rules
    "INDICATOR_PDF_IPDropper":        "InQuest/yara-rules",
    "PDF_Embedded_Exe":               "InQuest/yara-rules",
    "PDF_Document_with_Embedded_IQY_File": "InQuest/yara-rules",
    "XDP_embedded_PDF":               "InQuest/yara-rules",
    "Adobe_Flash_DRM_Use_After_Free": "InQuest/yara-rules",
    "CVE_2018_4878_0day_ITW":         "InQuest/yara-rules",
    "swfdoc_hunter":                  "InQuest/yara-rules",
    # TyLabs/quicksand rules (exploit kit focused)
    "blackhole2_pdf":                 "TyLabs/quicksand",
    "bleedinglife2_adobe_2010_2884_exploit": "TyLabs/quicksand",
    "bleedinglife2_adobe_2010_1297_exploit": "TyLabs/quicksand",
    "phoenix_pdf":                    "TyLabs/quicksand",
    "phoenix_pdf2":                   "TyLabs/quicksand",
    "phoenix_pdf3":                   "TyLabs/quicksand",
    "pdf_exploit_fontfile_SING_table_overflow_CVE_2010_2883_A_B": "TyLabs/quicksand",
}

# Rules prefixed with these patterns come from LPART
LPART_PREFIXES = [
    "Action_In_PDF", "ASCIIDecode_In_PDF", "oldversion_In_PDF",
    "invalide_structure_PDF", "XFA_", "URI_on_OPENACTION",
    "shellcode_metadata", "potential_exploit_PDF", "PDF_fileexport",
    "malicious_", "suspicious_version", "suspicious_creation",
    "multiple_filtering", "suspicious_title", "suspicious_author",
    "suspicious_producer", "suspicious_creator", "possible_exploit",
    "shellcode_blob", "suspicious_js", "suspicious_launch",
    "suspicious_embed", "suspicious_obfuscation", "invalid_XObject",
    "invalid_trailer", "multiple_versions", "js_wrong", "JBIG2_wrong",
    "FlateDecode_wrong", "embed_wrong", "invalid_xref", "js_splitting",
    "header_evasion", "BlackHole_v2", "shellcode_hash_",
    "suspicious_shellcode", "suspicious_string", "suspicious_flash",
    "suspicious_javascript", "suspicious_embedded", "suspicious_pdf_",
    "pdf_exploit_", "pdf_warning_", "pdf_suspicious_", "pdf_execute_",
    "flash_exploit_", "flash_suspicious_",
]

DISARM_STEP_MAP: Dict[str, List[int]] = {
    "A_CVE_exploit":       [4, 5, 12],
    "B_JS_attack":         [4],
    "C_shellcode":         [4, 5],
    "D_structural_anomaly":[],    # Handled by pikepdf's normalising save
    "E_phishing_uri":      [3, 9],
    "F_metadata_attack":   [1],
    "G_form_xfa":          [10, 11],
    "H_embedded_object":   [5],
    "UNKNOWN":             [4, 5],  # Conservative: check JS and embedded paths
}

DISARM_STEP_NAMES: Dict[int, str] = {
    1:  "Metadata sanitisation",
    3:  "Link removal",
    4:  "JavaScript/ActionScript removal",
    5:  "Embedded content removal",
    9:  "Trigger and action removal",
    10: "AcroForm removal",
    11: "XFA removal",
    12: "PDF function removal",
}


# ---------------------------------------------------------------------------
# Explainer
# ---------------------------------------------------------------------------

@dataclass
class RuleExplanation:
    name: str
    category: str
    category_description: str
    source: str
    cve_refs: List[str]
    disarm_steps: List[int]
    disarm_step_names: List[str]
    string_count: int
    condition: str
    tags: List[str]
    impact: Optional[str]

    def to_dict(self) -> dict:
        return {
            "rule_name":            self.name,
            "category":             self.category,
            "category_description": self.category_description,
            "source_repository":    self.source,
            "cve_references":       self.cve_refs,
            "disarm_steps":         self.disarm_steps,
            "disarm_step_names":    self.disarm_step_names,
            "string_patterns":      self.string_count,
            "condition":            self.condition,
            "tags":                 self.tags,
            "impact":               self.impact,
        }


class YaraExplainer:
    """
    Generates a complete explainability document for all YARA rules,
    suitable for inclusion in an academic paper's methodology section.
    """

    def __init__(self, rules: List[YaraRule]):
        self.rules = rules

    @classmethod
    def from_file(cls, rules_path: str) -> "YaraExplainer":
        parser = YaraRuleParser()
        rules = parser.parse_file(rules_path)
        return cls(rules)

    def _get_source(self, rule: YaraRule) -> str:
        """Determine which open-source repository this rule comes from."""
        if rule.name in RULE_SOURCES:
            return RULE_SOURCES[rule.name]
        if "decodedPDF" in rule.tags or "decodedOnly" in rule.tags:
            return "jsunpackn"
        for prefix in LPART_PREFIXES:
            if rule.name.startswith(prefix):
                return "LPART/static_file_analysis"
        if any(rule.name.startswith(p) for p in ["EK", "PDF raw", "PDF"]):
            return "YARA-Rules/Maldoc_PDF"
        return "LPART/static_file_analysis"  # default for PDF-specific rules

    def _get_cves(self, rule: YaraRule) -> List[str]:
        """Extract CVE references from rule metadata."""
        cves = []
        ref = rule.meta.get("ref", "")
        for cve in ["CVE-" + x for x in
                    __import__("re").findall(r'CVE-(\d{4}-\d+)', ref, __import__("re").IGNORECASE)]:
            cves.append(cve)
        # Also extract from rule name
        import re
        for m in re.finditer(r'CVE[_-](\d{4})[_-](\d+)', rule.name, re.IGNORECASE):
            cve = f"CVE-{m.group(1)}-{m.group(2)}"
            if cve not in cves:
                cves.append(cve)
        return cves

    def explain_all(self) -> List[RuleExplanation]:
        explanations = []
        for rule in self.rules:
            category = rule.category
            disarm_steps = DISARM_STEP_MAP.get(category, [])
            explanations.append(RuleExplanation(
                name=rule.name,
                category=category,
                category_description=CATEGORY_DESCRIPTIONS.get(category, "Unknown"),
                source=self._get_source(rule),
                cve_refs=self._get_cves(rule),
                disarm_steps=disarm_steps,
                disarm_step_names=[DISARM_STEP_NAMES.get(s, f"Step {s}") for s in disarm_steps],
                string_count=len(rule.strings),
                condition=rule.condition.strip()[:120],
                tags=rule.tags,
                impact=rule.meta.get("impact"),
            ))
        return explanations

    def generate_report(self) -> dict:
        """
        Full explainability report structured for academic use.
        Answers: How were the YARA rules developed? What does each detect?
        """
        explanations = self.explain_all()

        # ── Category statistics ──────────────────────────────────────────────
        cat_counter = Counter(e.category for e in explanations)
        source_counter = Counter(e.source for e in explanations)
        cve_count = sum(1 for e in explanations if e.cve_refs)

        # ── Category → disarm step mapping ──────────────────────────────────
        cat_to_steps: Dict[str, List[int]] = {}
        for cat, steps in DISARM_STEP_MAP.items():
            cat_to_steps[cat] = steps

        return {
            "provenance": {
                "description": (
                    "The 187 YARA rules in this project are sourced from "
                    "6 open-source repositories cited in the paper (Section V-A, "
                    "references [57]–[61]). No rules were written from scratch — "
                    "all rules represent community-validated threat intelligence."
                ),
                "sources": {
                    "jsunpackn": {
                        "url": "http://jsunpack.jeek.org/",
                        "focus": "JavaScript PDF exploits via CVE-specific API calls",
                        "modifier": "decodedPDF — fires on decoded stream content",
                        "count": source_counter.get("jsunpackn", 0),
                    },
                    "LPART/static_file_analysis": {
                        "url": "https://github.com/lprat/static_file_analysis/pdf.yar",
                        "focus": "Core PDF structural/behavioral indicators",
                        "count": source_counter.get("LPART/static_file_analysis", 0),
                    },
                    "InQuest/yara-rules": {
                        "url": "https://github.com/InQuest/yara-rules",
                        "focus": "Embedded executables, XDP-PDFs, IQY files",
                        "count": source_counter.get("InQuest/yara-rules", 0),
                    },
                    "TyLabs/quicksand": {
                        "url": "https://github.com/tylabs/quicksand/quicksand_pdf.yara",
                        "focus": "Exploit kit detection (BlackHole, Phoenix, Bleeding Life)",
                        "count": source_counter.get("TyLabs/quicksand", 0),
                    },
                    "ditekshen/detection": {
                        "url": "https://github.com/ditekshen/detection",
                        "focus": "Shellcode hash patterns, general malware",
                        "count": source_counter.get("ditekshen/detection", 0),
                    },
                    "YARA-Rules/Maldoc_PDF": {
                        "url": "https://github.com/Yara-Rules/rules/maldocs/Maldoc_PDF.yar",
                        "focus": "Malicious document patterns",
                        "count": source_counter.get("YARA-Rules/Maldoc_PDF", 0),
                    },
                },
            },
            "taxonomy": {
                "description": (
                    "Rules are classified into 8 attack categories (A–H). "
                    "Each category maps to one or more disarm steps from Table 2 of the paper."
                ),
                "categories": {
                    cat: {
                        "description":   CATEGORY_DESCRIPTIONS.get(cat, "Unknown"),
                        "rule_count":    cat_counter.get(cat, 0),
                        "disarm_steps":  DISARM_STEP_MAP.get(cat, []),
                        "disarm_step_names": [
                            DISARM_STEP_NAMES.get(s, f"Step {s}")
                            for s in DISARM_STEP_MAP.get(cat, [])
                        ],
                    }
                    for cat in sorted(cat_counter.keys())
                },
            },
            "statistics": {
                "total_rules_loaded": len(self.rules),
                "rules_with_cve":     cve_count,
                "rules_by_category":  dict(cat_counter),
                "rules_by_source":    dict(source_counter),
                "total_string_patterns": sum(len(r.strings) for r in self.rules),
            },
            "rules": [e.to_dict() for e in explanations],
        }

    def print_summary(self) -> None:
        """Print human-readable summary to stdout."""
        report = self.generate_report()
        stats = report["statistics"]

        print(f"\n{'='*64}")
        print(f"  YARA Rule Explainability Summary")
        print(f"{'='*64}")
        print(f"  Total rules loaded:    {stats['total_rules_loaded']}")
        print(f"  CVE-mapped rules:      {stats['rules_with_cve']}")
        print(f"  Total string patterns: {stats['total_string_patterns']}")

        print(f"\n  Rules by source:")
        for src, cnt in sorted(stats["rules_by_source"].items(), key=lambda x: -x[1]):
            print(f"    {src:<35} {cnt:>3} rules")

        print(f"\n  Rules by category (→ disarm steps):")
        for cat, info in report["taxonomy"]["categories"].items():
            steps = ", ".join(f"Step {s}" for s in info["disarm_steps"]) or "structural normalisation"
            print(f"    [{cat}] {info['rule_count']:>3} rules  →  {steps}")
            print(f"       {info['description']}")

        print(f"\n  Category → Table 2 attack vector mapping:")
        mappings = [
            ("A_CVE_exploit",       "Embedded Content + JS + Functions",    "5, 4, 12"),
            ("B_JS_attack",         "Dynamic Resources and Scripts",         "4"),
            ("C_shellcode",         "Embedded Content + Scripts",            "4, 5"),
            ("D_structural_anomaly","(normalised by pikepdf save)",          "—"),
            ("E_phishing_uri",      "Links + Triggers and Actions",          "3, 9"),
            ("F_metadata_attack",   "Metadata",                              "1"),
            ("G_form_xfa",          "AcroForms + XFA",                       "10, 11"),
            ("H_embedded_object",   "Embedded Content",                      "5"),
        ]
        print(f"    {'Category':<25} {'Table 2 Attack Vector':<35} {'Disarm Steps'}")
        print(f"    {'-'*25} {'-'*35} {'-'*12}")
        for cat, vector, steps in mappings:
            print(f"    {cat:<25} {vector:<35} {steps}")
        print()
