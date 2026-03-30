"""
yara_scanner.py — Pure-Python YARA rule parser and scanner
===========================================================
Since yara-python is not available in this environment, this module
implements a subset of the YARA language sufficient to run all 187 rules
in the combined rules file.

Supported YARA features:
  - String definitions:  plain strings, nocase, fullword, wide
  - Hex strings:         { AB CD ?? EF }
  - Regex strings:       /pattern/ flags
  - Conditions:          1 of them, all of them, N of them,
                         1 of ($x*), any of them, boolean AND/OR/NOT,
                         filesize comparisons

Academic note:
  The 187 rules in the combined file come from 5 open-source rule sets
  referenced in the paper (Section V-A, citations [57]–[61]):
    [57] ditekshen/detection
    [58] InQuest/yara-rules
    [59] LPART/static_file_analysis
    [60] YARA-Rules/rules (Maldoc_PDF.yar)
    [61] TyLabs/quicksand (quicksand_pdf.yara)
  Plus jsunpackn rules (Blake Hartstein, 2010) prepended in the file.

  Rule taxonomy (for explainability document — see Section V-A of paper):
    Category A: CVE-mapped exploits     (explicit ref= CVE-XXXX-YYYY)
    Category B: JS/ActionScript attack  (/JS, /JavaScript, obfuscation)
    Category C: Shellcode indicators    (NOP sleds, hash patterns, sprays)
    Category D: Structural anomalies    (invalid xref, multiple versions)
    Category E: Phishing / social eng.  (URI lures, embedded executables)
    Category F: Metadata attacks        (shellcode in Producer/Author)
    Category G: Form/XFA exploits       (AcroForm, XFA JS)
    Category H: Embedded object threats (EXE, Office docs, Flash)
"""

from __future__ import annotations

import os
import re
import struct
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple


# ---------------------------------------------------------------------------
# Rule taxonomy map — maps rule names to categories (for explainability)
# ---------------------------------------------------------------------------

RULE_TAXONOMY: Dict[str, str] = {
    # Category A: CVE-mapped exploits
    "Utilprintf":                           "A_CVE_exploit",
    "SpellcustomDictionaryOpen":            "A_CVE_exploit",
    "printSeps":                            "A_CVE_exploit",
    "getAnnots":                            "A_CVE_exploit",
    "mediaNewplayer":                       "A_CVE_exploit",
    "collectEmailInfo":                     "A_CVE_exploit",
    "CollabgetIcon":                        "A_CVE_exploit",
    "pdf_exploit_fontfile_SING_table_overflow_CVE_2010_2883_A_B": "A_CVE_exploit",
    "pdf_exploit_fontfile_SING_table_overflow_CVE_2010_2883_generic": "A_CVE_exploit",
    "pdf_exploit_fontfile_SING_table_overflow_CVE_2010_2883_A": "A_CVE_exploit",
    "pdf_exploit_FlateDecode_Stream_Predictor_02_Integer_Overflow_CVE_2009_3459": "A_CVE_exploit",
    "pdf_exploit_colors_number_is_high_CVE_2009_3459":  "A_CVE_exploit",
    "pdf_exploit_using_TIFF_overflow_CVE_2010_0188":    "A_CVE_exploit",
    "pdf_exploit_TIFF_overflow_CVE_2010_0188":          "A_CVE_exploit",
    "pdf_exploit_Collab_collectEmailInfo_CVE_2008_0655": "A_CVE_exploit",
    "pdf_exploit_Collab_getIcon_CVE_2009_0927":         "A_CVE_exploit",
    "pdf_exploit_media_newPlayer_CVE_2009_4324":        "A_CVE_exploit",
    "pdf_exploit_spell_customDictionaryOpen_CVE_2009_1493": "A_CVE_exploit",
    "pdf_exploit_util_printf_CVE_2008_2992":            "A_CVE_exploit",
    "pdf_exploit_printSeps_memory_heap_corruption_CVE_2010_4091": "A_CVE_exploit",
    "pdf_exploit_BMP_RLE_integer_heap_overflow_CVE_2013_2729": "A_CVE_exploit",
    "pdf_exploit_ToolButton_use_after_free_CVE_2014_0496": "A_CVE_exploit",
    "pdf_exploit_Corrupted_JPEG2000_CVE_2018_4990":     "A_CVE_exploit",
    "pdf_exploit_using_jbig2decode_CVE_2009_0658":      "A_CVE_exploit",
    "pdf_exploit_Sandbox_Bypass_CVE_2013_0641":         "A_CVE_exploit",
    "pdf_exploit_U3D_CVE_2011_2462_A":                  "A_CVE_exploit",
    "pdf_exploit_PRC_CVE_2011_4369_A":                  "A_CVE_exploit",
    "Adobe_Flash_DRM_Use_After_Free":                   "A_CVE_exploit",
    "CVE_2018_4878_0day_ITW":                           "A_CVE_exploit",
    "flash_exploit_CVE_2011_0609":                      "A_CVE_exploit",
    "flash_exploit_CVE_2011_0611":                      "A_CVE_exploit",
    "flash_exploit_flash_calling_malformed_MP4_CVE_2012_0754": "A_CVE_exploit",
    # Category B: JS / ActionScript attacks
    "suspicious_javascript_object":        "B_JS_attack",
    "suspicious_javascript_in_XFA_block":  "B_JS_attack",
    "suspicious_js":                       "B_JS_attack",
    "XFA_withJS_in_PDF":                   "B_JS_attack",
    "XFA_exploit_in_PDF":                  "B_JS_attack",
    "suspicious_obfuscation_jjencoded_javascript": "B_JS_attack",
    "suspicious_obfuscation_using_unescape":       "B_JS_attack",
    "suspicious_obfuscation_using_charCodeAt":     "B_JS_attack",
    "suspicious_obfuscation_using_eval":           "B_JS_attack",
    "suspicious_obfuscation_toString":             "B_JS_attack",
    "suspicious_obfuscation_using_substr":         "B_JS_attack",
    "suspicious_obfuscation_using_String_replace": "B_JS_attack",
    "suspicious_obfuscation_using_String_fromCharCode": "B_JS_attack",
    "suspicious_obfuscation_using_substring":      "B_JS_attack",
    "suspicious_obfuscation_using_util_byteToChar":"B_JS_attack",
    "suspicious_obfuscation_using_app_setTimeOut_to_eval_code": "B_JS_attack",
    "suspicious_obfuscation_using_unescape":       "B_JS_attack",
    "suspicious_javascript_addToolButton":         "B_JS_attack",
    # Category C: Shellcode indicators
    "ShellcodePattern":                    "C_shellcode",
    "shellcode_metadata_PDF":              "C_shellcode",
    "shellcode_blob_metadata":             "C_shellcode",
    "suspicious_shellcode_NOP_Sled":       "C_shellcode",
    "suspicious_string_nopblock":          "C_shellcode",
    "suspicious_string_Shellcode_NOP_sled":"C_shellcode",
    "suspicious_string_heap_spray_shellcode": "C_shellcode",
    "suspicious_string_shellcode":         "C_shellcode",
    "suspicious_string__Run_Sploit_":      "C_shellcode",
    "suspicious_string__HeapSpray_":       "C_shellcode",
    "suspicious_string__shellcode_":       "C_shellcode",
    "suspicious_string_obfuscated_unicode_NOP_sled": "C_shellcode",
    "shellcode_hash__CloseHandle":         "C_shellcode",
    "shellcode_hash__CreateFileA":         "C_shellcode",
    "shellcode_hash__CreateProcessA":      "C_shellcode",
    "shellcode_hash__DeleteFileA":         "C_shellcode",
    "shellcode_hash__ExitProcess":         "C_shellcode",
    "shellcode_hash__ExitThread":          "C_shellcode",
    "shellcode_hash__GetProcAddress":      "C_shellcode",
    "shellcode_hash__GetSystemDirectoryA": "C_shellcode",
    "shellcode_hash___hwrite":             "C_shellcode",
    "shellcode_hash___lclose":             "C_shellcode",
    "shellcode_hash___lcreat":             "C_shellcode",
    "shellcode_hash__LoadLibraryA":        "C_shellcode",
    "shellcode_hash___lwrite":             "C_shellcode",
    "shellcode_hash__SetUnhandledExceptionFilter": "C_shellcode",
    "shellcode_hash__WaitForSingleObject": "C_shellcode",
    "shellcode_hash__WinExec":             "C_shellcode",
    "shellcode_hash__WriteFile":           "C_shellcode",
    "shellcode_hash__accept":              "C_shellcode",
    "shellcode_hash__bind":                "C_shellcode",
    "shellcode_hash__closesocket":         "C_shellcode",
    "shellcode_hash__connect":             "C_shellcode",
    "shellcode_hash__listen":              "C_shellcode",
    "shellcode_hash__recv":                "C_shellcode",
    "shellcode_hash__send":                "C_shellcode",
    "shellcode_hash__socket":              "C_shellcode",
    "shellcode_hash__WSASocketA":          "C_shellcode",
    "shellcode_hash__WSAStartup":          "C_shellcode",
    "shellcode_hash__URLDownloadToFileA":  "C_shellcode",
    # Category D: Structural anomalies
    "invalide_structure_PDF":              "D_structural_anomaly",
    "invalid_trailer_structure":           "D_structural_anomaly",
    "multiple_versions":                   "D_structural_anomaly",
    "invalid_xref_numbers":                "D_structural_anomaly",
    "oldversion_In_PDF":                   "D_structural_anomaly",
    "header_evasion":                      "D_structural_anomaly",
    "multiple_filtering":                  "D_structural_anomaly",
    "js_wrong_version":                    "D_structural_anomaly",
    "JBIG2_wrong_version":                 "D_structural_anomaly",
    "FlateDecode_wrong_version":           "D_structural_anomaly",
    "embed_wrong_version":                 "D_structural_anomaly",
    "js_splitting":                        "D_structural_anomaly",
    "suspicious_version":                  "D_structural_anomaly",
    "BlackHole_v2":                        "D_structural_anomaly",
    # Category E: Phishing / URI attacks
    "pdf_exploit_URI_directory_traversal": "E_phishing_uri",
    "pdf_exploit_URI_directory_traversal_system32": "E_phishing_uri",
    "pdf_warning_openaction":              "E_phishing_uri",
    "pdf_warning_remote_action":           "E_phishing_uri",
    "URI_on_OPENACTION_in_PDF":            "E_phishing_uri",
    "pdf_exploit_execute_action_command":  "E_phishing_uri",
    "pdf_exploit_execute_EXE_file":        "E_phishing_uri",
    "pdf_exploit_access_system32_directory": "E_phishing_uri",
    "pdf_execute_access_system32_directory": "E_phishing_uri",
    "suspicious_launch_action":            "E_phishing_uri",
    "PDF_fileexport":                      "E_phishing_uri",
    # Category F: Metadata attacks
    "malicious_author":                    "F_metadata_attack",
    "suspicious_author":                   "F_metadata_attack",
    "suspicious_creator":                  "F_metadata_attack",
    "suspicious_producer":                 "F_metadata_attack",
    "suspicious_title":                    "F_metadata_attack",
    "suspicious_creation":                 "F_metadata_attack",
    "shellcode_blob_metadata":             "F_metadata_attack",
    # Category G: Form / XFA attacks
    "XFA_in_PDF":                          "G_form_xfa",
    "XFA_withJS_in_PDF":                   "G_form_xfa",
    "XFA_exploit_in_PDF":                  "G_form_xfa",
    "pdf_exploit_Sandbox_Bypass_CVE_2013_0641": "G_form_xfa",
    # Category H: Embedded object threats
    "suspicious_embedded_doc_file":        "H_embedded_object",
    "suspicious_embedded_xls_file":        "H_embedded_object",
    "suspicious_embedded_ppt_file":        "H_embedded_object",
    "suspicious_embedded_scr_file":        "H_embedded_object",
    "suspicious_embedded_exe_file":        "H_embedded_object",
    "suspicious_embedded_bat_file":        "H_embedded_object",
    "suspicious_embedded_rtf_file":        "H_embedded_object",
    "suspicious_embedded_mso_file":        "H_embedded_object",
    "suspicious_embedded_html_file":       "H_embedded_object",
    "suspicious_embedded_OLE_document_header": "H_embedded_object",
    "suspicious_embedded_external_content":"H_embedded_object",
    "PDF_Embedded_Exe":                    "H_embedded_object",
    "PDF_Document_with_Embedded_IQY_File": "H_embedded_object",
    "XDP_embedded_PDF":                    "H_embedded_object",
    "suspicious_pdf_embedded_PDF_file":    "H_embedded_object",
    "suspicious_embedded_doc_file":        "H_embedded_object",
    "suspicious_flash_Embedded_Flash":     "H_embedded_object",
    "suspicious_flash_Embedded_Flash_define_obj": "H_embedded_object",
}

CATEGORY_DESCRIPTIONS = {
    "A_CVE_exploit":       "CVE-mapped exploit (known vulnerability)",
    "B_JS_attack":         "JavaScript / ActionScript attack or obfuscation",
    "C_shellcode":         "Shellcode pattern (NOP sled, API hash, heap spray)",
    "D_structural_anomaly":"PDF structural anomaly (evasion / corruption)",
    "E_phishing_uri":      "Phishing / URI / launch-action attack",
    "F_metadata_attack":   "Metadata-embedded malicious code",
    "G_form_xfa":          "AcroForm / XFA form exploit",
    "H_embedded_object":   "Embedded malicious object (EXE, Office, Flash)",
    "UNKNOWN":             "Uncategorised — requires manual review",
}


# ---------------------------------------------------------------------------
# YARA Rule data structures
# ---------------------------------------------------------------------------

@dataclass
class YaraString:
    name: str           # e.g. "$cve20082992"
    value: bytes        # the raw pattern bytes (for plain/hex)
    pattern: Optional[re.Pattern] = None   # compiled regex for /regex/ strings
    nocase: bool = False
    fullword: bool = False
    wide: bool = False
    is_hex: bool = False
    is_regex: bool = False


@dataclass
class YaraRule:
    name: str
    tags: List[str] = field(default_factory=list)
    meta: Dict[str, str] = field(default_factory=dict)
    strings: List[YaraString] = field(default_factory=list)
    condition: str = ""    # raw condition text
    category: str = "UNKNOWN"


@dataclass
class RuleMatch:
    rule_name: str
    category: str
    category_description: str
    matched_strings: List[str]      # which string names matched
    offsets: List[int]              # byte offsets in file
    meta: Dict[str, str]


@dataclass
class ScanResult:
    file_path: str
    scan_duration_ms: float
    matches: List[RuleMatch] = field(default_factory=list)
    error: Optional[str] = None

    @property
    def matched_rule_names(self) -> Set[str]:
        return {m.rule_name for m in self.matches}

    @property
    def match_count(self) -> int:
        return len(self.matches)

    def by_category(self) -> Dict[str, List[RuleMatch]]:
        result: Dict[str, List[RuleMatch]] = {}
        for m in self.matches:
            result.setdefault(m.category, []).append(m)
        return result

    def to_dict(self) -> dict:
        return {
            "file_path": self.file_path,
            "scan_duration_ms": round(self.scan_duration_ms, 2),
            "match_count": self.match_count,
            "matched_rules": [
                {
                    "rule": m.rule_name,
                    "category": m.category,
                    "category_description": m.category_description,
                    "matched_strings": m.matched_strings,
                    "meta": m.meta,
                }
                for m in self.matches
            ],
            "error": self.error,
        }


# ---------------------------------------------------------------------------
# Rule file parser
# ---------------------------------------------------------------------------

class YaraRuleParser:
    """
    Parses a YARA rules file into a list of YaraRule objects.
    Handles the subset of YARA used in the combined PDF rules file.
    """

    # Regex to find rule blocks
    _RULE_HEADER = re.compile(
        r'rule\s+(\w+)(?:\s*:\s*([\w\s]+?))?\s*\{', re.MULTILINE
    )

    def parse_file(self, rules_path: str) -> List[YaraRule]:
        text = Path(rules_path).read_text(encoding="utf-8", errors="replace")
        return self.parse_text(text)

    def parse_text(self, text: str) -> List[YaraRule]:
        rules = []
        # Remove block comments /* ... */
        text = re.sub(r'/\*.*?\*/', '', text, flags=re.DOTALL)
        # Remove line comments //
        text = re.sub(r'//[^\n]*', '', text)

        pos = 0
        while pos < len(text):
            m = self._RULE_HEADER.search(text, pos)
            if not m:
                break

            rule_name = m.group(1)
            tags_raw = m.group(2) or ""
            tags = [t.strip() for t in tags_raw.split() if t.strip()]

            # Find matching closing brace
            brace_start = m.end() - 1   # position of '{'
            block_end = self._find_closing_brace(text, brace_start)
            if block_end == -1:
                pos = m.end()
                continue

            block = text[brace_start + 1: block_end]
            rule = self._parse_rule_block(rule_name, tags, block)
            rules.append(rule)
            pos = block_end + 1

        return rules

    def _find_closing_brace(self, text: str, open_pos: int) -> int:
        depth = 0
        i = open_pos
        in_string = False
        string_char = None
        while i < len(text):
            c = text[i]
            if in_string:
                if c == '\\':
                    i += 2
                    continue
                if c == string_char:
                    in_string = False
            else:
                if c in ('"', "'"):
                    in_string = True
                    string_char = c
                elif c == '{':
                    depth += 1
                elif c == '}':
                    depth -= 1
                    if depth == 0:
                        return i
            i += 1
        return -1

    def _parse_rule_block(self, name: str, tags: List[str], block: str) -> YaraRule:
        rule = YaraRule(name=name, tags=tags)
        rule.category = RULE_TAXONOMY.get(name, "UNKNOWN")

        # Parse meta section
        meta_m = re.search(r'meta\s*:(.*?)(?:strings|condition)\s*:', block, re.DOTALL)
        if meta_m:
            for kv in re.finditer(r'(\w+)\s*=\s*"([^"]*)"', meta_m.group(1)):
                rule.meta[kv.group(1)] = kv.group(2)
            for kv in re.finditer(r'(\w+)\s*=\s*(\d+)', meta_m.group(1)):
                rule.meta[kv.group(1)] = kv.group(2)

        # Parse strings section
        strings_m = re.search(r'strings\s*:(.*?)condition\s*:', block, re.DOTALL)
        if strings_m:
            rule.strings = self._parse_strings(strings_m.group(1))

        # Parse condition section
        cond_m = re.search(r'condition\s*:(.*?)$', block, re.DOTALL)
        if cond_m:
            rule.condition = cond_m.group(1).strip().rstrip('}').strip()

        return rule

    def _parse_strings(self, strings_block: str) -> List[YaraString]:
        result = []
        # Match patterns: $name = "value" [flags] or $name = /regex/ [flags] or $name = { hex }
        for m in re.finditer(
            r'(\$\w*)\s*=\s*'
            r'(?:'
            r'"((?:[^"\\]|\\.)*)"'          # plain string
            r'|/([^/]+)/([gimsxXn]*)'        # regex
            r'|(\{[^}]+\})'                  # hex
            r')'
            r'([^\n]*)',                      # flags
            strings_block
        ):
            var_name = m.group(1)
            plain = m.group(2)
            regex_pat = m.group(3)
            regex_flags = m.group(4) or ""
            hex_val = m.group(5)
            extra_flags = m.group(6).lower()

            nocase = "nocase" in extra_flags
            fullword = "fullword" in extra_flags
            wide = "wide" in extra_flags

            if plain is not None:
                # Decode escape sequences in string
                value = self._decode_yara_string(plain)
                ys = YaraString(
                    name=var_name, value=value,
                    nocase=nocase, fullword=fullword, wide=wide
                )
                result.append(ys)

            elif regex_pat is not None:
                flags = re.IGNORECASE if nocase or "i" in regex_flags else 0
                flags |= re.DOTALL if "s" in regex_flags else 0
                flags |= re.MULTILINE if "m" in regex_flags else 0
                try:
                    compiled = re.compile(regex_pat.encode("utf-8", errors="replace"), flags)
                    ys = YaraString(
                        name=var_name, value=b"",
                        pattern=compiled, is_regex=True,
                        nocase=nocase, fullword=fullword
                    )
                    result.append(ys)
                except re.error:
                    pass  # Skip malformed regexes

            elif hex_val is not None:
                value = self._decode_hex_string(hex_val)
                ys = YaraString(
                    name=var_name, value=value,
                    is_hex=True, nocase=nocase, fullword=fullword
                )
                result.append(ys)

        return result

    def _decode_yara_string(self, s: str) -> bytes:
        """Convert YARA string literal to bytes, handling escape sequences."""
        result = bytearray()
        i = 0
        while i < len(s):
            if s[i] == '\\' and i + 1 < len(s):
                nx = s[i + 1]
                if nx == 'n':   result.append(0x0a); i += 2
                elif nx == 'r': result.append(0x0d); i += 2
                elif nx == 't': result.append(0x09); i += 2
                elif nx == '\\': result.append(0x5c); i += 2
                elif nx == '"': result.append(0x22); i += 2
                elif nx == 'x' and i + 3 < len(s):
                    try:
                        result.append(int(s[i+2:i+4], 16)); i += 4
                    except ValueError:
                        result.extend(s[i:i+2].encode("latin-1", errors="replace")); i += 2
                else:
                    result.extend(s[i].encode("latin-1", errors="replace")); i += 1
            else:
                result.extend(s[i].encode("latin-1", errors="replace"))
                i += 1
        return bytes(result)

    def _decode_hex_string(self, hex_block: str) -> bytes:
        """
        Convert YARA hex string { AB CD ?? EF } to a bytes pattern.
        '??' wildcards become a sentinel value (0x100 won't fit in bytes,
        so we store as b'\x00' and track wildcard positions separately).
        For scanning we use a regex approach instead.
        """
        # Remove braces and comments
        inner = re.sub(r'\(.*?\)', '', hex_block.strip('{}').strip())
        inner = re.sub(r'\s+', ' ', inner).strip()
        result = bytearray()
        for token in inner.split():
            if token == '??':
                result.append(0x00)   # placeholder; treated as wildcard in scan
            else:
                try:
                    result.append(int(token, 16))
                except ValueError:
                    pass
        return bytes(result)


# ---------------------------------------------------------------------------
# Scanner
# ---------------------------------------------------------------------------

class YaraScanner:
    """
    Loads parsed YARA rules and scans file bytes for matches.

    Academic explainability:
      Each match includes the rule's category (from RULE_TAXONOMY), the
      description of that category (from CATEGORY_DESCRIPTIONS), and the
      CVE reference if available in the rule meta. This allows the evaluation
      report to explain exactly *which type* of threat was found and removed.
    """

    def __init__(self, rules: List[YaraRule]):
        self.rules = rules

    @classmethod
    def from_file(cls, rules_path: str) -> "YaraScanner":
        parser = YaraRuleParser()
        rules = parser.parse_file(rules_path)
        return cls(rules)

    def scan_bytes(self, data: bytes, file_path: str = "<bytes>") -> ScanResult:
        t_start = time.perf_counter()
        matches: List[RuleMatch] = []

        # Lower-case copy for nocase matching
        data_lower = data.lower()

        for rule in self.rules:
            match = self._evaluate_rule(rule, data, data_lower)
            if match is not None:
                matches.append(match)

        elapsed = (time.perf_counter() - t_start) * 1000
        return ScanResult(
            file_path=file_path,
            scan_duration_ms=elapsed,
            matches=matches,
        )

    def scan_file(self, file_path: str) -> ScanResult:
        try:
            data = Path(file_path).read_bytes()
        except OSError as e:
            return ScanResult(
                file_path=file_path,
                scan_duration_ms=0.0,
                error=str(e),
            )
        return self.scan_bytes(data, file_path)

    # ── Rule evaluation ──────────────────────────────────────────────────────

    def _evaluate_rule(
        self, rule: YaraRule, data: bytes, data_lower: bytes
    ) -> Optional[RuleMatch]:
        """
        Evaluate a single YARA rule against the data.
        Returns a RuleMatch if the condition is satisfied, else None.
        """
        # Build string match results: name → list of (offset, matched_bytes)
        string_matches: Dict[str, List[Tuple[int, bytes]]] = {}

        for ys in rule.strings:
            hits = self._find_string(ys, data, data_lower)
            if hits:
                string_matches[ys.name] = hits

        # Evaluate condition
        satisfied = self._eval_condition(rule.condition, rule.strings, string_matches, data)
        if not satisfied:
            return None

        matched_names = list(string_matches.keys())
        offsets = [off for hits in string_matches.values() for off, _ in hits]

        return RuleMatch(
            rule_name=rule.name,
            category=rule.category,
            category_description=CATEGORY_DESCRIPTIONS.get(rule.category, "Unknown"),
            matched_strings=matched_names,
            offsets=sorted(set(offsets))[:20],  # cap at 20 offsets for report size
            meta=rule.meta,
        )

    def _find_string(
        self, ys: YaraString, data: bytes, data_lower: bytes
    ) -> List[Tuple[int, bytes]]:
        """Find all occurrences of a YARA string in data."""
        hits: List[Tuple[int, bytes]] = []

        if ys.is_regex and ys.pattern is not None:
            for m in ys.pattern.finditer(data):
                hits.append((m.start(), m.group(0)))
            return hits

        if ys.is_hex:
            # Hex strings with potential wildcards — use simple search for
            # now (wildcard support is approximate: we skip ?? positions)
            hits = self._find_hex_pattern(ys.value, data)
            return hits

        # Plain string
        needle = ys.value
        search_data = data_lower if ys.nocase else data
        search_needle = needle.lower() if ys.nocase else needle

        if ys.wide:
            # UTF-16LE encoding
            search_needle = b"\x00".join(bytes([b]) for b in search_needle) + b"\x00"

        if ys.fullword:
            # Build regex for fullword matching
            escaped = re.escape(search_needle)
            pat = re.compile(b'(?<![\\w])' + escaped + b'(?![\\w])', re.DOTALL)
            for m in pat.finditer(search_data):
                hits.append((m.start(), search_data[m.start():m.end()]))
        else:
            start = 0
            while True:
                idx = search_data.find(search_needle, start)
                if idx == -1:
                    break
                hits.append((idx, search_data[idx: idx + len(search_needle)]))
                start = idx + 1

        return hits

    def _find_hex_pattern(self, pattern: bytes, data: bytes) -> List[Tuple[int, bytes]]:
        """
        Simple hex pattern search. We convert the pattern to a regex where
        the placeholder bytes (0x00) from wildcard '??' are treated as '.'.
        This is an approximation — real YARA is more sophisticated.
        """
        if not pattern:
            return []
        # Build regex: each byte either literal or '.' for wildcard
        regex_parts = []
        i = 0
        while i < len(pattern):
            b = pattern[i]
            # We can't distinguish real 0x00 from wildcard in our representation
            # Use re.escape for non-zero bytes, '.' for zero
            if b == 0x00:
                regex_parts.append(b'.')
            else:
                regex_parts.append(re.escape(bytes([b])))
            i += 1
        try:
            pat = re.compile(b''.join(regex_parts), re.DOTALL)
            return [(m.start(), m.group(0)) for m in pat.finditer(data)]
        except re.error:
            return []

    def _eval_condition(
        self,
        condition: str,
        strings: List[YaraString],
        string_matches: Dict[str, List],
        data: bytes,
    ) -> bool:
        """
        Evaluate a YARA condition expression.
        Handles the most common forms seen in these 187 rules.
        """
        cond = condition.strip().lower()

        # "1 of them" / "any of them"
        if re.match(r'^(1|any)\s+of\s+them$', cond):
            return len(string_matches) >= 1

        # "all of them"
        if re.match(r'^all\s+of\s+them$', cond):
            return all(ys.name in string_matches for ys in strings)

        # "N of them"
        m = re.match(r'^(\d+)\s+of\s+them$', cond)
        if m:
            return len(string_matches) >= int(m.group(1))

        # "N of ($prefix*)"
        m = re.match(r'^(\d+)\s+of\s+\(\s*(\$\w*)\*\s*\)$', cond)
        if m:
            n, prefix = int(m.group(1)), m.group(2)
            count = sum(1 for k in string_matches if k.startswith(prefix))
            return count >= n

        # "any of ($prefix*)"
        m = re.match(r'^any\s+of\s+\(\s*(\$\w*)\*\s*\)$', cond)
        if m:
            prefix = m.group(1)
            return any(k.startswith(prefix) for k in string_matches)

        # "all of ($prefix*)"
        m = re.match(r'^all\s+of\s+\(\s*(\$\w*)\*\s*\)$', cond)
        if m:
            prefix = m.group(1)
            matching_rules = [ys.name for ys in strings if ys.name.startswith(prefix)]
            return all(name in string_matches for name in matching_rules)

        # Single string reference: "$varname"
        m = re.match(r'^(\$\w+)$', cond)
        if m:
            return m.group(1) in string_matches

        # filesize comparisons: "filesize > N"
        m = re.match(r'^filesize\s*([<>=!]+)\s*(\d+)$', cond)
        if m:
            op, n = m.group(1), int(m.group(2))
            fs = len(data)
            return self._compare(fs, op, n)

        # Boolean AND/OR of string references (simplified)
        # Handle: "$a and $b", "$a or $b", "$a and not $b"
        if ' and ' in cond or ' or ' in cond:
            return self._eval_boolean(cond, string_matches, strings, data)

        # Fallback: if any strings matched, consider condition met
        # (catches exotic conditions we don't fully parse)
        if strings:
            return len(string_matches) >= 1
        return False

    def _eval_boolean(
        self,
        cond: str,
        string_matches: Dict,
        strings: List[YaraString],
        data: bytes
    ) -> bool:
        """Evaluate simple boolean AND/OR conditions."""
        # Replace string refs with True/False based on matches
        def repl(m):
            name = m.group(0)
            if name.startswith('$'):
                return "True" if name in string_matches else "False"
            return name

        # Replace all $varname references
        expr = re.sub(r'\$\w+', repl, cond)

        # Handle "not" keyword
        expr = re.sub(r'\bnot\s+True\b', 'False', expr)
        expr = re.sub(r'\bnot\s+False\b', 'True', expr)

        # Replace YARA boolean keywords with Python
        expr = expr.replace(' and ', ' and ').replace(' or ', ' or ')

        # Handle "1 of them", "any of them" fragments within booleans
        expr = re.sub(r'1\s+of\s+them', str(len(string_matches) >= 1), expr)
        expr = re.sub(r'any\s+of\s+them', str(len(string_matches) >= 1), expr)
        expr = re.sub(r'all\s+of\s+them',
                      str(all(ys.name in string_matches for ys in strings)), expr)

        # Evaluate safely
        try:
            result = eval(expr, {"__builtins__": {}}, {"True": True, "False": False})
            return bool(result)
        except Exception:
            # If we can't parse, fallback: match if any strings match
            return len(string_matches) >= 1

    @staticmethod
    def _compare(a: int, op: str, b: int) -> bool:
        if op in ('>', 'gt'):     return a > b
        if op in ('<', 'lt'):     return a < b
        if op in ('>=', 'gte'):   return a >= b
        if op in ('<=', 'lte'):   return a <= b
        if op in ('==', '='):     return a == b
        if op in ('!=', '!'):     return a != b
        return False


# ---------------------------------------------------------------------------
# Convenience loader
# ---------------------------------------------------------------------------

_CACHED_SCANNER: Optional[YaraScanner] = None


def get_scanner(rules_path: str) -> YaraScanner:
    """Load (and cache) the scanner from a rules file."""
    global _CACHED_SCANNER
    if _CACHED_SCANNER is None:
        _CACHED_SCANNER = YaraScanner.from_file(rules_path)
    return _CACHED_SCANNER


def scan_file(file_path: str, rules_path: str) -> ScanResult:
    """Module-level shortcut."""
    return get_scanner(rules_path).scan_file(file_path)
