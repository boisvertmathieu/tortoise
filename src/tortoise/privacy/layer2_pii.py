"""Layer 2 — Structured & contextual bilingual (FR/EN) PII redaction.

Combines:
- Microsoft Presidio (when installed)
- GLiNER multilingual zero-shot NER or spaCy FR/EN models (when installed locally)
- Built-in deterministic algorithmic PII engine (Luhn PAN, Luhn Canadian SIN,
  MOD-97 IBAN, US SSN, email, phone, IP, postal code, contextual FR/EN names/DOB/addresses)
"""

from __future__ import annotations

import importlib.util
import re
from typing import Any

from tortoise.models import RedactionHit
from tortoise.privacy.checksums import (
    is_valid_canadian_sin,
    is_valid_iban,
    is_valid_pan,
    is_valid_us_ssn,
)

# Regex candidates validated algorithmically before flagging
_PAN_CANDIDATE_RE = re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")
_SIN_CANDIDATE_RE = re.compile(r"(?<!\d)(\d{3}[-\s]\d{3}[-\s]\d{3})(?!\d)")
_SIN_CONTEXT_RE = re.compile(
    r"(?i)\b(?:sin|nas|social[_\s]*insurance(?:[_\s]*number)?|num[eé]ro[_\s]*d['’]?assurance[_\s]*sociale)\b[\"']?\s*[:=#]?\s*[\"']?(\d{3}[-\s]?\d{3}[-\s]?\d{3})(?!\d)[\"']?"
)
_SSN_CANDIDATE_RE = re.compile(r"(?<!\d)(\d{3}-\d{2}-\d{4})(?!\d)")
_IBAN_CANDIDATE_RE = re.compile(r"\b([A-Z]{2}\d{2}(?:[ -]?[A-Z0-9]{4}){2,7}(?:[ -]?[A-Z0-9]{1,4})?)\b")

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_PHONE_RE = re.compile(
    r"(?<!\w)(?:\+?1[-.\s]?)?(?:\(\d{3}\)|\d{3})[-.\s]\d{3}[-.\s]\d{4}(?!\w)"
)
_IPV4_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b"
)
_CA_POSTAL_RE = re.compile(
    r"\b[ABCEGHJ-NPRSTVXY]\d[ABCEGHJ-NPRSTV-Z][ -]?\d[ABCEGHJ-NPRSTV-Z]\d\b",
    re.IGNORECASE,
)
_DOB_CONTEXT_RE = re.compile(
    r"(?i)(\b(?:dob|date[_\s]*(?:of[_\s]*)?birth|birth[_\s]*date|born\s+on|date[_\s]*(?:de[_\s]*)?naissance|n[eé]e?\s+le)\b[\"']?\s*[:=]?\s*[\"']?)"
    r"(\d{4}[-/]\d{2}[-/]\d{2}|\d{2}[-/]\d{2}[-/]\d{4}|\d{1,2}\s+(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec|janv|f[eé]vr|avr|mai|juin|juil|ao[uû]t|d[eé]c)[a-z.]*\s+\d{4})([\"']?)"
)
# Contextual bilingual FR/EN person name patterns (honors accented French characters & JSON fields)
_NAME_WORD = r"[A-ZÀ-ÖØ-Þ][a-zà-öø-ÿ'-]{1,24}(?:-[A-ZÀ-ÖØ-Þ][a-zà-öø-ÿ'-]{1,24})?"
_PERSON_CONTEXT_RE = re.compile(
    rf"(?i)(\b(?:client|customer|titulaire|utilisateur|employ[eé]|patient|applicant|contact|nom|pr[eé]nom|name|full[_\s]*name|client[_\s]*name|customer[_\s]*name|owner|author)\b[\"']?\s*[:=]\s*[\"']?)"
    rf"(?!\[REDACTED_)([A-Za-zÀ-ÖØ-öø-ÿ'-]{{2,24}}(?:\s+[A-Za-zÀ-ÖØ-öø-ÿ'-]{{2,24}}){{1,2}})([\"']?)"
)
_SINGLE_NAME_CONTEXT_RE = re.compile(
    rf"((?i:\b(?:pr[eé]nom|first[_\s]*name|last[_\s]*name|given[_\s]*name|family[_\s]*name|surname|nom[_\s]*de[_\s]*famille|nom[_\s]*client|nom)\b)[\"']?\s*[:=]\s*[\"']?)"
    rf"(?!\[REDACTED_)({_NAME_WORD})([\"']?)"
)
_HONORIFIC_PERSON_RE = re.compile(
    rf"\b(?:M\.|Mme\.?|Mlle\.?|Mr\.?|Mrs\.?|Ms\.?|Dr\.?|Me\.?)\s+({_NAME_WORD}(?:\s+{_NAME_WORD}){{0,2}})"
)
_ADDRESS_RE = re.compile(
    r"(?i)\b\d{1,6}\s+(?:rue|avenue|ave\.?|boulevard|boul\.?|blvd\.?|chemin|ch\.?|rang|place|all[eé]e|impasse|street|st\.?|road|rd\.?|drive|dr\.?|lane|ln\.?|way|court|ct\.?)\s+[A-Za-zÀ-ÖØ-öø-ÿ0-9' -]{2,40}(?:,\s*(?:apt|app|suite|unit|#)\.?\s*[A-Za-z0-9-]+)?"
)

# Localhost / documentation / RFC-5737 IPs safe to retain in technical stacktraces
_SAFE_IPS = {"127.0.0.1", "0.0.0.0", "255.255.255.255"}


def has_presidio() -> bool:
    return importlib.util.find_spec("presidio_analyzer") is not None


def has_gliner() -> bool:
    return importlib.util.find_spec("gliner") is not None


def has_spacy() -> bool:
    return importlib.util.find_spec("spacy") is not None


class PIIRedactor:
    """Reusable Layer 2 PII redactor caching optional heavy NLP engines across sessions."""

    def __init__(self, policy: dict[str, Any]) -> None:
        self.policy = policy
        self.engines_cfg = policy.get("engines", {})
        self._presidio_analyzer: Any = None
        self._gliner_model: Any = None
        self._spacy_models: list[tuple[str, Any]] = []
        self._initialized = False
        self.active_optional_engines: list[str] = []
        self.missing_required_engines: list[str] = []

    def _init_optional_engines(self) -> None:
        if self._initialized:
            return
        self._initialized = True

        require_presidio = bool(self.engines_cfg.get("require_presidio", False))
        if has_presidio():
            try:
                from presidio_analyzer import AnalyzerEngine  # type: ignore[import-not-found]

                configured_langs = [str(x) for x in self.engines_cfg.get("languages", ["en"])]
                nlp_engine = self._build_presidio_nlp_engine(configured_langs)
                if nlp_engine is not None:
                    self._presidio_analyzer = AnalyzerEngine(
                        nlp_engine=nlp_engine,
                        supported_languages=configured_langs,
                    )
                else:
                    self._presidio_analyzer = AnalyzerEngine()
                self.active_optional_engines.append("presidio")
            except Exception:  # noqa: BLE001
                if require_presidio:
                    self.missing_required_engines.append("presidio (initialization failed)")
        elif require_presidio:
            self.missing_required_engines.append("presidio-analyzer")

        ner_backend = str(self.engines_cfg.get("ner_backend", "auto")).lower()
        if ner_backend in ("auto", "gliner") and has_gliner():
            try:
                from gliner import GLiNER  # type: ignore[import-not-found]

                model_name = str(
                    self.engines_cfg.get("gliner_model", "urchade/gliner_multi_pii-v1")
                )
                local_only = bool(self.engines_cfg.get("gliner_local_only", True))
                self._gliner_model = GLiNER.from_pretrained(
                    model_name, local_files_only=local_only
                )
                self.active_optional_engines.append("gliner")
            except Exception:  # noqa: BLE001
                self._gliner_model = None

        if (
            self._gliner_model is None
            and ner_backend in ("auto", "spacy")
            and has_spacy()
        ):
            try:
                import spacy  # type: ignore[import-not-found]

                for model_name in self.engines_cfg.get(
                    "spacy_models", ["en_core_web_lg", "fr_core_news_lg"]
                ):
                    try:
                        nlp = spacy.load(str(model_name))
                        self._spacy_models.append((str(model_name), nlp))
                    except Exception:  # noqa: BLE001
                        continue
                if self._spacy_models:
                    self.active_optional_engines.append("spacy")
            except Exception:  # noqa: BLE001
                pass

    def _build_presidio_nlp_engine(self, languages: list[str]) -> Any:
        """Build a multilingual Presidio NlpEngine when matching local spaCy models exist."""
        if not has_spacy():
            return None
        try:
            import spacy.util  # type: ignore[import-not-found]
            from presidio_analyzer.nlp_engine import NlpEngineProvider  # type: ignore[import-not-found]

            configured_models = [
                str(m) for m in self.engines_cfg.get("spacy_models", ["en_core_web_lg", "fr_core_news_lg"])
            ]
            models_spec: list[dict[str, str]] = []
            for lang in languages:
                candidates = [m for m in configured_models if m.startswith(f"{lang}_")] + [
                    f"{lang}_core_web_lg",
                    f"{lang}_core_news_lg",
                    f"{lang}_core_web_sm",
                    f"{lang}_core_news_sm",
                ]
                chosen = next((c for c in candidates if spacy.util.is_package(c)), None)
                if chosen:
                    models_spec.append({"lang_code": lang, "model_name": chosen})
            if not models_spec:
                return None
            provider = NlpEngineProvider(
                nlp_configuration={"nlp_engine_name": "spacy", "models": models_spec}
            )
            return provider.create_engine()
        except Exception:  # noqa: BLE001
            return None

    def redact(
        self, text: str, location: str = ""
    ) -> tuple[str, list[RedactionHit], list[str], list[str]]:
        """Run Layer 2 PII detection & redaction."""
        self._init_optional_engines()
        hits: list[RedactionHit] = []
        engines_used = list(self.active_optional_engines) + ["builtin_pii_bilingual"]
        redacted = text

        # 2A. Critical financial & government identifiers with algorithmic validation
        redacted, crit_hits = self._redact_critical_identifiers(redacted, location)
        hits.extend(crit_hits)

        # 2B. Optional Microsoft Presidio pass
        if self._presidio_analyzer is not None:
            redacted, p_hits = self._run_presidio(redacted, location)
            hits.extend(p_hits)

        # 2C. Optional GLiNER / spaCy multilingual NER pass
        if self._gliner_model is not None:
            redacted, g_hits = self._run_gliner(redacted, location)
            hits.extend(g_hits)
        elif self._spacy_models:
            redacted, s_hits = self._run_spacy(redacted, location)
            hits.extend(s_hits)

        # 2D. Built-in structured & contextual FR/EN PII pass (defense-in-depth)
        redacted, std_hits = self._redact_structured_and_contextual(redacted, location)
        hits.extend(std_hits)

        return redacted, hits, engines_used, list(self.missing_required_engines)

    def _redact_critical_identifiers(
        self, text: str, location: str
    ) -> tuple[str, list[RedactionHit]]:
        hits: list[RedactionHit] = []
        out = text

        # 1. Credit card PAN (Luhn validated)
        def _pan_repl(match: re.Match[str]) -> str:
            val = match.group(0)
            if is_valid_pan(val):
                hits.append(
                    RedactionHit(
                        layer="layer2_pii",
                        entity_type="CREDIT_CARD_PAN",
                        severity="critical",
                        replacement="[REDACTED_PAN]",
                        detector="builtin_luhn_pan",
                        location=location,
                        action="quarantined",
                    )
                )
                return "[REDACTED_PAN]"
            return val

        out = _PAN_CANDIDATE_RE.sub(_pan_repl, out)

        # 2. IBAN (MOD-97 validated)
        def _iban_repl(match: re.Match[str]) -> str:
            val = match.group(1)
            if is_valid_iban(val):
                hits.append(
                    RedactionHit(
                        layer="layer2_pii",
                        entity_type="IBAN",
                        severity="critical",
                        replacement="[REDACTED_IBAN]",
                        detector="builtin_mod97_iban",
                        location=location,
                        action="quarantined",
                    )
                )
                return "[REDACTED_IBAN]"
            return val

        out = _IBAN_CANDIDATE_RE.sub(_iban_repl, out)

        # 3. Canadian SIN / NAS (contextual first, then formatted Luhn check)
        def _sin_ctx_repl(match: re.Match[str]) -> str:
            full = match.group(0)
            num = match.group(1)
            if is_valid_canadian_sin(num):
                hits.append(
                    RedactionHit(
                        layer="layer2_pii",
                        entity_type="CA_SIN",
                        severity="critical",
                        replacement="[REDACTED_SIN]",
                        detector="builtin_luhn_sin",
                        location=location,
                        action="quarantined",
                    )
                )
                return full.replace(num, "[REDACTED_SIN]")
            return full

        out = _SIN_CONTEXT_RE.sub(_sin_ctx_repl, out)

        def _sin_fmt_repl(match: re.Match[str]) -> str:
            val = match.group(1)
            if is_valid_canadian_sin(val):
                hits.append(
                    RedactionHit(
                        layer="layer2_pii",
                        entity_type="CA_SIN",
                        severity="critical",
                        replacement="[REDACTED_SIN]",
                        detector="builtin_luhn_sin",
                        location=location,
                        action="quarantined",
                    )
                )
                return "[REDACTED_SIN]"
            return val

        out = _SIN_CANDIDATE_RE.sub(_sin_fmt_repl, out)

        # 4. US SSN (SSA rules)
        def _ssn_repl(match: re.Match[str]) -> str:
            val = match.group(1)
            if is_valid_us_ssn(val):
                hits.append(
                    RedactionHit(
                        layer="layer2_pii",
                        entity_type="US_SSN",
                        severity="critical",
                        replacement="[REDACTED_SSN]",
                        detector="builtin_us_ssn",
                        location=location,
                        action="quarantined",
                    )
                )
                return "[REDACTED_SSN]"
            return val

        out = _SSN_CANDIDATE_RE.sub(_ssn_repl, out)
        return out, hits

    def _redact_structured_and_contextual(
        self, text: str, location: str
    ) -> tuple[str, list[RedactionHit]]:
        hits: list[RedactionHit] = []
        out = text

        def _apply_simple(
            pattern: re.Pattern[str], entity: str, replacement: str, severity: str = "medium"
        ) -> None:
            nonlocal out
            matches = list(pattern.finditer(out))
            if not matches:
                return
            out = pattern.sub(replacement, out)
            for _ in matches:
                hits.append(
                    RedactionHit(
                        layer="layer2_pii",
                        entity_type=entity,
                        severity=severity,
                        replacement=replacement,
                        detector="builtin_pii_bilingual",
                        location=location,
                    )
                )

        _apply_simple(_EMAIL_RE, "EMAIL_ADDRESS", "[REDACTED_EMAIL]", "medium")
        _apply_simple(_PHONE_RE, "PHONE_NUMBER", "[REDACTED_PHONE]", "medium")
        _apply_simple(_CA_POSTAL_RE, "POSTAL_CODE", "[REDACTED_POSTAL_CODE]", "medium")
        _apply_simple(_ADDRESS_RE, "STREET_ADDRESS", "[REDACTED_ADDRESS]", "high")

        # IPv4 (preserve safe localhost/loopback)
        def _ip_repl(match: re.Match[str]) -> str:
            val = match.group(0)
            if val in _SAFE_IPS:
                return val
            hits.append(
                RedactionHit(
                    layer="layer2_pii",
                    entity_type="IP_ADDRESS",
                    severity="medium",
                    replacement="[REDACTED_IP]",
                    detector="builtin_pii_bilingual",
                    location=location,
                )
            )
            return "[REDACTED_IP]"

        out = _IPV4_RE.sub(_ip_repl, out)

        # Contextual Date of Birth (FR/EN + JSON)
        dob_matches = list(_DOB_CONTEXT_RE.finditer(out))
        if dob_matches:
            out = _DOB_CONTEXT_RE.sub(r"\1[REDACTED_DOB]\3", out)
            for _ in dob_matches:
                hits.append(
                    RedactionHit(
                        layer="layer2_pii",
                        entity_type="DATE_OF_BIRTH",
                        severity="high",
                        replacement="[REDACTED_DOB]",
                        detector="builtin_pii_bilingual",
                        location=location,
                    )
                )

        # Contextual person names (FR/EN + JSON)
        person_matches = list(_PERSON_CONTEXT_RE.finditer(out))
        if person_matches:
            out = _PERSON_CONTEXT_RE.sub(r"\1[REDACTED_PERSON]\3", out)
            for _ in person_matches:
                hits.append(
                    RedactionHit(
                        layer="layer2_pii",
                        entity_type="PERSON_NAME",
                        severity="high",
                        replacement="[REDACTED_PERSON]",
                        detector="builtin_pii_bilingual",
                        location=location,
                    )
                )

        single_person_matches = list(_SINGLE_NAME_CONTEXT_RE.finditer(out))
        if single_person_matches:
            out = _SINGLE_NAME_CONTEXT_RE.sub(r"\1[REDACTED_PERSON]\3", out)
            for _ in single_person_matches:
                hits.append(
                    RedactionHit(
                        layer="layer2_pii",
                        entity_type="PERSON_NAME",
                        severity="high",
                        replacement="[REDACTED_PERSON]",
                        detector="builtin_pii_bilingual",
                        location=location,
                    )
                )

        hon_matches = list(_HONORIFIC_PERSON_RE.finditer(out))
        if hon_matches:
            out = _HONORIFIC_PERSON_RE.sub("[REDACTED_PERSON]", out)
            for _ in hon_matches:
                hits.append(
                    RedactionHit(
                        layer="layer2_pii",
                        entity_type="PERSON_NAME",
                        severity="high",
                        replacement="[REDACTED_PERSON]",
                        detector="builtin_pii_bilingual",
                        location=location,
                    )
                )

        return out, hits

    def _run_presidio(
        self, text: str, location: str
    ) -> tuple[str, list[RedactionHit]]:
        hits: list[RedactionHit] = []
        if not text.strip():
            return text, hits

        languages = list(self.engines_cfg.get("languages", ["en"]))
        spans: list[tuple[int, int, str]] = []
        for lang in languages:
            try:
                results = self._presidio_analyzer.analyze(
                    text=text,
                    language=str(lang),
                    score_threshold=0.65,
                )
                for res in results:
                    spans.append((int(res.start), int(res.end), str(res.entity_type)))
            except Exception:  # noqa: BLE001
                continue

        if not spans:
            return text, hits

        return self._apply_spans(text, spans, "presidio", location)

    def _run_gliner(
        self, text: str, location: str
    ) -> tuple[str, list[RedactionHit]]:
        if not text.strip():
            return text, []
        labels = [
            "person",
            "address",
            "email",
            "phone number",
            "credit card",
            "bank account",
            "social security number",
            "date of birth",
        ]
        try:
            entities = self._gliner_model.predict_entities(text, labels, threshold=0.55)
        except Exception:  # noqa: BLE001
            return text, []

        spans: list[tuple[int, int, str]] = []
        for ent in entities:
            label = str(ent.get("label", "PII")).upper().replace(" ", "_")
            spans.append((int(ent["start"]), int(ent["end"]), label))
        return self._apply_spans(text, spans, "gliner", location)

    def _run_spacy(
        self, text: str, location: str
    ) -> tuple[str, list[RedactionHit]]:
        if not text.strip():
            return text, []
        spans: list[tuple[int, int, str]] = []
        for _, nlp in self._spacy_models:
            try:
                doc = nlp(text)
                for ent in doc.ents:
                    if ent.label_ in ("PER", "PERSON", "LOC", "GPE"):
                        mapped = "PERSON_NAME" if ent.label_ in ("PER", "PERSON") else "LOCATION"
                        spans.append((ent.start_char, ent.end_char, mapped))
            except Exception:  # noqa: BLE001
                continue
        return self._apply_spans(text, spans, "spacy", location)

    def _apply_spans(
        self,
        text: str,
        spans: list[tuple[int, int, str]],
        detector: str,
        location: str,
    ) -> tuple[str, list[RedactionHit]]:
        if not spans:
            return text, []

        # Deduplicate & merge overlapping spans, preserving highest-priority spans
        spans.sort(key=lambda item: (item[0], -(item[1] - item[0])))
        merged: list[tuple[int, int, str]] = []
        for start, end, etype in spans:
            if start < 0 or end <= start or end > len(text):
                continue
            segment = text[start:end]
            # Avoid corrupting already-redacted placeholders
            if segment.startswith("[REDACTED_") and segment.endswith("]"):
                continue
            if merged and start < merged[-1][1]:
                continue
            merged.append((start, end, etype))

        hits: list[RedactionHit] = []
        out_parts: list[str] = []
        cursor = 0
        for start, end, etype in merged:
            out_parts.append(text[cursor:start])
            placeholder = f"[REDACTED_{etype}]"
            out_parts.append(placeholder)
            cursor = end
            severity = (
                "critical"
                if etype in ("CREDIT_CARD", "CREDIT_CARD_PAN", "IBAN_CODE", "US_SSN", "CA_SIN")
                else "high"
            )
            hits.append(
                RedactionHit(
                    layer="layer2_pii",
                    entity_type=etype,
                    severity=severity,
                    replacement=placeholder,
                    detector=detector,
                    location=location,
                    action="quarantined" if severity == "critical" else "redacted",
                )
            )
        out_parts.append(text[cursor:])
        return "".join(out_parts), hits
