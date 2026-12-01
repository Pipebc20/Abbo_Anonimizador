"""Módulo modular de anonimización, tokenización y reidentificación para Abbo.

Pensado para reutilizarse directamente desde FastAPI o interfaces de prueba.
Características clave:
- Motor Microsoft Presidio en español (spaCy `es_core_news_md`) + reconocedores
  locales para Colombia (`CO_CEDULA` y `CO_NIT`).
- Códigos cortos de 3 dígitos para entidades `PERSON` (p. ej. `P-482`),
  consistentes dentro de un mismo `case_id` y sin colisiones.
- Tokens reversibles para el resto de entidades detectadas (cédula, NIT, lugar, etc.).
- Mapeo reversible aislado por `case_id` y cifrado en memoria con AES-256-GCM.
"""

from __future__ import annotations

import json
import re
import secrets
from dataclasses import dataclass
from typing import Protocol

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from presidio_analyzer import (
    AnalyzerEngine,
    Pattern,
    PatternRecognizer,
    RecognizerRegistry,
    RecognizerResult,
)
from presidio_analyzer.nlp_engine import NlpEngineProvider
from pydantic import BaseModel, Field

PERSON_CODE_PATTERN = re.compile(r"\bP-\d{3}\b")
COLOMBIAN_DOMAIN_ENTITIES = frozenset({"CO_NIT", "CO_CEDULA"})
NON_ORG_ACRONYMS = frozenset({"nit", "cc", "c.c", "c.c."})

ENTITY_TOKEN_PREFIXES = {
    "CO_CEDULA": "CEDULA",
    "CO_NIT": "NIT",
    "LOCATION": "LUGAR",
    "ORGANIZATION": "ORG",
    "PHONE_NUMBER": "TEL",
    "EMAIL_ADDRESS": "CORREO",
    "DATE_TIME": "FECHA",
}


class DetectionItem(BaseModel):
    """Metadatos no sensibles de una entidad detectada en el texto."""

    entity_type: str
    token: str
    score: float = Field(ge=0.0, le=1.0)
    start: int = Field(ge=0)
    end: int = Field(ge=0)


class AnonymizeResult(BaseModel):
    """Resultado de anonimización seguro para transportar hacia capas de IA."""

    case_id: str
    anonymized_text: str
    detections: list[DetectionItem]

    def to_ai_payload(self) -> dict[str, str]:
        """Devuelve únicamente lo que puede salir hacia el modelo de IA."""
        return {
            "case_id": self.case_id,
            "text": self.anonymized_text,
        }


class CaseVaultBackend(Protocol):
    """Interfaz para almacenar mapeos cifrados por caso (memoria, Redis, DB, etc.)."""

    def load_mapping(self, case_id: str) -> dict[str, dict[str, str]]:
        """Carga el mapeo descifrado del caso o estructura vacía si no existe."""

    def save_mapping(self, case_id: str, mapping: dict[str, dict[str, str]]) -> None:
        """Cifra y guarda el mapeo del caso."""

    def delete_case(self, case_id: str) -> None:
        """Elimina el mapeo almacenado para el caso."""


@dataclass(frozen=True)
class _EncryptedBlob:
    nonce: bytes
    ciphertext: bytes


class AES256InMemoryVault:
    """Almacén en memoria aislado por `case_id` y cifrado con AES-256-GCM.

    No expone llaves ni valores reales en `repr` ni imprime registros sensibles.
    """

    def __init__(self, key: bytes | None = None) -> None:
        if key is None:
            key = AESGCM.generate_key(bit_length=256)
        if len(key) != 32:
            raise ValueError("La llave AES-256 debe tener exactamente 32 bytes.")
        self._aead = AESGCM(key)
        self._records: dict[str, _EncryptedBlob] = {}

    def __repr__(self) -> str:
        return f"AES256InMemoryVault(cases={len(self._records)})"

    def load_mapping(self, case_id: str) -> dict[str, dict[str, str]]:
        blob = self._records.get(case_id)
        if blob is None:
            return {"forward": {}, "reverse": {}}
        aad = case_id.encode("utf-8")
        plaintext = self._aead.decrypt(blob.nonce, blob.ciphertext, aad)
        data = json.loads(plaintext.decode("utf-8"))
        return {
            "forward": dict(data.get("forward", {})),
            "reverse": dict(data.get("reverse", {})),
        }

    def save_mapping(self, case_id: str, mapping: dict[str, dict[str, str]]) -> None:
        payload = json.dumps(
            {
                "forward": mapping.get("forward", {}),
                "reverse": mapping.get("reverse", {}),
            },
            ensure_ascii=False,
        ).encode("utf-8")
        nonce = secrets.token_bytes(12)
        aad = case_id.encode("utf-8")
        ciphertext = self._aead.encrypt(nonce, payload, aad)
        self._records[case_id] = _EncryptedBlob(nonce=nonce, ciphertext=ciphertext)

    def delete_case(self, case_id: str) -> None:
        self._records.pop(case_id, None)

    def has_case(self, case_id: str) -> bool:
        return case_id in self._records

    def get_encrypted_record(self, case_id: str) -> tuple[bytes, bytes] | None:
        """Devuelve `(nonce, ciphertext)` opaco para verificar cifrado en pruebas."""
        blob = self._records.get(case_id)
        if blob is None:
            return None
        return blob.nonce, blob.ciphertext


def create_presidio_analyzer() -> AnalyzerEngine:
    """Construye el motor Presidio en español con reconocedores de cédula y NIT."""
    config = {
        "nlp_engine_name": "spacy",
        "models": [{"lang_code": "es", "model_name": "es_core_news_md"}],
    }
    nlp_engine = NlpEngineProvider(nlp_configuration=config).create_engine()

    registry = RecognizerRegistry(supported_languages=["es"])
    registry.load_predefined_recognizers(nlp_engine=nlp_engine, languages=["es"])

    cedula = PatternRecognizer(
        supported_entity="CO_CEDULA",
        name="Cédula de ciudadanía colombiana",
        supported_language="es",
        patterns=[Pattern("cedula", r"\b\d{1,3}(?:\.\d{3}){1,2}\b|\b\d{6,10}\b", 0.4)],
        context=["cédula", "cedula", "c.c.", "cc", "identificación"],
    )
    nit = PatternRecognizer(
        supported_entity="CO_NIT",
        name="NIT colombiano",
        supported_language="es",
        patterns=[Pattern("nit", r"\b\d{3}\.?\d{3}\.?\d{3}-\d\b", 0.6)],
        context=["nit"],
    )
    registry.add_recognizer(cedula)
    registry.add_recognizer(nit)

    return AnalyzerEngine(
        nlp_engine=nlp_engine,
        registry=registry,
        supported_languages=["es"],
    )


def _normalize_case_id(case_id: str) -> str:
    cleaned = case_id.strip()
    if not cleaned:
        raise ValueError("`case_id` es obligatorio y no puede estar vacío.")
    return cleaned


def _normalize_entity_value(entity_type: str, raw_value: str) -> str:
    collapsed = " ".join(raw_value.split())
    if entity_type in {"CO_CEDULA", "CO_NIT", "PHONE_NUMBER"}:
        return collapsed
    return collapsed.casefold()


def _filter_false_positives(text: str, results: list[RecognizerResult]) -> list[RecognizerResult]:
    filtered: list[RecognizerResult] = []
    for item in results:
        snippet = text[item.start : item.end].strip()
        if not snippet:
            continue
        if item.entity_type == "ORGANIZATION" and snippet.casefold() in NON_ORG_ACRONYMS:
            continue
        filtered.append(item)
    return filtered


def _token_regex_part(token: str) -> str:
    escaped = re.escape(token)
    prefix = r"\b" if token[0].isalnum() else ""
    suffix = r"\b" if token[-1].isalnum() else ""
    return f"{prefix}{escaped}{suffix}"


def _resolve_overlaps(results: list[RecognizerResult]) -> list[RecognizerResult]:
    """Resuelve solapamientos priorizando reglas colombianas (`CO_NIT`, `CO_CEDULA`)."""
    ranked = sorted(
        results,
        key=lambda r: (
            1 if r.entity_type in COLOMBIAN_DOMAIN_ENTITIES else 0,
            round(r.score, 4),
            r.end - r.start,
            -r.start,
        ),
        reverse=True,
    )
    accepted: list[RecognizerResult] = []
    for candidate in ranked:
        overlaps = any(
            not (candidate.end <= existing.start or candidate.start >= existing.end)
            for existing in accepted
        )
        if not overlaps:
            accepted.append(candidate)
    return sorted(accepted, key=lambda r: r.start)


class AbboAnonymizerService:
    """Servicio reusable de anonimización/reidentificación con aislamiento por caso."""

    def __init__(
        self,
        analyzer: AnalyzerEngine | None = None,
        vault: CaseVaultBackend | None = None,
        language: str = "es",
    ) -> None:
        self._analyzer = analyzer
        self._vault = vault if vault is not None else AES256InMemoryVault()
        self._language = language

    @property
    def analyzer(self) -> AnalyzerEngine:
        if self._analyzer is None:
            self._analyzer = create_presidio_analyzer()
        return self._analyzer

    @property
    def vault(self) -> CaseVaultBackend:
        return self._vault

    def _lookup_key(self, entity_type: str, raw_value: str) -> str:
        return f"{entity_type}::{_normalize_entity_value(entity_type, raw_value)}"

    def _allocate_person_code(self, used_tokens: set[str], text: str) -> str:
        existing_in_text = set(PERSON_CODE_PATTERN.findall(text))
        forbidden = used_tokens | existing_in_text
        if len(used_tokens) >= 1000:
            raise RuntimeError("Se alcanzó el límite de 1000 códigos `P-XXX` en este caso.")

        start = secrets.randbelow(1000)
        for offset in range(1000):
            candidate = f"P-{(start + offset) % 1000:03d}"
            if candidate not in forbidden:
                return candidate
        raise RuntimeError("No hay códigos `P-XXX` disponibles sin colisión para este caso.")

    def _allocate_generic_token(self, entity_type: str, used_tokens: set[str], text: str) -> str:
        prefix = ENTITY_TOKEN_PREFIXES.get(entity_type, entity_type)
        counter = 1
        while True:
            candidate = f"[{prefix}_{counter}]"
            if candidate not in used_tokens and candidate not in text:
                return candidate
            counter += 1

    def _get_or_create_token(
        self,
        entity_type: str,
        raw_value: str,
        forward: dict[str, str],
        reverse: dict[str, str],
        text: str,
    ) -> str:
        key = self._lookup_key(entity_type, raw_value)
        if key in forward:
            return forward[key]

        used_tokens = set(reverse.keys())
        if entity_type == "PERSON":
            token = self._allocate_person_code(used_tokens, text)
        else:
            token = self._allocate_generic_token(entity_type, used_tokens, text)

        forward[key] = token
        reverse[token] = " ".join(raw_value.split())
        return token

    def anonymize(self, case_id: str, text: str) -> AnonymizeResult:
        """Detecta PII, asigna códigos consistentes por `case_id` y cifra el mapeo."""
        clean_case_id = _normalize_case_id(case_id)
        if not text:
            return AnonymizeResult(case_id=clean_case_id, anonymized_text="", detections=[])

        raw_results = self.analyzer.analyze(text=text, language=self._language)
        resolved = _resolve_overlaps(_filter_false_positives(text, raw_results))

        mapping = self._vault.load_mapping(clean_case_id)
        forward = mapping["forward"]
        reverse = mapping["reverse"]

        detections: list[DetectionItem] = []
        chunks: list[str] = []
        cursor = 0

        for entity in resolved:
            raw_value = text[entity.start : entity.end]
            token = self._get_or_create_token(
                entity_type=entity.entity_type,
                raw_value=raw_value,
                forward=forward,
                reverse=reverse,
                text=text,
            )
            chunks.append(text[cursor : entity.start])
            chunks.append(token)
            cursor = entity.end
            detections.append(
                DetectionItem(
                    entity_type=entity.entity_type,
                    token=token,
                    score=round(float(entity.score), 4),
                    start=entity.start,
                    end=entity.end,
                )
            )

        chunks.append(text[cursor:])
        if detections:
            self._vault.save_mapping(clean_case_id, {"forward": forward, "reverse": reverse})

        return AnonymizeResult(
            case_id=clean_case_id,
            anonymized_text="".join(chunks),
            detections=detections,
        )

    def reidentify(self, case_id: str, text: str) -> str:
        """Restaura tokens usando exclusivamente el mapeo cifrado del `case_id` indicado."""
        clean_case_id = _normalize_case_id(case_id)
        if not text:
            return ""

        mapping = self._vault.load_mapping(clean_case_id)
        reverse = mapping["reverse"]
        if not reverse:
            return text

        ordered_tokens = sorted(reverse.keys(), key=len, reverse=True)
        pattern = re.compile("|".join(_token_regex_part(token) for token in ordered_tokens))
        return pattern.sub(lambda match: reverse[match.group(0)], text)

    def get_case_tokens(self, case_id: str) -> list[str]:
        """Lista únicamente los códigos activos del caso (sin exponer datos reales)."""
        clean_case_id = _normalize_case_id(case_id)
        mapping = self._vault.load_mapping(clean_case_id)
        return sorted(mapping["reverse"].keys())

    def clear_case(self, case_id: str) -> None:
        """Elimina el mapeo cifrado asociado al caso."""
        self._vault.delete_case(_normalize_case_id(case_id))
