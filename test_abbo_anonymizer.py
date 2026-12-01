"""Pruebas unitarias y de integración para Abbo (etapa Beta 1).

Usa exclusivamente datos ficticios/sintéticos y no imprime datos sensibles ni llaves.
"""

from __future__ import annotations

import re
import tkinter as tk
import unittest

from cryptography.exceptions import InvalidTag
from presidio_analyzer import RecognizerResult

from Presidio import AbboDemoApp
from abbo_anonymizer import (
    AES256InMemoryVault,
    AbboAnonymizerService,
    create_presidio_analyzer,
)

PERSON_TOKEN_RE = re.compile(r"^P-\d{3}$")


class _StubAnalyzer:
    """Analizador determinista ligero para probar colisiones sin sobrecarga de NLP."""

    def __init__(self, entities_by_text: dict[str, list[RecognizerResult]]) -> None:
        self._entities_by_text = entities_by_text

    def analyze(self, text: str, language: str = "es") -> list[RecognizerResult]:
        return list(self._entities_by_text.get(text, []))


class AbboUnitTests(unittest.TestCase):
    def test_aes256_vault_encrypts_mapping_and_isolates_aad(self) -> None:
        vault = AES256InMemoryVault()
        secret_name = "Nombre Ficticio Uno"
        vault.save_mapping(
            "CASO-A",
            {
                "forward": {f"PERSON::{secret_name.casefold()}": "P-123"},
                "reverse": {"P-123": secret_name},
            },
        )

        record = vault.get_encrypted_record("CASO-A")
        self.assertIsNotNone(record)
        nonce, ciphertext = record  # type: ignore[misc]
        self.assertEqual(len(nonce), 12)
        self.assertNotIn(secret_name.encode("utf-8"), ciphertext)
        self.assertNotIn("P-123".encode("utf-8"), ciphertext)
        self.assertNotIn(secret_name, repr(vault))

        # Cifrado autenticado ligado al `case_id` (AAD): no debe descifrar bajo otro caso
        with self.assertRaises(InvalidTag):
            vault._aead.decrypt(nonce, ciphertext, b"CASO-B")

    def test_no_person_code_collisions_within_same_case(self) -> None:
        names = [f"Persona Ficticia {i}" for i in range(60)]
        text = ", ".join(names)
        spans: list[RecognizerResult] = []
        cursor = 0
        for name in names:
            start = text.index(name, cursor)
            end = start + len(name)
            spans.append(RecognizerResult("PERSON", start, end, 0.9))
            cursor = end

        service = AbboAnonymizerService(analyzer=_StubAnalyzer({text: spans}))
        result = service.anonymize("CASO-COLISION", text)

        tokens = [det.token for det in result.detections]
        self.assertEqual(len(tokens), 60)
        self.assertEqual(len(set(tokens)), 60)
        for token in tokens:
            self.assertRegex(token, PERSON_TOKEN_RE)

    def test_reidentify_does_not_corrupt_partial_substrings(self) -> None:
        text = "Ana Ficticia firmó el anexo."
        analyzer = _StubAnalyzer({text: [RecognizerResult("PERSON", 0, 12, 0.9)]})
        service = AbboAnonymizerService(analyzer=analyzer)

        res = service.anonymize("CASO-SUB", text)
        token = res.detections[0].token
        digits = token.split("-")[1]

        ai_text = f"{token} revisó el radicado CP-{digits}0."
        recovered = service.reidentify("CASO-SUB", ai_text)
        self.assertEqual(recovered, f"Ana Ficticia revisó el radicado CP-{digits}0.")


class AbboPresidioIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.shared_analyzer = create_presidio_analyzer()

    def setUp(self) -> None:
        self.service = AbboAnonymizerService(analyzer=self.shared_analyzer)

    def test_colombian_legal_text_anonymize_and_reidentify_cycle(self) -> None:
        texto = (
            "María González, con cédula 52.123.456, presentó demanda de divorcio "
            "contra Pedro Ramírez en Neiva."
        )
        res = self.service.anonymize("CASO-001", texto)
        payload = res.to_ai_payload()

        self.assertEqual(set(payload.keys()), {"case_id", "text"})
        self.assertNotIn("María González", payload["text"])
        self.assertNotIn("Pedro Ramírez", payload["text"])
        self.assertNotIn("52.123.456", payload["text"])

        person_tokens = [d.token for d in res.detections if d.entity_type == "PERSON"]
        self.assertEqual(len(person_tokens), 2)
        for tok in person_tokens:
            self.assertRegex(tok, PERSON_TOKEN_RE)
        self.assertEqual(len(set(person_tokens)), 2)

        cedula_tokens = [d.token for d in res.detections if d.entity_type == "CO_CEDULA"]
        self.assertEqual(len(cedula_tokens), 1)

        recovered = self.service.reidentify("CASO-001", payload["text"])
        self.assertEqual(recovered, texto)

    def test_consistency_across_messages_in_same_case_and_case_isolation(self) -> None:
        msg1 = "María González presentó acción contra Pedro Ramírez."
        msg2 = "En audiencia posterior, María González ratificó los hechos frente a Pedro Ramírez."

        res1 = self.service.anonymize("CASO-101", msg1)
        res2 = self.service.anonymize("CASO-101", msg2)

        map1 = {msg1[d.start : d.end]: d.token for d in res1.detections if d.entity_type == "PERSON"}
        map2 = {msg2[d.start : d.end]: d.token for d in res2.detections if d.entity_type == "PERSON"}

        self.assertEqual(map1["María González"], map2["María González"])
        self.assertEqual(map1["Pedro Ramírez"], map2["Pedro Ramírez"])

        # Aislamiento estricto: otro caso no debe reidentificar tokens de CASO-101
        ai_reply = f"Se analizó la declaración de {map1['María González']}."
        leaked = self.service.reidentify("CASO-OTRO", ai_reply)
        self.assertEqual(leaked, ai_reply)
        self.assertNotIn("María González", leaked)

        # El caso correcto sí recupera el nombre real
        authorized = self.service.reidentify("CASO-101", ai_reply)
        self.assertEqual(authorized, "Se analizó la declaración de María González.")

    def test_nit_and_cc_overlap_prioritization(self) -> None:
        texto_nit = (
            "La empresa Inversiones Andes S.A.S., NIT 900.123.456-7, "
            "demandó a Carlos Pérez por incumplimiento de contrato."
        )
        res_nit = self.service.anonymize("CASO-NIT", texto_nit)
        types_nit = [d.entity_type for d in res_nit.detections]
        self.assertIn("CO_NIT", types_nit)
        self.assertIn("PERSON", types_nit)
        self.assertNotIn("900.123.456-7", res_nit.anonymized_text)
        self.assertIn("NIT [NIT_1]", res_nit.anonymized_text)
        self.assertEqual(self.service.reidentify("CASO-NIT", res_nit.anonymized_text), texto_nit)

        texto_cc = "El señor Luis Herrera, C.C. 1075234567, reside en Neiva."
        res_cc = self.service.anonymize("CASO-CC", texto_cc)
        types_cc = [d.entity_type for d in res_cc.detections]
        self.assertIn("CO_CEDULA", types_cc)
        self.assertNotIn("1075234567", res_cc.anonymized_text)
        self.assertIn("C.C. [CEDULA_1]", res_cc.anonymized_text)
        self.assertEqual(self.service.reidentify("CASO-CC", res_cc.anonymized_text), texto_cc)

    def test_tkinter_demo_three_views_smoke(self) -> None:
        try:
            root = tk.Tk()
        except tk.TclError as exc:
            self.skipTest(f"Tkinter no disponible en este entorno: {exc}")

        try:
            root.withdraw()
            app = AbboDemoApp(root, service=self.service)
            app.analizar()

            original = app.entrada.get("1.0", "end").strip()
            enviado_ia = app.salida_ia.get("1.0", "end").strip()
            recuperado = app.salida_reidentificada.get("1.0", "end").strip()

            self.assertTrue(original)
            self.assertTrue(enviado_ia)
            self.assertNotIn("María González", enviado_ia)
            self.assertEqual(recuperado, original)
            self.assertGreaterEqual(len(app.tabla.get_children()), 3)

            app.simular_respuesta_ia()
            sim_ia = app.salida_ia.get("1.0", "end").strip()
            sim_rec = app.salida_reidentificada.get("1.0", "end").strip()
            self.assertNotIn("María González", sim_ia)
            self.assertIn("María González", sim_rec)

            app.reiniciar_caso()
            self.assertEqual(self.service.get_case_tokens("CASO-001"), [])
        finally:
            root.destroy()


if __name__ == "__main__":
    unittest.main()
