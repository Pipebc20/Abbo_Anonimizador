"""Interfaz visual de demostración (etapa de pruebas / Beta 1) para Abbo.

Consume el servicio modular `AbboAnonymizerService` (listo para FastAPI) y
muestra en tres vistas claras el flujo completo con datos ficticios:
1. Texto original (prueba)
2. Texto enviado a la IA (anonimizado con códigos)
3. Texto reidentificado / recuperado (para el usuario autorizado)
"""

from __future__ import annotations

import tkinter as tk
from datetime import datetime
from tkinter import messagebox, ttk

from abbo_anonymizer import AbboAnonymizerService

CASOS_PRUEBA = ["CASO-001", "CASO-002", "CASO-003"]

# Textos jurídicos 100% ficticios (nunca datos reales)
TEXTOS_EJEMPLO = [
    "María González, con cédula 52.123.456, presentó demanda de divorcio contra Pedro Ramírez en Neiva.",
    "En seguimiento al expediente, María González aportó nuevas pruebas y citó nuevamente a Pedro Ramírez.",
    "La empresa Inversiones Andes S.A.S., NIT 900.123.456-7, demandó a Carlos Pérez por incumplimiento de contrato.",
    "El señor Luis Herrera, C.C. 1075234567, reside en la Calle 45 #12-30 de Neiva y tiene dos hijos menores.",
]


class AbboDemoApp:
    """Ventana de demostración para validar anonimización y reidentificación por caso."""

    def __init__(self, root: tk.Tk, service: AbboAnonymizerService | None = None) -> None:
        self.root = root
        self.service = service or AbboAnonymizerService()
        self._last_anonymized_text = ""

        self.root.title("Abbo [Prototipo / Etapa de Pruebas] — Demo de Anonimización")
        self.root.geometry("1080x780")
        self.root.minsize(880, 640)

        self._build_ui()
        self.selector_ejemplo.current(0)
        self.cargar_ejemplo()

    def _build_ui(self) -> None:
        marco = ttk.Frame(self.root, padding=12)
        marco.pack(fill="both", expand=True)
        marco.columnconfigure(0, weight=1)
        marco.rowconfigure(4, weight=1)
        marco.rowconfigure(6, weight=1)

        # Banner discreto de etapa de pruebas / prototipo
        banner = tk.Frame(
            marco,
            bg="#FFF8E1",
            highlightbackground="#E6C260",
            highlightthickness=1,
            padx=10,
            pady=6,
        )
        banner.grid(row=0, column=0, sticky="ew", pady=(0, 8))
        tk.Label(
            banner,
            text=(
                "ETAPA DE PRUEBAS / PROTOTIPO (BETA 1) — Demo con datos 100% ficticios. "
                "Los nombres se reemplazan por códigos (ej. P-482) consistentes por expediente "
                "(case_id); el mapeo real se cifra con AES-256 en el servicio y nunca se envía a la IA."
            ),
            bg="#FFF8E1",
            fg="#5C4400",
            font=("Segoe UI", 9, "bold"),
            wraplength=1020,
            justify="left",
        ).pack(anchor="w")

        # Controles de caso y ejemplos ficticios
        controles = ttk.Frame(marco)
        controles.grid(row=1, column=0, sticky="ew", pady=(0, 8))
        controles.columnconfigure(3, weight=1)

        ttk.Label(controles, text="Expediente (case_id):").grid(row=0, column=0, sticky="w")
        self.caso_var = tk.StringVar(value=CASOS_PRUEBA[0])
        self.selector_caso = ttk.Combobox(
            controles,
            textvariable=self.caso_var,
            values=CASOS_PRUEBA,
            width=14,
        )
        self.selector_caso.grid(row=0, column=1, padx=(6, 14), sticky="w")
        self.selector_caso.bind("<<ComboboxSelected>>", lambda _e: self.limpiar_resultados())

        ttk.Label(controles, text="Ejemplo ficticio:").grid(row=0, column=2, sticky="w")
        self.selector_ejemplo = ttk.Combobox(
            controles,
            state="readonly",
            values=[f"{i + 1}. {texto[:65]}..." for i, texto in enumerate(TEXTOS_EJEMPLO)],
        )
        self.selector_ejemplo.grid(row=0, column=3, padx=(6, 0), sticky="ew")
        self.selector_ejemplo.bind("<<ComboboxSelected>>", self.cargar_ejemplo)

        # Vista 1: Texto original (prueba)
        ttk.Label(
            marco,
            text="1. Texto original (prueba — permanece en entorno local)",
            font=("Segoe UI", 9, "bold"),
        ).grid(row=2, column=0, sticky="w")
        self.entrada = tk.Text(marco, height=4, wrap="word", font=("Segoe UI", 10))
        self.entrada.grid(row=3, column=0, sticky="ew", pady=(2, 8))

        # Tabla de entidades detectadas
        marco_tabla = ttk.LabelFrame(
            marco,
            text="Entidades detectadas y código asignado (vista local autorizada)",
            padding=6,
        )
        marco_tabla.grid(row=4, column=0, sticky="nsew", pady=(0, 8))
        marco_tabla.columnconfigure(0, weight=1)
        marco_tabla.rowconfigure(0, weight=1)

        self.tabla = ttk.Treeview(
            marco_tabla,
            columns=("tipo", "valor", "codigo", "confianza"),
            show="headings",
            height=6,
        )
        self.tabla.heading("tipo", text="Tipo")
        self.tabla.heading("valor", text="Valor detectado")
        self.tabla.heading("codigo", text="Código asignado")
        self.tabla.heading("confianza", text="Confianza")
        self.tabla.column("tipo", width=140)
        self.tabla.column("valor", width=380)
        self.tabla.column("codigo", width=140, anchor="center")
        self.tabla.column("confianza", width=90, anchor="center")
        self.tabla.grid(row=0, column=0, sticky="nsew")

        barra = ttk.Scrollbar(marco_tabla, orient="vertical", command=self.tabla.yview)
        barra.grid(row=0, column=1, sticky="ns")
        self.tabla.configure(yscrollcommand=barra.set)

        # Botones de acción
        barra_botones = ttk.Frame(marco)
        barra_botones.grid(row=5, column=0, pady=(0, 8))
        ttk.Button(
            barra_botones,
            text="Analizar y probar flujo completo",
            command=self.analizar,
        ).pack(side="left", padx=4)
        ttk.Button(
            barra_botones,
            text="Simular respuesta IA con códigos",
            command=self.simular_respuesta_ia,
        ).pack(side="left", padx=4)
        ttk.Button(
            barra_botones,
            text="Reiniciar memoria del caso",
            command=self.reiniciar_caso,
        ).pack(side="left", padx=4)

        # Vistas 2 y 3 en paralelo para comparación rápida
        panel_salidas = ttk.Frame(marco)
        panel_salidas.grid(row=6, column=0, sticky="nsew")
        panel_salidas.columnconfigure(0, weight=1)
        panel_salidas.columnconfigure(1, weight=1)
        panel_salidas.rowconfigure(1, weight=1)

        ttk.Label(
            panel_salidas,
            text="2. Texto enviado a la IA (anonimizado con códigos)",
            font=("Segoe UI", 9, "bold"),
        ).grid(row=0, column=0, sticky="w", padx=(0, 6))
        self.salida_ia = tk.Text(
            panel_salidas,
            height=7,
            wrap="word",
            font=("Segoe UI", 10),
            state="disabled",
            background="#EEF4FF",
        )
        self.salida_ia.grid(row=1, column=0, sticky="nsew", padx=(0, 6), pady=(2, 0))

        ttk.Label(
            panel_salidas,
            text="3. Texto reidentificado / recuperado (solo usuario autorizado)",
            font=("Segoe UI", 9, "bold"),
        ).grid(row=0, column=1, sticky="w", padx=(6, 0))
        self.salida_reidentificada = tk.Text(
            panel_salidas,
            height=7,
            wrap="word",
            font=("Segoe UI", 10),
            state="disabled",
            background="#EEF9F1",
        )
        self.salida_reidentificada.grid(row=1, column=1, sticky="nsew", padx=(6, 0), pady=(2, 0))

        # Barra de estado sin datos sensibles
        self.estado = ttk.Label(marco, text="", foreground="#555555")
        self.estado.grid(row=7, column=0, sticky="w", pady=(8, 0))

        self.entrada.bind(
            "<<Modified>>",
            lambda _e: (self.entrada.edit_modified(False), self.limpiar_resultados()),
        )
        self.root.bind("<Control-Return>", lambda _e: self.analizar())

    def _set_readonly_text(self, widget: tk.Text, content: str) -> None:
        widget.config(state="normal")
        widget.delete("1.0", "end")
        widget.insert("1.0", content)
        widget.config(state="disabled")

    def _get_case_id(self) -> str | None:
        case_id = self.caso_var.get().strip()
        if not case_id:
            messagebox.showwarning("Caso vacío", "Indica un identificador de expediente (case_id).")
            return None
        return case_id

    def limpiar_resultados(self) -> None:
        self._last_anonymized_text = ""
        self.tabla.delete(*self.tabla.get_children())
        self._set_readonly_text(self.salida_ia, "")
        self._set_readonly_text(self.salida_reidentificada, "")
        self.estado.config(
            text="Listo para probar. Presiona 'Analizar y probar flujo completo' (o Ctrl+Enter)."
        )

    def cargar_ejemplo(self, _event=None) -> None:
        self.entrada.delete("1.0", "end")
        self.entrada.insert("1.0", TEXTOS_EJEMPLO[self.selector_ejemplo.current()])
        self.limpiar_resultados()

    def analizar(self) -> None:
        case_id = self._get_case_id()
        if case_id is None:
            return

        texto = self.entrada.get("1.0", "end").strip()
        if not texto:
            messagebox.showwarning("Texto vacío", "Escribe o elige un texto ficticio para analizar.")
            return

        resultado = self.service.anonymize(case_id=case_id, text=texto)
        payload_ia = resultado.to_ai_payload()
        reidentificado = self.service.reidentify(case_id=case_id, text=payload_ia["text"])

        self._last_anonymized_text = payload_ia["text"]

        self.tabla.delete(*self.tabla.get_children())
        for det in resultado.detections:
            valor_local = texto[det.start : det.end]
            self.tabla.insert(
                "",
                "end",
                values=(det.entity_type, valor_local, det.token, f"{det.score:.2f}"),
            )

        self._set_readonly_text(self.salida_ia, payload_ia["text"])
        self._set_readonly_text(self.salida_reidentificada, reidentificado)

        hora = datetime.now().strftime("%H:%M:%S")
        tokens_activos = len(self.service.get_case_tokens(case_id))
        self.estado.config(
            text=(
                f"Análisis {hora} | Caso '{case_id}' | {len(resultado.detections)} detección(es) "
                f"| {tokens_activos} código(s) activos cifrados en el caso."
            )
        )

    def simular_respuesta_ia(self) -> None:
        case_id = self._get_case_id()
        if case_id is None:
            return
        if not self._last_anonymized_text:
            self.analizar()
            if not self._last_anonymized_text:
                return

        respuesta_ia_simulada = (
            "Respuesta simulada de la IA (solo leyó códigos):\n"
            f"Con base en el relato \"{self._last_anonymized_text}\", "
            "se recomienda verificar la legitimación de las partes y los soportes del caso."
        )
        reidentificada = self.service.reidentify(case_id=case_id, text=respuesta_ia_simulada)

        self._set_readonly_text(self.salida_ia, respuesta_ia_simulada)
        self._set_readonly_text(self.salida_reidentificada, reidentificada)
        self.estado.config(
            text=(
                f"Simulación IA completada para '{case_id}': la IA solo usó códigos y la vista "
                "autorizada recuperó los datos reales."
            )
        )

    def reiniciar_caso(self) -> None:
        case_id = self._get_case_id()
        if case_id is None:
            return
        self.service.clear_case(case_id)
        self.limpiar_resultados()
        self.estado.config(
            text=f"Memoria cifrada reiniciada para '{case_id}'. El próximo análisis generará códigos nuevos."
        )


def main() -> None:
    ventana = tk.Tk()
    AbboDemoApp(ventana)
    ventana.mainloop()


if __name__ == "__main__":
    main()
