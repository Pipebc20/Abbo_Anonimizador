import tkinter as tk
from datetime import datetime
from tkinter import ttk, messagebox

from presidio_analyzer import AnalyzerEngine, RecognizerRegistry, Pattern, PatternRecognizer
from presidio_analyzer.nlp_engine import NlpEngineProvider
from presidio_anonymizer import AnonymizerEngine

# 1. Motor de lenguaje en español
config = {
    "nlp_engine_name": "spacy",
    "models": [{"lang_code": "es", "model_name": "es_core_news_md"}],
}
nlp_engine = NlpEngineProvider(nlp_configuration=config).create_engine()

# 2. Registro de reconocedores
registry = RecognizerRegistry(supported_languages=["es"])
registry.load_predefined_recognizers(nlp_engine=nlp_engine, languages=["es"])

# 3. Reconocedores propios para Colombia (la cédula y el NIT no vienen incluidos)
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

analyzer = AnalyzerEngine(
    nlp_engine=nlp_engine,
    registry=registry,
    supported_languages=["es"],
)
anonymizer = AnonymizerEngine()

# 4. Textos jurídicos inventados (nunca datos reales)
textos = [
    "María González, con cédula 52.123.456, presentó demanda de divorcio contra Pedro Ramírez en Neiva.",
    "La empresa Inversiones Andes S.A.S., NIT 900.123.456-7, demandó a Carlos Pérez por incumplimiento de contrato.",
    "El señor Luis Herrera, C.C. 1075234567, reside en la Calle 45 #12-30 de Neiva y tiene dos hijos menores.",
]


# 5. Ventana con tkinter
def analizar():
    texto = entrada.get("1.0", "end").strip()
    if not texto:
        messagebox.showwarning("Texto vacío", "Escribe o elige un texto para analizar.")
        return

    resultados = analyzer.analyze(text=texto, language="es")

    tabla.delete(*tabla.get_children())
    for r in sorted(resultados, key=lambda x: x.start):
        tabla.insert("", "end", values=(r.entity_type, texto[r.start:r.end], f"{r.score:.2f}"))

    anonimizado = anonymizer.anonymize(text=texto, analyzer_results=resultados).text
    salida.config(state="normal")
    salida.delete("1.0", "end")
    salida.insert("1.0", anonimizado)
    salida.config(state="disabled")

    hora = datetime.now().strftime("%H:%M:%S")
    estado.config(text=f"Análisis completado a las {hora}: {len(resultados)} dato(s) detectado(s).")


def limpiar_resultados():
    tabla.delete(*tabla.get_children())
    salida.config(state="normal")
    salida.delete("1.0", "end")
    salida.config(state="disabled")
    estado.config(text="Texto sin analizar. Presiona el botón para analizarlo.")


def cargar_ejemplo(_event=None):
    entrada.delete("1.0", "end")
    entrada.insert("1.0", textos[selector.current()])
    limpiar_resultados()


ventana = tk.Tk()
ventana.title("Abbo - Anonimización de textos jurídicos")
ventana.geometry("900x620")

marco = ttk.Frame(ventana, padding=12)
marco.pack(fill="both", expand=True)
marco.columnconfigure(0, weight=1)
marco.rowconfigure(3, weight=1)

# Selector de ejemplos
fila_ejemplos = ttk.Frame(marco)
fila_ejemplos.grid(row=0, column=0, sticky="ew", pady=(0, 6))
ttk.Label(fila_ejemplos, text="Ejemplo:").pack(side="left")
selector = ttk.Combobox(
    fila_ejemplos, state="readonly", width=60,
    values=[f"{i + 1}. {t[:60]}..." for i, t in enumerate(textos)],
)
selector.pack(side="left", padx=6, fill="x", expand=True)
selector.bind("<<ComboboxSelected>>", cargar_ejemplo)

# Texto original (editable)
ttk.Label(marco, text="Texto original:").grid(row=1, column=0, sticky="w")
entrada = tk.Text(marco, height=5, wrap="word", font=("Segoe UI", 10))
entrada.grid(row=2, column=0, sticky="ew")

# Tabla de entidades detectadas
marco_tabla = ttk.LabelFrame(marco, text="Detectado", padding=6)
marco_tabla.grid(row=3, column=0, sticky="nsew", pady=8)
marco_tabla.columnconfigure(0, weight=1)
marco_tabla.rowconfigure(0, weight=1)

tabla = ttk.Treeview(marco_tabla, columns=("tipo", "valor", "confianza"), show="headings")
tabla.heading("tipo", text="Tipo")
tabla.heading("valor", text="Valor detectado")
tabla.heading("confianza", text="Confianza")
tabla.column("tipo", width=150)
tabla.column("valor", width=450)
tabla.column("confianza", width=90, anchor="center")
tabla.grid(row=0, column=0, sticky="nsew")
barra = ttk.Scrollbar(marco_tabla, orient="vertical", command=tabla.yview)
barra.grid(row=0, column=1, sticky="ns")
tabla.configure(yscrollcommand=barra.set)

# Texto anonimizado (solo lectura)
ttk.Label(marco, text="Texto anonimizado:").grid(row=4, column=0, sticky="w")
salida = tk.Text(marco, height=5, wrap="word", font=("Segoe UI", 10), state="disabled", background="#f4f4f4")
salida.grid(row=5, column=0, sticky="ew")

ttk.Button(marco, text="Analizar y anonimizar", command=analizar).grid(row=6, column=0, pady=(10, 0))

# Mensaje de estado para confirmar cada análisis
estado = ttk.Label(marco, text="", foreground="#555555")
estado.grid(row=7, column=0, pady=(6, 0))

# Si se edita el texto, los resultados anteriores dejan de ser válidos
entrada.bind("<<Modified>>", lambda e: (entrada.edit_modified(False), limpiar_resultados()))

# Ctrl+Enter también analiza
ventana.bind("<Control-Return>", lambda e: analizar())

# Arranca con el primer ejemplo cargado (sin analizar todavía)
selector.current(0)
cargar_ejemplo()

ventana.mainloop()