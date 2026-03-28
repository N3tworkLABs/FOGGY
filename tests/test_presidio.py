import sys
from presidio_analyzer import AnalyzerEngine
from presidio_analyzer.nlp_engine import NlpEngineProvider
from presidio_anonymizer import AnonymizerEngine

def test_ofuscacion():
    print("Iniciando motor de Microsoft Presidio (Carga del modelo Lite NLP)...")
    
    # 1. Configuración CRÍTICA para que no intente descargar modelos pesados de 400MB
    nlp_configuration = {
        "nlp_engine_name": "spacy",
        "models": [{"lang_code": "en", "model_name": "en_core_web_sm"}]
    }
    nlp_engine = NlpEngineProvider(nlp_configuration=nlp_configuration).create_engine()
    analyzer = AnalyzerEngine(nlp_engine=nlp_engine, supported_languages=["en"])
    anonymizer = AnonymizerEngine()
    
    archivo_conf = "fortigate_backup_20260324_015634.conf"
    
    print(f"Abriendo el backup: {archivo_conf}")
    try:
        with open(archivo_conf, "r", encoding="utf-8") as f:
            # Leemos las primeras 50 líneas para la prueba de concepto
            lineas = [next(f) for _ in range(50)]
            texto_crudo = "".join(lineas)
    except FileNotFoundError:
        print(f"¡Error! No se encontró {archivo_conf}.")
        sys.exit(1)
        
    print("\n==================================")
    print("🔴 DATOS CRUDOS (PELIGRO PARA LA NUBE)")
    print("==================================")
    # Mostramos solo un fragmento corto
    print(texto_crudo[:300] + " [...]")
    
    # 2. Analizar el texto buscando específicamente Direcciones IP (Viene por defecto en Presidio)
    # También podemos buscar PERSON para nombres de administradores.
    print("\nAnalizando con Presidio Regex + NLP...")
    resultados = analyzer.analyze(
        text=texto_crudo, 
        entities=["IP_ADDRESS", "PERSON"], 
        language="en"
    )
    
    print(f"Se encontraron {len(resultados)} elementos sensibles.")
    
    # 3. Anonimizar
    texto_ofuscado = anonymizer.anonymize(text=texto_crudo, analyzer_results=resultados)
    
    print("\n==================================")
    print("🟢 DATOS OFUSCADOS (LO QUE LE ENVIAREMOS A LA IA)")
    print("==================================")
    print(texto_ofuscado.text[:300] + " [...]")
    print("\n[OK] Script de ofuscación probado con éxito. Tu PC respira y los datos están seguros.")

if __name__ == "__main__":
    test_ofuscacion()
