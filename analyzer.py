import xml.etree.ElementTree as ET
import json
import http.server
import socketserver
import functools
import os
import google.generativeai as genai
from dotenv import load_dotenv

GEMINI_API_KEY = None
def carregar_vuln_db(db_file="vulnerabilities.json"):
    """Carrega a base de dados de vulnerabilidades de um arquivo JSON."""
    try:
        with open(db_file, 'r', encoding='utf-8') as f:
            return json.load(f)
    except FileNotFoundError:
        print(f"Aviso: Arquivo da base de dados '{db_file}' não encontrado. Nenhuma vulnerabilidade será mapeada.")
        return {}
    except json.JSONDecodeError:
        print(f"Aviso: Erro ao decodificar o arquivo JSON '{db_file}'. Verifique a sintaxe.")
        return {}

def buscar_vulns_com_ia(servico, versao):
    """Busca vulnerabilidades usando a API do Gemini como fallback."""
    global GEMINI_API_KEY
    if not GEMINI_API_KEY:
        print("Aviso: Chave da API do Gemini não configurada. Pulando busca com IA.")
        return []

    try:
        print(f"-> Nenhuma vulnerabilidade local encontrada para {servico} {versao}. Consultando IA...")
        model = genai.GenerativeModel('gemini-pro')
        prompt = f"""
        Para o serviço '{servico}' na versão '{versao}', liste até 2 possíveis vulnerabilidades conhecidas em formato de lista JSON.
        Siga estritamente este formato para cada item da lista:
        {{
          "cve": "CVE-XXXX-XXXX ou nome comum",
          "attack_type": "Breve nome do tipo de ataque",
          "description": "Uma descrição concisa da vulnerabilidade.",
          "metasploit_modules": ["modulo/exemplo/1", "modulo/exemplo/2"]
        }}
        Se não houver vulnerabilidades conhecidas ou se a informação não for confiável, retorne uma lista JSON vazia: [].
        """
        response = model.generate_content(prompt)
        cleaned_response = response.text.strip().replace("```json", "").replace("```", "")
        vulns_ia = json.loads(cleaned_response)
        
        for vuln in vulns_ia:
            vuln['source'] = 'Gemini AI'
        return vulns_ia
    except Exception as e:
        print(f"Erro ao consultar a API do Gemini: {e}")
        return []

def buscar_vulnerabilidades(servico, versao, vuln_db):
    """Busca vulnerabilidades na base de dados (vuln_db) para um serviço e versão."""
    servico = servico.lower().strip()
    versao = versao.lower().strip()
    vulnerabilidades_encontradas = []

    for db_servico, versoes in vuln_db.items():
        if db_servico in servico:
            for db_versao, vulns in versoes.items():
                if versao.startswith(db_versao):
                    for vuln in vulns:
                        vuln['source'] = 'Local Database'
                    vulnerabilidades_encontradas.extend(vulns)
    return vulnerabilidades_encontradas

def analisar_nmap(xml_file):
    """
    Analisa um arquivo XML do Nmap, busca por vulnerabilidades conhecidas e
    retorna um dicionário estruturado com os resultados.
    """
    # Carrega a base de dados de vulnerabilidades a cada chamada para refletir mudanças no JSON.
    vuln_db = carregar_vuln_db()

    try:
        tree = ET.parse(xml_file)
        root = tree.getroot()
    except FileNotFoundError:
        return {"error": f"Arquivo de scan '{xml_file}' não encontrado."}
    except ET.ParseError:
        return {"error": f"Erro ao parsear o arquivo XML '{xml_file}'. Verifique se o formato é válido."}

    resultados_finais = {}

    for host in root.findall("host"):
        for port in host.findall(".//port"):
            service_elem = port.find("service")
            if service_elem is None:
                continue

            # Prioriza 'product' para o nome do serviço, senão usa 'name'
            servico = service_elem.attrib.get("product", service_elem.attrib.get("name", "")).strip()
            versao = service_elem.attrib.get("version", "").strip()
            
            # Tenta obter o sistema operacional a partir de 'extrainfo' ou 'ostype'
            extrainfo = service_elem.attrib.get("extrainfo", "").strip("() ")
            ostype = service_elem.attrib.get("ostype", "")
            sistema = extrainfo if extrainfo else ostype

            if not servico or not versao:
                continue

            vulns = buscar_vulnerabilidades(servico, versao, vuln_db)

            # Se não encontrar na base local, tenta buscar com a IA
            if not vulns:
                vulns = buscar_vulns_com_ia(servico, versao)

            if vulns:
                # Cria uma chave única para o serviço, ex: "apache_httpd_2.4.10"
                chave_servico = f"{servico.lower().replace(' ', '_')}_{versao.replace(' ', '_')}"
                
                # Adiciona ao dicionário de resultados se ainda não existir
                if chave_servico not in resultados_finais:
                    resultados_finais[chave_servico] = {
                        "version": versao,
                        "system": sistema,
                        "vulnerabilities": vulns
                    }
    return resultados_finais

class AnalysisHandler(http.server.SimpleHTTPRequestHandler):
    """
    Handler HTTP para servir os resultados da análise.
    """
    def __init__(self, *args, xml_file, **kwargs):
        self.xml_file = xml_file
        super().__init__(*args, **kwargs)

    def do_GET(self):
        if self.path == '/analysis':
            try:
                analysis_results = analisar_nmap(self.xml_file)
                
                self.send_response(200)
                self.send_header('Content-type', 'application/json; charset=utf-8')
                self.send_header('Access-Control-Allow-Origin', '*')
                self.end_headers()
                
                response_body = json.dumps(analysis_results, indent=4, ensure_ascii=False)
                self.wfile.write(response_body.encode('utf-8'))
                
            except Exception as e:
                self.send_error(500, f"Erro interno do servidor: {e}")
        else:
            self.send_response(200)
            self.send_header('Content-type', 'text/html; charset=utf-8')
            self.end_headers()
            message = """
            <html><head><title>Servidor de Análise</title></head>
            <body>
                <h1>Servidor de Análise de Vulnerabilidades</h1>
                <p>Acesse <a href="/analysis">/analysis</a> para ver os resultados da análise do Nmap em formato JSON.</p>
            </body></html>
            """
            self.wfile.write(message.encode('utf-8'))

if __name__ == "__main__":
    PORT = 8000
    XML_FILE = "scan.xml"

    # Carrega a chave da API
    load_dotenv()
    GEMINI_API_KEY = os.getenv("GOOGLE_API_KEY")
    if GEMINI_API_KEY:
        genai.configure(api_key=GEMINI_API_KEY)
        print("API do Gemini configurada com sucesso.")
    else:
        print("Aviso: GOOGLE_API_KEY não encontrada no arquivo .env. A busca por IA estará desabilitada.")

    handler = functools.partial(AnalysisHandler, xml_file=XML_FILE)

    with socketserver.TCPServer(("", PORT), handler) as httpd:
        print(f"Servidor iniciado na porta {PORT}")
        print(f"Acesse http://localhost:{PORT}/analysis para ver os resultados.")
        print("Pressione Ctrl+C para parar o servidor.")
        httpd.serve_forever()