#!/usr/bin/env python3
import requests, ipaddress, sys, time, json, re, os
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urljoin, urlparse
from bs4 import BeautifulSoup
import urllib3
from typing import List, Dict, Optional
from robot_parser import parse_robots
from js_url_parser import extract_urls_from_js
from fingerprint import fingerprint_page
from html_report import generate_html_report

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

CONFIG = {
    "timeout": 5,
    "threads": 20,
    "request_delay": 0.1,
    "user_agents": {
        "default": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
        "google": "Googlebot/2.1 (+http://www.google.com/bot.html)",
        "bing": "Bingbot/2.0 (+http://www.bing.com/bingbot.htm)"
    },
    "ua_key": "default",
    "use_robots": True,
    "exclude_robots": False,
    "dictionary_file": "webdirScan.dict",
    "ports": [80, 443, 8080, 8008, 8888, 8443],
    "headers_to_check": ["Server","VirtualRadar", "X-Powered-By", "X-AspNet-Version"],
    "max_recursion_depth": 3
}

DEFAULT_DIRS = [
    "admin", "login", "wp-admin", "backup", "test", "arg0net",
    "secret", "api", "docs", "images", "uploads", "VirtualRadar",
    "css", "js", "assets", "static", "config", "tar1090"
]

DEFAULT_FILES = [
    "robots.txt", "readme.md", "CHANGELOG.txt", "desktop.html",
    "web.config", ".env", "package.json", "index.html", "home.html"
]

INDEX_FILES = ["index.html", "index.php", "index.htm", "default.html", "default.htm", "home.html"]

CONFIG["keywords"] = [
    "password", "secret", "key", "token", "admin", "login", "credentials", "database",
    "username", "user", "pass", "pwd", "api_key", "apikey", "auth", "bearer"
]

def update_dictionary_file(new_path):
    dict_file = CONFIG["dictionary_file"]
    try:
        with open(dict_file, "r") as f:
            known = set([line.strip() for line in f if line.strip()])
    except FileNotFoundError:
        known = set()

    if new_path not in known:
        with open(dict_file, "a") as f:
            f.write(new_path + "\n")
        print(f"[+] Aggiunto al dizionario: {new_path}")

class WebScanner:
    def __init__(self, target_ua):
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": CONFIG["user_agents"][target_ua]})
        self.session.verify = False
        self.session.timeout = CONFIG["timeout"]
        self.found_200 = []
        self.visited_urls = set()
        self.robots_rules = {}

    def check_url(self, url: str, follow_redirects: bool = True) -> Optional[requests.Response]:
        if url in self.visited_urls:
            return None
        try:
            time.sleep(CONFIG["request_delay"])
            resp = self.session.get(url, allow_redirects=follow_redirects)
            self.visited_urls.add(url)
            return resp
        except requests.exceptions.RequestException:
            return None

    def scan_for_keywords(self, content: str) -> List[str]:
        found = []
        content_lower = content.lower()
        for kw in CONFIG["keywords"]:
            if kw in content_lower:
                found.append(kw)
        return list(set(found))

    def check_for_equality_operator(self, line: str) -> bool:
        return '==' in line or '===' in line

    def extract_all_values_from_equality(self, line: str) -> List[Dict]:
        results = []
        pattern = r'(\w+)\s*===\s*["\']([^"\']+)["\']'
        matches = re.findall(pattern, line)
        for match in matches:
            results.append({"key": match[0], "value": match[1], "operator": "==="})
        
        pattern2 = r'(\w+)\s*==\s*["\']([^"\']+)["\']'
        matches2 = re.findall(pattern2, line)
        for match in matches2:
            results.append({"key": match[0], "value": match[1], "operator": "=="})
        
        return results

    def grep_keywords(self, text: str) -> Dict[str, List[Dict]]:
        matches = {}
        lines = text.splitlines()
        seen_lines = {}
        
        for i, line in enumerate(lines, start=1):
            line_lower = line.lower()
            line_stripped = line.strip()
            
            has_keyword = any(kw in line_lower for kw in CONFIG["keywords"])
            
            if has_keyword:
                line_key = f"{i}:{line_stripped}"
                
                if line_key not in seen_lines:
                    seen_lines[line_key] = True
                    
                    keywords_in_line = [kw for kw in CONFIG["keywords"] if kw in line_lower]
                    
                    has_equality = self.check_for_equality_operator(line)
                    extracted_values = []
                    
                    if has_equality:
                        extracted_values = self.extract_all_values_from_equality(line)
                    
                    line_entry = {
                        "line_num": i,
                        "content": line_stripped,
                        "has_equality": has_equality,
                        "extracted_values": extracted_values,
                        "keywords_found": keywords_in_line
                    }
                    
                    for kw in keywords_in_line:
                        if kw not in matches:
                            matches[kw] = []
                        matches[kw].append(line_entry)
        
        return matches

    def should_skip(self, path: str) -> bool:
        if not CONFIG["use_robots"] or CONFIG["exclude_robots"]:
            return False
        for disallow in self.robots_rules.get("disallow", []):
            if path.startswith(disallow):
                return True
        return False

    def is_directory_listing(self, response) -> bool:
        content_type = response.headers.get("Content-Type", "")
        if "text/html" in content_type:
            text = response.text
            if "Index of /" in text or "<title>Index of" in text:
                return True
            if re.search(r'href="[^"]+/"', text) and "Parent Directory" in text:
                return True
        return False

    def extract_links_from_directory_listing(self, html_content: str, current_path: str) -> List[str]:
        links = []
        soup = BeautifulSoup(html_content, "html.parser")
        for a in soup.find_all('a', href=True):
            href = a['href']
            if href and href not in ["../", "/", "#"] and "Parent Directory" not in a.get_text():
                clean = href.split("?")[0].split("#")[0].rstrip('/')
                if clean and not clean.startswith('?'):
                    if not clean.startswith('/') and not clean.startswith('http'):
                        if current_path:
                            full_path = current_path.rstrip('/') + '/' + clean
                        else:
                            full_path = clean
                    else:
                        full_path = clean.lstrip('/')
                    links.append(full_path)
        return links

    def extract_all_urls_from_html(self, html_content: str, base_url: str, current_path: str) -> List[str]:
        """Estrae TUTTI gli URL da HTML, PHP, e qualsiasi contenuto testuale"""
        all_urls = []
        soup = BeautifulSoup(html_content, "html.parser")
        
        url_attrs = ['href', 'src', 'action', 'data-href', 'data-src', 'data-url', 
                     'data-action', 'formaction', 'codebase', 'cite', 'background',
                     'longdesc', 'profile', 'manifest', 'ping', 'poster']
        
        for tag in soup.find_all():
            for attr in url_attrs:
                if tag.has_attr(attr):
                    url = tag[attr]
                    if url and isinstance(url, str):
                        all_urls.append(url)
        
        event_handlers = ['onclick', 'onload', 'onsubmit', 'onchange', 'onfocus', 'onblur', 'onmouseover', 'onmouseout']
        
        for tag in soup.find_all():
            for event in event_handlers:
                if tag.has_attr(event):
                    js_code = tag[event]
                    if js_code:
                        urls = re.findall(r"(?:location\.href|window\.open|window\.location)\s*=\s*['\"]([^'\"]+)['\"]", js_code)
                        all_urls.extend(urls)
                        urls = re.findall(r"window\.location\s*=\s*['\"]([^'\"]+)['\"]", js_code)
                        all_urls.extend(urls)
                        urls = re.findall(r"\$\.(?:get|post|ajax)\s*\(\s*['\"]([^'\"]+)['\"]", js_code)
                        all_urls.extend(urls)
                        urls = re.findall(r"fetch\s*\(\s*['\"]([^'\"]+)['\"]", js_code)
                        all_urls.extend(urls)
                        urls = re.findall(r"\.open\s*\(\s*['\"][^'\"]+['\"]\s*,\s*['\"]([^'\"]+)['\"]", js_code)
                        all_urls.extend(urls)
                        urls = re.findall(r"['\"]([^'\"]+\.(?:php|html|asp|jsp|py|pl|cgi|js|css|png|jpg|gif|svg|ico|xml|json))['\"]", js_code)
                        all_urls.extend(urls)
        
        for form in soup.find_all('form'):
            if form.get('action'):
                all_urls.append(form['action'])
        
        for a in soup.find_all('a', href=True):
            href = a['href']
            if href and not href.startswith(('#', 'javascript:', 'mailto:', 'tel:')):
                all_urls.append(href)
        
        for link in soup.find_all('link', href=True):
            all_urls.append(link['href'])
        
        for script in soup.find_all('script', src=True):
            all_urls.append(script['src'])
        
        for img in soup.find_all('img', src=True):
            all_urls.append(img['src'])
        
        for iframe in soup.find_all('iframe', src=True):
            all_urls.append(iframe['src'])
        
        for embed in soup.find_all(['embed', 'object'], src=True):
            all_urls.append(embed['src'])
        for obj in soup.find_all('object', data=True):
            all_urls.append(obj['data'])
        
        for tag in soup.find_all():
            for attr, value in tag.attrs.items():
                if attr.startswith('data-') and isinstance(value, str):
                    if re.search(r'\.(?:php|html|asp|jsp|js|css|png|jpg|gif|svg|ico|xml|json)', value, re.IGNORECASE):
                        all_urls.append(value)
        
        text_content = html_content
        generic_patterns = [
            r'["\']([^"\']+\.(?:php|html|asp|jsp|py|pl|cgi))["\']',
            r'["\'](/?[a-zA-Z0-9_\-/]+\.(?:php|html))["\']',
            r"(?:url|path|link|redirect|forward)\s*[:=]\s*['\"]([^'\"]+)['\"]",
            r"header\s*\(\s*['\"]Location:\s*([^'\"]+)['\"]",
            r"<a\s+[^>]*href=['\"]([^'\"]+)['\"]",
            r"<form\s+[^>]*action=['\"]([^'\"]+)['\"]",
        ]
        
        for pattern in generic_patterns:
            urls = re.findall(pattern, text_content, re.IGNORECASE)
            all_urls.extend(urls)
        
        php_patterns = [
            r"(?:include|require)(?:_once)?\s*\(\s*['\"]([^'\"]+)['\"]",
            r"(?:include|require)(?:_once)?\s+['\"]([^'\"]+)['\"]",
        ]
        for pattern in php_patterns:
            includes = re.findall(pattern, text_content, re.IGNORECASE)
            all_urls.extend(includes)
        
        clean_urls = set()
        parsed_base = urlparse(base_url)
        
        for url in all_urls:
            if not url or not isinstance(url, str):
                continue
            
            url = url.strip()
            if len(url) < 2 or len(url) > 500:
                continue
            
            if url.startswith(('#', 'javascript:', 'mailto:', 'tel:', 'whatsapp:', 'skype:', 'data:', 'void(')):
                continue
            
            clean = url.split("?")[0].split("#")[0]
            
            if not clean:
                continue
            
            if any(param in url for param in ["?C=", "?O=", "?D=", "?N=", "?M=", "?S="]):
                continue
            
            parsed_url = urlparse(clean)
            
            if parsed_url.netloc and parsed_url.netloc != parsed_base.netloc:
                continue
            
            if clean.startswith("/"):
                clean = clean[1:]
            elif clean.startswith("./"):
                clean = clean[2:]
            elif clean.startswith("../"):
                parts = current_path.split('/')
                levels = clean.count('../')
                new_path = '/'.join(parts[:-levels]) if levels < len(parts) else ''
                clean = new_path + '/' + clean.replace('../', '')
                clean = clean.strip('/')
            
            if clean and len(clean) < 200 and clean not in self.visited_urls:
                clean_urls.add(clean)
        
        return list(clean_urls)

    def scan_directory(self, base_url: str, path: str, depth: int = 0) -> Dict:
        target_url = urljoin(base_url + "/", path)
        parsed_path = urlparse(target_url).path
        
        if self.should_skip(parsed_path):
            print(f"[ROBOT] Skipping {parsed_path} per robots.txt")
            return {"url": target_url, "exists": False}

        response = self.check_url(target_url)
        result = {
            "url": target_url,
            "exists": False,
            "status": None,
            "headers": {},
            "keywords": [],
            "keyword_matches": {},
            "fingerprint": {},
            "subdirs": []
        }

        if response:
            result["exists"] = True
            result["status"] = response.status_code
            result["headers"] = {k: v for k, v in response.headers.items() if k in CONFIG["headers_to_check"]}
            result["fingerprint"] = fingerprint_page(response)

            if response.status_code == 200:
                self.found_200.append(target_url)
                
                is_dir_listing = self.is_directory_listing(response)
                content_type = response.headers.get("Content-Type", "")
                is_html = "text/html" in content_type
                is_php = "php" in content_type or target_url.endswith('.php')
                
                if is_dir_listing:
                    print(f"[200] {target_url} 📁 (directory listing)")
                    print(f"      📂 Esploro il contenuto della directory...")
                    
                    dir_links = self.extract_links_from_directory_listing(response.text, path)
                    
                    if dir_links:
                        print(f"      📄 Trovati {len(dir_links)} elementi nella directory")
                        for link in dir_links[:20]:
                            if link not in self.visited_urls:
                                print(f"         → {link}")
                                result["subdirs"].append(self.scan_directory(base_url, link, depth + 1))
                    
                    for index_file in INDEX_FILES:
                        test_url = urljoin(target_url + "/", index_file)
                        if test_url not in self.visited_urls:
                            index_resp = self.check_url(test_url)
                            if index_resp and index_resp.status_code == 200:
                                print(f"      ✅ Trovato index: {index_file}")
                                result["subdirs"].append(self.scan_directory(base_url, path.rstrip('/') + "/" + index_file, depth + 1))
                                break
                
                else:
                    print(f"[200] {target_url}")
                    if is_php:
                        print(f"      🐘 File PHP rilevato")
                
                if response.text:
                    result["keywords"] = self.scan_for_keywords(response.text)
                    result["keyword_matches"] = self.grep_keywords(response.text)
                    
                    if result["keywords"]:
                        print(f"  [!] KEYWORDS trovate: {', '.join(result['keywords'])}")
                        
                        printed_lines = set()
                        for kw, matches_list in result["keyword_matches"].items():
                            for match in matches_list:
                                line_key = f"{match['line_num']}:{match['content'][:100]}"
                                if line_key not in printed_lines:
                                    printed_lines.add(line_key)
                                    
                                    if match["has_equality"] and match["extracted_values"]:
                                        content_preview = match['content'][:150] + "..." if len(match['content']) > 150 else match['content']
                                        print(f"      Line {match['line_num']}: {content_preview}")
                                        for cred in match["extracted_values"]:
                                            print(f"          🔐 {cred['key']} {cred['operator']} \"{cred['value']}\"")
                                    else:
                                        content_preview = match['content'][:120] + "..." if len(match['content']) > 120 else match['content']
                                        print(f"      Line {match['line_num']}: {content_preview}")
                
                rel_path = urlparse(target_url).path.strip("/")
                if rel_path and "/" not in rel_path and len(rel_path) < 64 and rel_path not in DEFAULT_DIRS:
                    update_dictionary_file(rel_path)

                if depth < CONFIG["max_recursion_depth"]:
                    all_extracted_urls = self.extract_all_urls_from_html(response.text, base_url, path)
                    
                    if all_extracted_urls:
                        print(f"      🔗 Trovati {len(all_extracted_urls)} nuovi URL da esplorare")
                        for url in all_extracted_urls[:15]:
                            if url not in self.visited_urls:
                                print(f"         → {url}")
                    
                    for sub_url in all_extracted_urls:
                        if sub_url and sub_url not in self.visited_urls:
                            result["subdirs"].append(self.scan_directory(base_url, sub_url, depth + 1))

                js_urls = extract_urls_from_js(response.text)
                for js_url in js_urls:
                    parsed_js = urlparse(js_url)
                    parsed_base = urlparse(base_url)
                    if not parsed_js.netloc or parsed_js.netloc == parsed_base.netloc:
                        if js_url.startswith("/"):
                            js_url = js_url[1:]
                        if js_url and js_url not in self.visited_urls:
                            result["subdirs"].append(self.scan_directory(base_url, js_url, depth + 1))

        return result

    def scan_port(self, ip: str, port: int) -> Dict:
        protocol = "https" if port in [443, 8443] else "http"
        base_url = f"{protocol}://{ip}:{port}" if port not in [80, 443] else f"{protocol}://{ip}"

        print(f"\n[SCAN] {base_url}")
        if CONFIG["use_robots"]:
            self.robots_rules = parse_robots(base_url, self.session.headers["User-Agent"])

        try:
            with open(CONFIG["dictionary_file"], "r") as f:
                file_paths = [line.strip() for line in f if line.strip()]
                if not file_paths:
                    print("[-] Dizionario vuoto, uso configurazione interna.")
                    paths = DEFAULT_DIRS + DEFAULT_FILES
                else:
                    paths = file_paths
                    print(f"[+] Caricati {len(paths)} percorsi dal dizionario")
        except FileNotFoundError:
            print("[-] Dizionario non trovato, uso configurazione interna.")
            paths = DEFAULT_DIRS + DEFAULT_FILES

        clean_paths = []
        for p in paths:
            p = p.strip().strip('/')
            if p:
                clean_paths.append(p)
        
        results = []
        with ThreadPoolExecutor(max_workers=CONFIG["threads"]) as executor:
            futures = [executor.submit(self.scan_directory, base_url, path) for path in clean_paths]
            for f in as_completed(futures):
                r = f.result()
                if r["exists"]:
                    results.append(r)

        return {
            "base_url": base_url,
            "results": results
        }

    def scan_ip(self, ip: str) -> List[Dict]:
        out = []
        for port in CONFIG["ports"]:
            try:
                res = self.scan_port(ip, port)
                if res and res["results"]:
                    out.append(res)
            except Exception as e:
                print(f"[!] Error on {ip}:{port} - {e}")
        return out

    def generate_logs(self, results: List[Dict]):
        with open("scan_log.json", "w") as f:
            json.dump(results, f, indent=2)
        print("[+] Report JSON salvato: scan_log.json")

        with open("scan_log.txt", "w") as f:
            f.write("=" * 100 + "\n")
            f.write("WEBDIR SCANNER - REPORT TESSUTO\n")
            f.write(f"Generato: {time.strftime('%Y-%m-%d %H:%M:%S')}\n")
            f.write("=" * 100 + "\n")
            
            credenziali_trovate = []
            
            for target in results:
                for scan in target:
                    f.write(f"\n{'=' * 100}\n")
                    f.write(f"BASE URL: {scan['base_url']}\n")
                    f.write(f"{'=' * 100}\n")
                    
                    for entry in scan["results"]:
                        f.write(f"\n[{entry['status']}] {entry['url']}\n")
                        
                        if entry.get("keywords"):
                            f.write(f"  Keywords trovate: {', '.join(entry['keywords'])}\n")
                            
                        if entry.get("keyword_matches"):
                            printed_lines = set()
                            for kw, matches_list in entry["keyword_matches"].items():
                                for match in matches_list:
                                    line_key = f"{match['line_num']}:{match['content'][:100]}"
                                    if line_key not in printed_lines:
                                        printed_lines.add(line_key)
                                        
                                        f.write(f"    Line {match['line_num']}: {match['content']}\n")
                                        
                                        if match["has_equality"] and match["extracted_values"]:
                                            for cred in match["extracted_values"]:
                                                f.write(f"        🔐 {cred['key']} {cred['operator']} \"{cred['value']}\"\n")
                                                credenziali_trovate.append({
                                                    "url": entry["url"],
                                                    "key": cred['key'],
                                                    "value": cred['value'],
                                                    "operator": cred['operator'],
                                                    "line": match['line_num']
                                                })
            
            if credenziali_trovate:
                f.write("\n" + "=" * 100 + "\n")
                f.write("🔐 CREDENZIALI HARDCODED TROVATE 🔐\n")
                f.write("=" * 100 + "\n")
                for cred in credenziali_trovate:
                    f.write(f"\n[*] URL: {cred['url']}\n")
                    f.write(f"    Credenziale: {cred['key']} {cred['operator']} \"{cred['value']}\"\n")
                    f.write(f"    Linea: {cred['line']}\n")
        
        print("[+] Report TXT salvato: scan_log.txt")
        generate_html_report(results)
        print("[+] Report HTML salvato: report.html")

    def main(self, target: str):
        print("\n" + "=" * 60)
        print("WEBDIR SCANNER - Avvio scansione")
        print("=" * 60)
        print(f"[*] Target: {target}")
        print(f"[*] User-Agent: {CONFIG['ua_key']}")
        print(f"[*] Rispetta robots.txt: {not CONFIG['exclude_robots']}")
        print(f"[*] Thread: {CONFIG['threads']}")
        print(f"[*] Timeout: {CONFIG['timeout']}s")
        print(f"[*] Profondità ricorsione: {CONFIG['max_recursion_depth']}")
        print(f"[*] Keyword da cercare: {', '.join(CONFIG['keywords'])}")
        print("=" * 60)
        
        if "/" in target:
            net = ipaddress.ip_network(target, strict=False)
            ips = [str(ip) for ip in net.hosts()]
            print(f"[*] Range CIDR rilevato. Scansione di {len(ips)} IP...")
        else:
            ips = [target]
            print(f"[*] IP singolo rilevato.")

        all_results = []
        for idx, ip in enumerate(ips, 1):
            print(f"\n[>] Scansione IP {idx}/{len(ips)}: {ip}")
            all_results.append(self.scan_ip(ip))
        
        self.generate_logs(all_results)
        
        print("\n" + "=" * 60)
        print("SCANSIONE COMPLETATA")
        print("=" * 60)
        print(f"[+] Totale risorse con status 200: {len(self.found_200)}")
        
        total_keywords = 0
        hardcoded_creds = []
        
        # CORREZIONE: itera correttamente attraverso la struttura nidificata
        for target_result in all_results:
            for scan_port_result in target_result:
                # scan_port_result è un dizionario con "base_url" e "results"
                if isinstance(scan_port_result, dict) and "results" in scan_port_result:
                    for entry in scan_port_result["results"]:
                        if entry.get("keywords"):
                            total_keywords += len(entry["keywords"])
                        
                        if entry.get("keyword_matches"):
                            for kw, matches in entry["keyword_matches"].items():
                                for match in matches:
                                    if match.get("has_equality") and match.get("extracted_values"):
                                        for cred in match["extracted_values"]:
                                            hardcoded_creds.append({
                                                "url": entry["url"],
                                                "key": cred['key'],
                                                "value": cred['value'],
                                                "operator": cred.get('operator', '===')
                                            })
        
        print(f"[+] Totale occorrenze keyword trovate: {total_keywords}")
        
        # Rimuovi duplicati dalle credenziali
        unique_creds = {}
        for cred in hardcoded_creds:
            key = f"{cred['url']}|{cred['key']}|{cred['value']}"
            if key not in unique_creds:
                unique_creds[key] = cred
        
        if unique_creds:
            print("\n🔐 CREDENZIALI HARDCODED TROVATE 🔐")
            for cred in unique_creds.values():
                print(f"    [!] {cred['key']} {cred.get('operator', '===')} \"{cred['value']}\" → {cred['url']}")
            print(f"\n[+] Totale credenziali uniche trovate: {len(unique_creds)}")
        else:
            print("[+] Nessuna credenziale hardcoded trovata con operatori == o ===")
        
        print(f"[+] Report generati: scan_log.json, scan_log.txt, report.html")
        print("=" * 60)

if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(
        description="WebDir Scanner - Scansiona directory e file su server web",
        epilog="Esempi:\n  python scanner.py 192.168.1.1\n  python scanner.py 192.168.1.0/24 -U google -R"
    )
    parser.add_argument("target", nargs="?", help="IP o range CIDR (es. 192.168.1.1 o 192.168.1.0/24)")
    parser.add_argument("-R", "--no-robots", action="store_true", help="Ignora robots.txt (scansione aggressiva)")
    parser.add_argument("-U", "--ua", default="default", choices=CONFIG["user_agents"].keys(), help="User-Agent da utilizzare (default=default)")
    parser.add_argument("-LU", "--list-useragents", action="store_true", help="Mostra gli User-Agent disponibili e esci")
    
    args = parser.parse_args()

    if args.list_useragents:
        print("\n[User-Agent disponibili:]")
        for key, value in CONFIG["user_agents"].items():
            print(f"  {key} = {value}")
        sys.exit(0)

    if not args.target:
        print("\n[ERRORE] Devi specificare un target IP o range!")
        print("Uso: python scanner.py <IP> [opzioni]")
        print("Per aiuto: python scanner.py -h\n")
        parser.print_help()
        sys.exit(1)

    CONFIG["use_robots"] = not args.no_robots
    CONFIG["exclude_robots"] = args.no_robots
    CONFIG["ua_key"] = args.ua

    scanner = WebScanner(CONFIG["ua_key"])
    scanner.main(args.target)