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
    "timeout": 5,  # timeout ridotto
    "threads": 20,
    "request_delay": 0.1,  # delay ridotto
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
    "max_recursion_depth": 1
}

DEFAULT_DIRS = [
    "admin", "login", "wp-admin", "backup", "test", "arg0net",
    "secret", "api", "docs", "images", "uploads", "VirtualRadar",
    "css", "js", "assets", "static", "config"
]

DEFAULT_FILES = [
    "robots.txt", "readme.md", "CHANGELOG.txt", "desktop.html",
    "web.config", ".env", "package.json", "index.html", "home.html"
]

CONFIG["keywords"] = [
    "password", "secret", "key", "token", "admin", "login", "credentials", "database"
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

class WebScanner:
    def __init__(self, target_ua):
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": CONFIG["user_agents"][target_ua]})
        self.session.verify = False
        self.session.timeout = CONFIG["timeout"]
        self.found_200 = []
        self.visited_urls = set()
        self.robots_rules = {}

    def check_url(self, url: str) -> Optional[requests.Response]:
        if url in self.visited_urls:
            return None
        try:
            time.sleep(CONFIG["request_delay"])
            resp = self.session.get(url, allow_redirects=True)
            self.visited_urls.add(url)
            return resp
        except requests.exceptions.RequestException:
            return None

    def scan_for_keywords(self, content: str) -> List[str]:
        return [kw for kw in CONFIG["keywords"] if kw in content.lower()]

    def grep_keywords(self, text: str) -> Dict[str, List[str]]:
        matches = {}
        lines = text.splitlines()
        for i, line in enumerate(lines, start=1):
            for keyword in CONFIG["keywords"]:
                if keyword.lower() in line.lower():
                    if keyword not in matches:
                        matches[keyword] = []
                    matches[keyword].append(f"Line {i}: {line.strip()[:200]}")
        return matches

    def should_skip(self, path: str) -> bool:
        if not CONFIG["use_robots"] or CONFIG["exclude_robots"]:
            return False
        for disallow in self.robots_rules.get("disallow", []):
            if path.startswith(disallow):
                return True
        return False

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
                print(f"[200] {target_url}")
                rel_path = urlparse(target_url).path.strip("/")
                if rel_path and "/" not in rel_path and len(rel_path) < 64:
                    update_dictionary_file(rel_path)

                # Corretto: definizione di soup prima di usarlo
                if "text/html" in response.headers.get("Content-Type", "") and depth < CONFIG["max_recursion_depth"]:
                    soup = BeautifulSoup(response.text, "html.parser")
                    links = [a['href'] for a in soup.find_all('a', href=True)]

                    sub_paths = set()
                    for link in links:
                        clean = link.split("?")[0].split("#")[0]
                        if any(param in link for param in ["?C=", "?O="]):
                            continue  # Ignora ordinamenti dell'autoindex
                        if clean.startswith("/"):
                            clean = clean[1:]
                        if re.match(r"^[\w\-/\.]+$", clean) and clean not in self.visited_urls:
                            sub_paths.add(clean)

                    for sub in sub_paths:
                        result["subdirs"].append(self.scan_directory(base_url, sub, depth + 1))

                js_urls = extract_urls_from_js(response.text)
                for js_url in js_urls:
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
        except FileNotFoundError:
            print("[-] Dizionario non trovato, uso configurazione interna.")
            paths = DEFAULT_DIRS + DEFAULT_FILES

        results = []
        with ThreadPoolExecutor(max_workers=CONFIG["threads"]) as executor:
            futures = [executor.submit(self.scan_directory, base_url, path) for path in paths]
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
                if res:
                    out.append(res)
            except Exception as e:
                print(f"[!] Error on {ip}:{port} - {e}")
        return out

    def generate_logs(self, results: List[Dict]):
        with open("scan_log.json", "w") as f:
            json.dump(results, f, indent=2)

        with open("scan_log.txt", "w") as f:
            for target in results:
                for scan in target:
                    f.write(f"\n==== {scan['base_url']} ====\n")
                    for entry in scan["results"]:
                        f.write(f"[200] {entry['url']}\n")
                        if entry.get("keywords"):
                            f.write(f"  Keywords: {entry['keywords']}\n")
                        if entry.get("keyword_matches"):
                            for kw, lines in entry["keyword_matches"].items():
                                f.write(f"  Keyword '{kw}' found:\n")
                                for line in lines:
                                    f.write(f"    {line}\n")

        generate_html_report(results)

    def main(self, target: str):
        if "/" in target:
            net = ipaddress.ip_network(target, strict=False)
            ips = [str(ip) for ip in net.hosts()]
        else:
            ips = [target]

        all_results = []
        for ip in ips:
            all_results.append(self.scan_ip(ip))
        self.generate_logs(all_results)
        print(f"[+] Completato. Risorse 200: {len(self.found_200)}")

if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser()
    parser.add_argument("target", nargs="?", help="IP o range (es. 192.168.1.1 o 192.168.1.0/24)")
    parser.add_argument("-R", "--no-robots", action="store_true", help="Ignora robots.txt")
    parser.add_argument("-U", "--ua", default="default", choices=CONFIG["user_agents"].keys(), help="User-Agent")
    parser.add_argument("-LU", "--list-useragents", action="store_true", help="Mostra gli User-Agent disponibili")
    args = parser.parse_args()

    if args.list_useragents:
        print("[User-Agent disponibili:]")
        for key, value in CONFIG["user_agents"].items():
            print(f"  {key} = {value}")
        sys.exit(0)

    if not args.target:
        print("Errore: devi specificare un target IP o range, oppure usare -LU.")
        parser.print_help()
        sys.exit(1)

    CONFIG["use_robots"] = not args.no_robots
    CONFIG["exclude_robots"] = args.no_robots
    CONFIG["ua_key"] = args.ua

    scanner = WebScanner(CONFIG["ua_key"])
    scanner.main(args.target)