import re
from typing import List

def extract_urls_from_js(js_code: str) -> List[str]:
    """
    Estrae URL da codice JavaScript usando espressioni regolari avanzate.
    Copre fetch(), XMLHttpRequest, axios, jQuery, assegnazioni a window.location, src, href, ecc.
    Restituisce una lista unica di URL (relativi o assoluti).
    """
    patterns = [
        r"""fetch\(\s*["']([^"']+)["']""",                          # fetch('/api/data')
        r"""axios\.(get|post|put|delete)\(\s*["']([^"']+)["']""", # axios.get('/endpoint')
        r"""["']url["']\s*:\s*["']([^"']+)["']""",                # url: '/api/xyz'
        r"""xhr\.open\(\s*["'](?:GET|POST)["']\s*,\s*["']([^"']+)["']""",  # xhr.open('GET', '/data')
        r"""location\.href\s*=\s*["']([^"']+)["']""",             # location.href = '/go'
        r"""window\.location\s*=\s*["']([^"']+)["']""",           # window.location = '/login'
        r"""src\s*=\s*["']([^"']+)["']""",                        # src='/img/logo.png'
        r"""href\s*=\s*["']([^"']+)["']""",                       # href='/home'
        r"""["']([^"']+\.(php|html|asp|aspx|jsp|cgi))["']"""      # '/page.php'
        r"""import\(\s*["']([^"']+)["']""",                       # import('/some/module.js')

    ]

    urls = set()
    for pat in patterns:
        matches = re.findall(pat, js_code, re.IGNORECASE)
        for match in matches:
            if isinstance(match, tuple):
                # Se è un gruppo con più elementi, prendi l'ultimo non vuoto
                match = [m for m in match if m]
                if match:
                    urls.add(match[-1])
            else:
                urls.add(match)

    return sorted(urls)
