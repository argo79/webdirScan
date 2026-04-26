import hashlib

def fingerprint_page(response):
    content = response.text
    headers = response.headers

    fp = {
        "sha256": hashlib.sha256(content.encode()).hexdigest(),
        "server": headers.get("Server", ""),
        "x_powered_by": headers.get("X-Powered-By", ""),
        "technologies": []
    }

    tech_signatures = {
        "WordPress": "wp-content",
        "Joomla": "joomla",
        "Drupal": "drupal.js",
        "jQuery": "jquery",
        "Bootstrap": "bootstrap"
    }

    for name, pattern in tech_signatures.items():
        if pattern.lower() in content.lower():
            fp["technologies"].append(name)

    return fp
