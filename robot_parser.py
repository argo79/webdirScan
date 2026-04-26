import requests
from urllib.parse import urljoin

def parse_robots(base_url: str, user_agent: str) -> dict:
    robots_url = urljoin(base_url + "/", "robots.txt")
    rules = {"disallow": [], "allow": []}
    try:
        res = requests.get(robots_url, timeout=5)
        lines = res.text.splitlines()
        current_agent = None
        for line in lines:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if line.lower().startswith("user-agent:"):
                current_agent = line.split(":", 1)[1].strip()
            elif current_agent and current_agent in [user_agent, "*"]:
                if line.lower().startswith("disallow:"):
                    path = line.split(":", 1)[1].strip()
                    if path:
                        rules["disallow"].append(path)
                elif line.lower().startswith("allow:"):
                    path = line.split(":", 1)[1].strip()
                    if path:
                        rules["allow"].append(path)
    except:
        pass
    return rules
