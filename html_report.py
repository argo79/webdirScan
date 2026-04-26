import os

def generate_html_report(results):
    with open("scan_report.html", "w") as f:
        f.write("<html><head><title>Scan Report</title></head><body>")
        f.write("<h1>Report Scansione Web</h1>")
        for group in results:
            for scan in group:
                f.write(f"<h2>{scan['base_url']}</h2><ul>")
                for r in scan["results"]:
                    f.write(f"<li><strong>{r['url']}</strong> - Status: {r['status']}<br>")
                    if r.get("headers"):
                        f.write(f"<pre>{r['headers']}</pre>")
                    if r.get("fingerprint"):
                        f.write(f"<pre>{r['fingerprint']}</pre>")
                    f.write("</li>")
                f.write("</ul>")
        f.write("</body></html>")
