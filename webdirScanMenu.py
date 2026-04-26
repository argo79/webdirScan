import subprocess

def menu():
    while True:
        print("\n" + "=" * 40)
        print("WebDir Scanner")
        print("=" * 40)
        print("1. Avvia scansione")
        print("2. Mostra User-Agent disponibili")
        print("3. Esci")
        print("=" * 40)
        
        choice = input("Scegli [1-3]: ")
        
        if choice == "1":
            target = input("\nIP o range CIDR (es. 192.168.1.0/24): ")
            
            # User-Agent
            print("\n[User-Agent]")
            print("1. Default (Mozilla/5.0 Windows)")
            print("2. Googlebot")
            print("3. Bingbot")
            ua_choice = input("Scegli [1-3] (default=1): ")
            
            if ua_choice == "2":
                ua = "google"
            elif ua_choice == "3":
                ua = "bing"
            else:
                ua = "default"
            
            # Opzione -R
            print("\n[Robots.txt]")
            print("1. Rispetta robots.txt (default)")
            print("2. Ignora robots.txt (-R)")
            r_choice = input("Scegli [1-2] (default=1): ")
            
            # Costruisci comando
            cmd = ["python3", "webdirScanNew.py", target, "-U", ua]
            
            if r_choice == "2":
                cmd.append("-R")
                print("\n[!] Modalità aggressiva: robots.txt ignorato")
            else:
                print("\n[✓] Modalità standard: robots.txt rispettato")
            
            print(f"\n[Esecuzione] {' '.join(cmd)}\n")
            subprocess.run(cmd)
            
            input("\nPremi INVIO per continuare...")
        
        elif choice == "2":
            print("\n[User-Agent disponibili]\n")
            subprocess.run(["python3", "webdirScanNew.py", "-LU"])
            input("\nPremi INVIO per continuare...")
        
        elif choice == "3":
            print("\nUscita...")
            break
        
        else:
            print("\n[!] Opzione non valida")

if __name__ == "__main__":
    menu()
