from network_discovery import *
from scan_port import *
from os_detection import *

# ===== Test local =====
# Ce test local permet de vérifier le bon fonctionnement de l'ensemble du processus de découverte d'hôtes, de scan de ports et de détection d'OS sur un réseau local. L'utilisateur est invité à entrer l'adresse IP du réseau à explorer, puis le programme découvre les hôtes actifs, affiche les options disponibles, et permet à l'utilisateur de choisir un hôte à scanner. Ensuite, il effectue un scan de ports sur l'hôte sélectionné et lance une détection d'OS avec Nmap, affichant les résultats obtenus.
if __name__ == "__main__":
    network = input("Entrer l'address IP du Reseau a explorer : ")
    discover = PortScanner.choose_addr(network)
    port = PortScanner.getport_range(port_range="20-10000")
    port_scan = PortScanner(target=discover, ports=port)
    port_scan.run()

    scanner = NmapScanner(target=discover)
    result = scanner.run_scan()

    print("\nOS Detected:", result["os"])
    print("Accuracy:", result["os_accuracy"], "%")

    print("\nOpen Services:")
    for service in result["services"]:
        print(
            f"Port {service['port']}/{service['protocol']} - "
            f"{service['service']} "
            f"{service['product'] or ''} {service['version'] or ''}"
        )