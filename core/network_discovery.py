from scapy.all import ARP, Ether, srp

def discover_hosts(network: str):
    """
        Decouvre les hotes actifs sur le reseaux donné (ex: 192.168.1.0/24)
        Retourne une liste d'addresses IP si trouve.
    Args:
        network (string): prends l'address du reseau a scanner
    """

    
    
    # Creer une requete ARP pour le reseau spécifié
    arp = ARP(pdst=network) # preparation d'une requete ARP pour le reseau
    ether = Ether(dst="ff:ff:ff:ff:ff:ff") # preparation de la trame ethernet pour le broadcast
    paquet = ether/arp # Combinaison de la trame ethernet et de la requete ARP pour former le paquet a envoyer

    result = srp(paquet, timeout=3, verbose=0)[0] # Envoi du paquet et reception des reponses, timeout de 3 secondes, verbose=0 pour ne pas afficher les details de l'envoi

    hosts = [] # Creation d'une liste pour stocker les hotes ou adresses IP decouverts

    for sent, received in result: # Parcours des reponses recues, chaque reponse contient le paquet envoyer et la reponse recue
        hosts.append({'ip': received.psrc, 'mac': received.hwsrc}) # Ajout de l'adresse IP et de l'adresse MAC de chaque hote decouvert dans la liste des hotes

    return hosts
