import socket # socket pour les opérations de réseau
import xml.etree.ElementTree as ET # xml.etree.ElementTree pour le parsing XML
import threading # threading pour le multithreading
import time # time pour les délais d'attente
import os # os pour les opérations système
from network_discovery import discover_hosts # la fonction de découverte de réseau
from queue import Queue # Queue pour gérer les ports à scanner dans les threads

# Personnalisation des couleurs
GR = '\033[032m'
Y = '\033[033m'
W = '\033[0m'
R = '\033[031m'

# Creation d'une classe de scan des ports
class PortScanner:
    def __init__(self, target, ports, threads=100, timeout=1):
        self.target = target
        self.ports = ports
        self.threads = threads
        self.timeout = timeout
        self.__open_ports = []
        self.queue = Queue()

    # Worker pour les threads de scan
    # Chaque thread exécutera cette fonction pour scanner les ports de la cible
    # La fonction scan_worker récupère les ports de la queue et appelle la fonction scan_port pour chaque port
    # La fonction scan_port va tenter de se connecter au port spécifié et, si le port est ouvert, elle identifie le service associé et ajoute les résultats à la liste des ports ouverts
    def scan_worker(self):
        while not self.queue.empty():
            port = self.queue.get()
            self.scan_port(port)
            self.queue.task_done()


    # Fonction pour scanner un port spécifique
    # La fonction scan_port utilise un socket pour tenter de se connecter au port spécifié sur la cible. Si la connexion est réussie (résultat 0), elle identifie le service associé au port et ajoute les informations du port ouvert à la liste des ports ouverts.
    def scan_port(self, port):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(self.timeout)
                result = sock.connect_ex((self.target, port))
                if result == 0:
                    service = self.identify_service(port)
                    self.__open_ports.append({'port': port, 'service': service})
                # fermeture du socket
                sock.close()
        except:
            pass
    
    # fonction pour identifier le service associé à un port spécifique
    # Cette fonction utilise un dictionnaire de services courants pour associer les numéros de ports aux noms de services. Si le port n'est pas dans le dictionnaire, elle renvoie Unknow(Inconue)
    def identify_service(self, port):
        common_services = {
            21: 'FTP',
            22: 'SSH',
            23: 'Telnet',
            25: 'SMTP',
            53: 'DNS',
            80: 'HTTP',
            139: 'NetBIOS',
            110: 'POP3',
            143: 'IMAP',
            443: 'HTTPS',
            3306: 'MySQL',
            3389: 'RDP'
        }
        return common_services.get(port, 'Unknown')
    
    # la fonction run a pour but de demarer le processus de scan des ports
    # commence par placer les port sur la queue puis faire le multithreads sur les cibles renvoiyers par scan_worker
    # et puis apres lier les resultats
    def run(self):
        for port in self.ports:
            self.queue.put(port)

        threads_list = []

        for _ in range(self.threads):
            self.thread = threading.Thread(target=self.scan_worker)
            self.thread.daemon = True
            self.thread.start()
            threads_list.append(self.thread)

        for thread in threads_list:
            thread.join()
    
    # methode qui vas nous permettre d'acceder a une variable privee
    def get_results(self):
        return self.__open_ports
    
    # Methode qui donne la possibiliter du ip a utiliser
    # avant elle vas verifier si le programme est utiliser en mode root ou pas
    def choose_addr(network):
        if os.geteuid() != 0:
            print(f"{R}Ce script doit être exécuté en tant que root.")
            time.sleep(3)
            exit(1)
        else:
            host_list = []
            hosts = discover_hosts(network)
            # boucle d'ajout d'ip trouver dans la list host_list
            for host in range(len(hosts)):
                host_list.append(hosts[host]['ip'])

            # Pour plus de lisibliter, une boucle pour afficher les IPs de la liste en associant a
            # chacun son indexe
            for indexhost, host in enumerate(host_list):
                print(f"({indexhost})-->{host}")
            print(f"{W}Fait un choix parmi les hôtes découverts sur le réseau local:")

            # boucle pour verifier si le choix fais parti de la liste des elements
            while True:
                try:
                    choice = int(input(f"{GR}Entrez le numéro de l'hôte à scanner: "))
                    if 0 <= choice < len(host_list):
                        break
                    else:
                        print(f"{R}Choix invalide. Veuillez entrer un numéro entre 0 et {len(host_list)-1}.")
                except ValueError:
                    print(f"{R}Entrée invalide. Veuillez entrer un numéro valide.")

            return host_list[choice]
    
    # Methode d'arrengement des ports
    def getport_range(port_range):
        while True:
            if '-' in port_range:
                start, end = port_range.split('-')
                return list(range(int(start), int(end) + 1))
            elif ',' in port_range:
                return [int(port.strip()) for port in port_range.split(',')]
            else:
                print(f"{R}Format invalide. Veuillez réessayer.")