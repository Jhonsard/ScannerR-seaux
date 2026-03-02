import subprocess # subprocess pour exécuter des commandes système
import xml.etree.ElementTree as ET
import tempfile # tempfile pour créer des fichiers temporaires
import os

# Classe scanner des Adresses IPs disponible sur un reseau
class NmapScanner():
    def __init__(self, target):
        self.target = target
        self.result = []

    # methode d'execution de notre objet
    # il ouvre un fichier temporaire pour stocker le résultat du scan en format XML, puis exécute la commande Nmap avec les options de détection d'OS(Operating System) et de version des services. Après l'exécution, il parse le fichier XML pour extraire les informations pertinentes et stocke les résultats dans une variable avant de supprimer le fichier temporaire.
    def run_scan(self):
        """
        Lance Nmap avec détection OS + version service
        et génère un fichier XML temporaire.
        """

        with tempfile.NamedTemporaryFile(delete=False, suffix=".xml") as tmpfile:
            xmloutput = tmpfile.name

            command = [
            "nmap",
            "-O",              # OS detection
            "-sV",             # Service version detection
            "-T4",             # Speed template
            "-oX", xmloutput, # Output XML
            self.target
        ]

        subprocess.run(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        self.parse_xml(xmloutput)
        os.remove(xmloutput)

        return self.result
    
    # methode de parsing du XML pour extraire les informations d'OS et de services ouverts
    # la fonction parse_xml prend en entrée le fichier XML généré par Nmap, utilise ElementTree pour le parser, et extrait les informations d'OS et de services ouverts. Les résultats sont organisés dans un dictionnaire structuré qui est ensuite stocké dans la variable de résultat de la classe.
    # La section de détection d'OS parcourt les éléments "osmatch" pour trouver le meilleur match d'OS et son taux de précision. La section de services et ports parcourt les éléments "port" pour identifier les ports ouverts et les services associés, en extrayant des informations telles que le numéro de port, le protocole, le nom du service, le produit et la version.
    def parse_xml(self, xml_file):
        """
        Parse le XML Nmap et extrait les données intelligemment.
        """

        tree = ET.parse(xml_file)
        root = tree.getroot()

        host_data = {
            "os": None,
            "os_accuracy": None,
            "services": []
        }

        # ---------- Os Detection ----------
        for osmatch in root.findall(".//osmatch"):
            host_data["os"] = osmatch.get("name")
            host_data["os_accuracy"] = osmatch.get("accuracy")
            break # On prent le meilleur match

        # -------- Services & Ports --------
        # Parcours des éléments "port" pour identifier les ports ouverts et les services associés
        # On vérifie si l'état du port est "open" avant d'extraire les informations du service
        # On utilise des vérifications pour s'assurer que les éléments et attributs existent avant d'essayer d'y accéder, afin d'éviter les erreurs de parsing.
        for port in root.findall(".//port"):
            state_element = port.find("state")
            state = state_element.get("state") if state_element is not None else None

            if state == "open":
                service_element = port.find("service")

                # Extraction intelligente des données du service
                # On vérifie si les éléments existent avant d'essayer d'accéder à leurs attributs pour éviter les erreurs
                # On crée un dictionnaire pour stocker les informations du service, en utilisant des valeurs par défaut (None) si les éléments ou attributs sont absents
                service_data = {
                    "port": port.get("portid"),
                    "protocol": port.get("protocol"),
                    "service" : service_element.get("name") if service_element is not None else None,
                    "product" : service_element.get("product") if service_element is not None else None,
                    "version" : service_element.get("version") if service_element is not None else None,
                }
                
                # On ajoute les données du service à la liste des services dans le dictionnaire host_data
                host_data["services"].append(service_data)
        # Enfin, on stocke le dictionnaire host_data dans la variable de résultat de la classe pour une utilisation ultérieure
        self.result = host_data