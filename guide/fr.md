# Le projet expliqué depuis zéro

[English version](en.md)

Cette page se lit sans connaissances en sécurité, en douze minutes environ.
(Traduction rédigée pour un niveau B2, à faire relire par un locuteur natif.)

## L'idée

Quand un attaquant entre sur les ordinateurs d'une entreprise, il laisse des traces :
un programme étrange démarre, quelqu'un essaie des milliers de mots de passe, une
commande s'exécute là où elle ne devrait jamais. Seules, ces traces restent dans des
fichiers de journaux que personne ne lit.

Un **SIEM** (gestion des informations et des événements de sécurité) est l'outil qui
rassemble les journaux de nombreuses machines au même endroit, permet de les chercher,
et déclenche une **alerte** quand quelque chose correspond à une règle. Ce projet en
construit un petit et montre qu'il détecte trois techniques d'attaque réelles.

L'équipe qui surveille un SIEM s'appelle le **SOC** (centre des opérations de
sécurité). Ce laboratoire, c'est le travail quotidien d'un analyste SOC débutant :
faire arriver les journaux, écrire des détections, lancer des attaques pour les tester,
et montrer le résultat sur un tableau de bord.

## Les machines

Tout tourne sur **AWS** (le cloud d'Amazon), dans un réseau privé. Trois machines :

| Machine | Ce que c'est | Son rôle |
| --- | --- | --- |
| splunk01 | Un serveur Linux | Fait tourner **Splunk**, le SIEM. Stocke les journaux et exécute les recherches |
| win01 | Un ordinateur Windows | Un faux poste d'employé. C'est lui qu'on attaque |
| lin01 | Un ordinateur Linux | Une deuxième cible, pour l'attaque SSH |

Les deux cibles font tourner un petit programme, le **forwarder**, qui lit leurs
journaux et les envoie à Splunk par le réseau privé. Rien de lourd ne tourne sur le
Mac : il ne garde que les clés et un tunnel chiffré pour atteindre la page web de
Splunk.

## Voir ce qui se passe sur un ordinateur

Windows écrit certains événements de sécurité par défaut, mais pas assez. Donc win01
fait aussi tourner **Sysmon**, un outil gratuit de Microsoft qui enregistre des détails
que Windows ignore d'habitude : chaque programme qui démarre, qui l'a démarré (le
**parent**), et la ligne de commande complète.

Le parent est important. Quand vous ouvrez PowerShell vous-même, son parent est le
bureau Windows. Quand un logiciel malveillant ouvre PowerShell, le parent est souvent
autre chose, comme le service WMI ou Microsoft Word. Même programme, histoire très
différente. Deux des trois détections reposent sur cette idée.

Sur Linux, le fichier `/var/log/auth.log` enregistre déjà chaque tentative de
connexion, donc lin01 n'a qu'à le transmettre.

## Les trois détections

Une détection est une recherche enregistrée, écrite en **SPL** (le langage de recherche
de Splunk). Si la recherche renvoie quelque chose, l'alerte se déclenche.

### D1 : PowerShell suspect

Les attaquants cachent leurs commandes PowerShell en les **encodant en base64** (en
transformant un texte lisible en un bloc de lettres) pour qu'un coup d'œil rapide ne
montre rien. Ils téléchargent aussi des scripts depuis internet et les exécutent
directement, sans jamais enregistrer de fichier.

D1 cherche PowerShell lancé avec ces options révélatrices : `-EncodedCommand`,
`DownloadString`, `-ExecutionPolicy Bypass`, une fenêtre cachée. Le test d'attaque
`T1059.001` lance exactement cela, et D1 le détecte.

Une note d'honnêteté : au début, D1 signalait aussi les propres scripts d'installation
du laboratoire, qui utilisent légitimement l'une de ces options. C'est un **faux
positif** : une alerte sur quelque chose d'inoffensif. Un vrai analyste le corrige en
excluant le programme connu comme sûr, ce que fait la règle finale. Les commandes de
l'attaquant correspondent toujours.

![D1 détecte le PowerShell encodé](../evidence/S3-02-d1-encoded-powershell.jpg)

### D2 : attaque par force brute SSH

La **force brute**, c'est essayer beaucoup de mots de passe très vite, en espérant que
l'un marche. Sur Linux, chaque échec écrit une ligne dans `auth.log` avec l'adresse IP
source.

D2 compte les échecs de connexion par IP source dans des blocs de cinq minutes et se
déclenche quand une IP dépasse dix. Une personne qui se trompe fait un ou deux échecs,
bien en dessous de la limite. L'outil `hydra` en a fait 40 en une minute, et D2 l'a
détecté.

![D2 détecte la force brute](../evidence/S3-04-d2-ssh-bruteforce.jpg)

### D3 : un shell lancé par le mauvais parent

C'est l'idée du parent en pratique. D3 cherche `cmd.exe` ou `powershell.exe` dont le
parent est un processus qui n'ouvre presque jamais un shell volontairement : le service
WMI, le serveur web, Word, Excel, ou un hôte de script. Quand l'un d'eux lance un shell,
cela veut souvent dire une exécution à distance ou un document malveillant.

Le test d'attaque `T1047` crée un processus par **WMI** (un système de contrôle à
distance intégré à Windows, détourné par les attaquants). D3 l'a détecté : le parent du
nouveau PowerShell était `WmiPrvSE.exe`, le service WMI.

![D3 détecte le shell lancé par WMI](../evidence/S3-05-d3-wmi-parent.jpg)

## MITRE ATT&CK

Chaque détection nomme une technique **MITRE ATT&CK**, comme `T1059.001`. ATT&CK est un
catalogue gratuit et numéroté de ce que font les attaquants. Nommer la technique permet
à un SOC de dire exactement ce qu'il détecte. Les tests d'attaque utilisent les mêmes
numéros, donc le test et la détection correspondent.

## De l'attaque à l'alerte

1. Écrire la détection en SPL et la lancer à la main pour vérifier la logique.
2. L'enregistrer comme **alerte planifiée** : Splunk la relance toutes les cinq minutes
   et note un déclenchement dans la liste **Triggered Alerts**.
3. Lancer l'attaque, et noter l'heure exacte dans un fichier CSV pour pouvoir vérifier
   le résultat plus tard.
4. Confirmer que l'alerte s'est déclenchée.

Les trois qui se déclenchent :

![Les trois détections dans Triggered Alerts](../evidence/S3-07-triggered-alerts.jpg)

## Vérifier le travail automatiquement

`validate_detections.py` est un petit script Python. Pour chaque attaque du journal, il
demande à Splunk (par son **API REST**, l'interface de programmation derrière la page
web) si la bonne détection a renvoyé des résultats pendant la fenêtre de l'attaque, puis
compte les faux positifs sur une période calme. Résultat : chaque attaque détectée, rien
de raté, zéro faux positif. C'est la différence entre dire « ça marche » et le mesurer.

## Le tableau de bord

Un analyste qui prend son poste ne veut pas taper six recherches. Un **tableau de bord**
est une page de recherches enregistrées : combien d'alertes se sont déclenchées, quelle
détection, quelle machine, et les commandes exactes. C'est la page qu'on ouvre en
premier.

![Le tableau de bord de triage](../evidence/S4-01-triage-dashboard.jpg)

## Garder tout cela sûr

Les tests d'attaque tournent seulement sur win01, qu'une seule adresse IP peut atteindre
depuis internet. Windows Defender reste activé ; un dossier est exclu pour qu'il ne
supprime pas la bibliothèque de tests, et c'est noté. La page web de Splunk est liée à
la machine elle-même et atteinte par un tunnel chiffré, jamais ouverte sur internet.
Aucun logiciel malveillant et aucun vrai mot de passe ne sort du laboratoire.

## Petit dictionnaire

| Mot | Sens |
| --- | --- |
| SIEM | L'outil qui rassemble les journaux et déclenche les alertes (ici Splunk) |
| SOC | L'équipe qui surveille le SIEM |
| Forwarder | Le petit agent sur chaque machine qui envoie ses journaux à Splunk |
| Sysmon | Un outil Microsoft qui enregistre l'activité détaillée de Windows |
| Processus parent | Le programme qui en a démarré un autre |
| SPL | Le langage de recherche de Splunk |
| Alerte | Une recherche enregistrée qui se déclenche quand elle correspond |
| Index | Un stockage nommé de journaux dans Splunk (sysmon, linux...) |
| MITRE ATT&CK | Un catalogue numéroté des techniques d'attaque |
| Faux positif | Une alerte sur quelque chose d'inoffensif |
| Force brute | Essayer beaucoup de mots de passe très vite |
| Base64 | Une façon de transformer un texte en bloc de lettres, pour cacher des commandes |
| API REST | L'interface de programmation derrière la page web de Splunk |
| VPC | Un réseau privé dans AWS |

## Sauriez-vous répondre ?

- Pourquoi D3 regarde-t-il le parent d'un processus, pas seulement le processus ?
- Pourquoi D1 a-t-il signalé un script inoffensif au début, et comment a-t-on corrigé ?
- Qu'est-ce qui empêche un mot de passe mal tapé de déclencher D2 ?
- Pourquoi la page web de Splunk n'est-elle atteignable que par un tunnel ?
- Que mesure le script de validation qu'une simple capture d'écran ne montre pas ?
