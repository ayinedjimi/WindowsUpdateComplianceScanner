# 🚀 Windows Update Compliance Scanner


**Version:** 1.0
**Auteur:** Ayi NEDJIMI Consultants
**Date:** 2025

## 📋 Description

Scanner de conformité Windows Update permettant d'auditer les mises à jour installées, détecter les patches manquantes critiques, vérifier les redémarrages en attente, et analyser les politiques WSUS configurées.


## ✨ Fonctionnalités

### 1. Scanner Updates Installées
- Interrogation WMI (`Win32_QuickFixEngineering`) pour lister toutes les KB installées
- Affichage du numéro KB, description, et date d'installation
- Détection automatique des dates d'installation

### 2. Vérification Conformité Complète
- **Updates installées** : Liste via WMI
- **Updates manquantes** : Recherche via Windows Update API (`IUpdateSearcher`)
- **Redémarrages en attente** : Vérification du registre pour:
  - `PendingFileRenameOperations`
  - `WindowsUpdate\Auto Update\RebootRequired`
  - `Component Based Servicing\RebootPending`
- **Politique WSUS** : Lecture de `HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate`

### 3. Détection Patches Critiques Manquantes
- Recherche des mises à jour non installées via critère `IsInstalled=0`
- Identification des patches nécessitant un redémarrage
- Extraction automatique du numéro KB depuis le titre

### 4. Export CSV
- Format UTF-8 avec BOM
- Colonnes: KB, Titre, Date Install, Statut, Redémarrage, Notes


## Compilation

### Prérequis
- Visual Studio 2019/2022 avec MSVC
- Windows SDK 10.0 ou supérieur
- Droits administrateur requis pour accès complet aux APIs Windows Update

### Build
```batch
go.bat
```

Ou manuellement:
```batch
cl.exe /O2 /EHsc /D_UNICODE /DUNICODE /D_WIN32_DCOM WindowsUpdateComplianceScanner.cpp ^
  /link comctl32.lib advapi32.lib wuguid.lib ole32.lib oleaut32.lib user32.lib gdi32.lib shell32.lib
```


## 🚀 Utilisation

### Lancement
```batch
WindowsUpdateComplianceScanner.exe
```

**IMPORTANT:** Nécessite des privilèges administrateur pour:
- Accès complet au registre Windows Update
- Interrogation Windows Update API
- Lecture des politiques WSUS

### Interface

#### Boutons
- **Scanner Updates** : Liste uniquement les mises à jour installées (rapide)
- **Vérifier Conformité** : Analyse complète (installées + manquantes + redémarrages + WSUS) - peut prendre plusieurs minutes
- **Exporter CSV** : Sauvegarde les résultats dans un fichier CSV

#### Colonnes ListView
- **KB** : Numéro de la KB (ex: KB5012345)
- **Titre** : Description de la mise à jour
- **Date Install** : Date d'installation (si disponible)
- **Statut** : Installé / Manquante / Action requise
- **Redémarrage** : Oui/Non - Indique si un redémarrage est nécessaire
- **Notes** : Informations complémentaires (politique WSUS, alertes, etc.)


## Architecture Technique

### APIs Utilisées
- **WMI (Win32_QuickFixEngineering)** : Énumération des hotfixes installées
- **Windows Update API (wuapi.h)** :
  - `IUpdateSession` : Session de recherche
  - `IUpdateSearcher` : Recherche des updates disponibles
  - `ISearchResult` : Résultats de la recherche
- **Registry API** : Vérification des clés de redémarrage en attente
- **COM** : Initialisation pour WMI et Windows Update API

### Registre Analysé
- `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\PendingFileRenameOperations`
- `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired`
- `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending`
- `HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate`

### Threading
- Scans exécutés dans des threads séparés via `std::thread`
- Interface UI reste réactive pendant les opérations longues
- Progress bar en mode marquee pendant les scans


## Logging

Les logs sont stockés dans:
```
%TEMP%\WinTools_WindowsUpdateComplianceScanner_log.txt
```

Format: Timestamp + message texte avec résultats WMI/WUA


## 🚀 Cas d'Usage

### 1. Audit de Conformité Mensuel
Vérifier que tous les serveurs ont les patches de sécurité critiques installés.

### 2. Pré-Maintenance
Identifier les serveurs nécessitant un redémarrage avant une fenêtre de maintenance.

### 3. Validation Politique WSUS
Confirmer que les serveurs pointent bien vers le bon serveur WSUS et ont les bonnes options d'auto-update.

### 4. Troubleshooting Windows Update
Diagnostiquer pourquoi des mises à jour ne s'installent pas (politique bloquante, redémarrage en attente, etc.).


## Limitations

- La recherche de mises à jour manquantes peut prendre **plusieurs minutes** (timeout WUA)
- Nécessite une connexion fonctionnelle à Windows Update ou WSUS
- WMI `Win32_QuickFixEngineering` ne liste pas toutes les mises à jour (seulement les QFE/hotfixes)
- La date d'installation peut être absente pour certaines KB anciennes


## Exemple Output

```
KB         | Titre                              | Date Install | Statut     | Redémarrage | Notes
- ----------|---------------------------------------|--------------|------------|-------------|------------------
POLICY     | Politique Windows Update             |              | Info       |             | WSUS: http://wsus.corp.local:8530
SYSTEM     | Redémarrage en attente               |              | Action req | Oui         | Un redémarrage est nécessaire...
KB5012345  | Security Update for Windows          | 2025-01-15   | Installe   |             |
KB5012999  | Cumulative Update for .NET Framework |              | Manquante  | Oui         |
KB5011111  | Update for Windows Defender          | 2025-01-10   | Installe   |             |
```


## Interprétation des Résultats

### Statuts
- **Installe** : Mise à jour déjà appliquée
- **Manquante** : Mise à jour disponible mais non installée
- **Action requise** : Redémarrage ou autre action nécessaire
- **Info** : Information système (politique, etc.)

### Redémarrage
- **Oui** : Cette mise à jour nécessite un redémarrage
- **Non** : Pas de redémarrage nécessaire
- **Vide** : Information non disponible

### Alertes Critiques
Si la ligne "Redémarrage en attente" apparaît avec Statut = "Action requise", cela signifie que des mises à jour sont en attente de finalisation et le serveur doit être redémarré.


## 🔧 Dépannage

### Erreur "Echec creation UpdateSession"
- Vérifier que le service Windows Update est démarré
- Lancer l'outil en tant qu'Administrateur
- Vérifier que wuauserv (Windows Update Service) fonctionne

### Recherche bloquée à 0 updates
- Timeout WUA possible si serveur déconnecté de WSUS/Internet
- Vérifier la connectivité réseau
- Vérifier les paramètres proxy si applicable

### WMI retourne 0 updates
- Certaines installations n'utilisent pas QFE
- Utiliser "Vérifier Conformité" qui utilise aussi Windows Update API


## 🔒 Sécurité

- **Lecture seule** : Aucune modification du système
- **Pas d'installation automatique** : L'outil ne fait qu'auditer
- **Logs locaux** : Aucune donnée n'est envoyée sur le réseau


## 📄 Licence

(c) 2025 Ayi NEDJIMI Consultants - Tous droits réservés


## Support

Pour questions ou support: contact@ayinedjimi-consultants.com


- --

<div align="center">

**⭐ Si ce projet vous plaît, n'oubliez pas de lui donner une étoile ! ⭐**

</div>

- --

<div align="center">

**⭐ Si ce projet vous plaît, n'oubliez pas de lui donner une étoile ! ⭐**

</div>

- --

<div align="center">

**⭐ Si ce projet vous plaît, n'oubliez pas de lui donner une étoile ! ⭐**

</div>

- --

<div align="center">

**⭐ Si ce projet vous plaît, n'oubliez pas de lui donner une étoile ! ⭐**

</div>

---

<div align="center">

**⭐ Si ce projet vous plaît, n'oubliez pas de lui donner une étoile ! ⭐**

</div>