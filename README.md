[Français](README.md) · [English](README.en.md)

# PC Command | Security

Hub **Sécurité** — fichiers, certificats, repos, audit Windows. Accueil posture (pare-feu / findings).  
**Gratuit à vie** · **autant local que possible** · **Mr-Aurevo-X**

## Aperçu

| Accueil | WinAudit |
|---------|----------|
| ![Accueil](docs/screenshots/dashboard.png) | ![WinAudit](docs/screenshots/winaudit.png) |

## Modules

| Module | Rôle |
|--------|------|
| FileGuard | Garde-fichiers / intégrité |
| CertView | Certificats |
| RepoRadar | Repos sur ton PC · Fetch git seulement si tu cliques |
| **WinAudit** | Audit Windows · score · findings |

## Pourquoi ce hub

- Gratuit à vie — pas d’abonnement, pas de compte
- Autant local que possible — FileGuard, CertView et WinAudit restent sur ta machine
- **Module pas utilisé = pas de sortie réseau**
- Seule sortie volontaire : **RepoRadar → Fetch** vers les remotes git **de tes repos** (si tu cliques)
- Vérif. de mise à jour GitHub **désactivable** dans À propos
- Confirmation avant action système
- Interface FR | EN
- Accueil posture en lecture seule

## Sur ton PC

| Quoi | Où |
|------|-----|
| **App** | Installeur `Hub-Securite-Setup-2.0.4.exe` → `C:\Program Files\Hub-Securite\` (ou zip portable `Launch-Hub-Securite.zip`) |
| Métadonnées | `%LOCALAPPDATA%\PCCommand\` |
| Préférences | `%LOCALAPPDATA%\Mr-Aurevo-X\user-settings.json` (partagé) |

[Télécharger la release](https://github.com/Mr-Aurevo-X/Hub-Securite/releases) · **v2.0.4**

## Installer

1. Télécharge `Hub-Securite-Setup-2.0.4.exe` sur la page Releases ci-dessus  
2. Lance-le : Windows demande l’admin, raccourci menu Démarrer (bureau en option)  
3. Mise à jour : relance simplement le nouveau setup (le hub ouvert est fermé automatiquement)  
4. Désinstallation : Paramètres Windows → Applications → Hub-Securite

**Portable (sans installation)** : `Launch-Hub-Securite.zip`, extrais où tu veux et lance `Launch-Hub-Securite.exe`.

Windows peut afficher un avertissement : les binaires ne sont **pas signés**. C’est **SmartScreen**, pas un antivirus qui dit « virus ».

## Version officielle uniquement

La seule version que je cautionne :

**https://github.com/Mr-Aurevo-X/Hub-Securite**

Un fork ou une copie modifiée ailleurs **n’est pas** ma version — je n’en suis pas responsable.  
Logiciel **tel quel**, sans garantie — détails dans `LICENSE` et `PRIVACY.md`.

## Soutien (optionnel)

Si le boulot te plaît, un café — sinon profite.

[![Discord](https://img.shields.io/badge/Discord-Mr--Aurevo--X-5865F2?style=for-the-badge&logo=discord&logoColor=white&labelColor=050807)](https://discord.com/users/406891052516114442)
[![Crypto](https://img.shields.io/badge/Crypto-dons_·_tips-f7931a?style=for-the-badge&logo=bitcoin&logoColor=050807&labelColor=050807)](https://github.com/Mr-Aurevo-X#user-content-support)

---

Rêvée par **Mr-Aurevo-X**. Cursor a réalisé le rêve.
