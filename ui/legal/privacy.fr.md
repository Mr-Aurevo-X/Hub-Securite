Confidentialité — PC Command | Security

Pas de télémétrie, pas de statistiques, pas de compte. L’éditeur n’a aucun serveur pour cette app et ne reçoit aucune donnée. Toute connexion à internet révèle au moins ton adresse IP publique au serveur contacté.

Connexion automatique
- À chaque démarrage : api.github.com, pour vérifier la dernière version (rien n’est téléchargé). Désactivable avec l’option ci-dessus.

Seulement quand tu les lances
- Scan WinAudit : pour chaque adresse IP publique à laquelle ton PC est connecté, une requête DNS inverse (PTR) part vers le serveur DNS configuré dans Windows, qui voit donc ces adresses. Les adresses privées ne sont pas résolues. En vérifiant les signatures des programmes, Windows peut aussi contacter des autorités de certification (révocation).
- RepoRadar → Fetch : git fetch contacte les remotes du dépôt (par exemple GitHub) avec tes propres identifiants Git. Le scan lit seulement les dépôts locaux.

Ouverts dans ton navigateur : github.com (page de version) et discord.com.

Local uniquement : FileGuard, CertView et le tableau de bord lisent seulement ce PC. Le serveur de métriques écoute sur 127.0.0.1 et demande une clé créée à chaque démarrage. WebView2 tourne en mode privé ; ses données de travail restent dans %ProgramData%\Mr-Aurevo-X\Hub-Securite\WebView2, dans des dossiers que seuls les administrateurs peuvent modifier.

Stocké sur ton PC : lancée en administrateur, l’app n’écrit que dans %ProgramData%\Mr-Aurevo-X\Hub-Securite\Data\<ton identifiant>\, un dossier que seuls les administrateurs peuvent modifier : ses réglages (langue, vérif. de version) et winaudit\ (dernier scan, références, rapports exportés et ta liste blanche : ils décrivent ton PC, garde-les privés). Elle lit seulement %LOCALAPPDATA%\Mr-Aurevo-X\user-settings.json, partagé avec les autres apps Mr-Aurevo-X. Les chemins sont listés plus haut avec un bouton de copie.

Pour tout effacer : désinstalle ou supprime le dossier de l’app, puis supprime %ProgramData%\Mr-Aurevo-X\Hub-Securite\ (droits administrateur) et %LOCALAPPDATA%\PCCommand\Hub-Securite\ (et %LOCALAPPDATA%\Mr-Aurevo-X\ si tu n’utilises aucune autre app Mr-Aurevo-X). Détails complets : PRIVACY.md.
