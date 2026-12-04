# ❄ Frigo connecté — CTF IoT


Un CTF jouable dans le navigateur : tu dois pirater **FrostByte FX-900**, un réfrigérateur connecté (fictif), à l'adresse `10.13.0.233`.
https://vbenji23.github.io/frigo-connecte-ctf/
Tout se passe dans un faux terminal. Les outils sont les vrais outils d'un pentest IoT, simulés en JavaScript :

| Outil | À quoi il sert ici |
|---|---|
| `nmap` | trouver les ports ouverts du frigo |
| `curl` | parler à son interface web et à son API |
| `hydra` | tester des mots de passe faibles |
| `mosquitto_sub` / `mosquitto_pub` | écouter et envoyer des messages MQTT |

**10 drapeaux** au format `FRIGO{...}`, 100 points chacun. Chaque défi a deux indices.

## Jouer

- En ligne : activer GitHub Pages sur la branche `main` (Settings → Pages), puis ouvrir l'adresse donnée.
- En local : ouvrir `index.html` dans un navigateur. Rien à installer.

Tape `cat mission.txt` pour commencer, puis `help`.

## Ce que le CTF fait comprendre

L'IoT cumule souvent les mêmes erreurs : services oubliés sur des ports exotiques, fichiers sensibles accessibles sur le web, broker MQTT sans authentification, identifiants faibles, en-têtes de debug laissés en production, API qui fait confiance à n'importe quel client.

## Notes

- Aucune commande n'envoie de trafic réseau : tout est simulé dans la page.
- Pas de solution ni de write-up dans ce dépôt. Les drapeaux sont masqués dans le code.
- Inspiré d'un TP de cours réalisé dans un environnement isolé et autorisé. Le frigo, la marque et les données sont inventés.
