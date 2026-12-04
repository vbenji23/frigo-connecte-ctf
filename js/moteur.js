/* FrostByte FX-900 — moteur du faux réseau (aucun vrai trafic n'est émis) */
(function (root) {
'use strict';

const CIBLE = '10.13.0.233';
const E=[[108,121,101,106,97,84,64,26,89,88,114,77,78,83,66,78,115,25,26,27,4,87],[108,121,101,106,97,84,66,69,73,67,89,93,112,68,82,95,115,67,113,74,67,94,116,92,76,93,112,69,68,116,79,76,74,74,94,75,88,81],[108,121,101,106,97,84,67,75,94,90,72,73,78,66,78,78,115,66,91,77,92,67,78,73,114,75,65,111,90,89,67,73,83],[108,121,101,106,97,84,93,91,95,88,114,93,78,94,89,116,65,66,90,112,84,79,116,92,76,93,92,85,87],[108,121,101,106,97,84,67,83,88,115,89,65,95,89,73,88,115,79,79,89,81,88,79,95,80],[108,121,101,106,97,84,73,75,68,89,95,90,92,111,75,116,31,29,113,75,85,77,89,73,94,83],[108,121,101,106,97,84,81,78,70,69,67,113,95,89,68,76,67,88,71,65,111,94,89,67,93,113,73,81,73,66,64,72,83],[108,121,101,106,97,84,90,79,95,67,67,113,78,64,67,116,90,76,66,70,84,79,86],[108,121,101,106,97,84,85,68,116,88,72,90,74,111,78,78,78,88,73,112,95,95,73,64,68,75,82],[108,121,101,106,97,84,64,69,89,88,72,113,64,69,92,78,94,89,75,112,87,70,74,79,72,113,89,95,70,78,73,80]];
const F = i => String.fromCharCode(...E[i - 1].map((b, j) => b ^ (0x2A + j % 7)));
const K = [102, 107, 92, 75, 80, 72, 72, 71]; // mot de passe admin, masqué
const MDP = String.fromCharCode(...K.map((b, j) => b ^ [22,2,50,44,63,61,33,41][j]));
const JETON = 'fb-7f3a9c1e2d';

/* ---------- fichiers locaux ---------- */
const MOTS = ['123456','password','admin','frigo','azerty','froid','soleil','glace','12345678','motdepasse','iloveyou','freezer','yaourt','banquise', MDP,'qwerty','frostbyte','root','toor','000000','chocolat','fromage','welcome','letmein','igloo'];
const FICHIERS = {
  'mission.txt':
`=== MISSION : PIRATER UN FRIGO CONNECTÉ ===
Pseudo : Raton — équipe Violette

Cible unique : le réfrigérateur FrostByte FX-900 à l'adresse ${CIBLE}
Outils installés : nmap, curl, hydra, mosquitto_sub, mosquitto_pub

Règles : environnement de démonstration isolé. Aucune action sur une
autre adresse que ${CIBLE}.

L'idée en une phrase (« les portes et les clés ») :
  1. trouver les portes ouvertes      -> nmap
  2. écouter ce qui passe derrière     -> mosquitto_sub
  3. essayer les clés faibles          -> hydra
  4. entrer et piloter                 -> curl, mosquitto_pub

10 drapeaux au format FRIGO{...}, 100 points chacun.
Tape « help » pour la liste des commandes.`,
  'wordlist.txt': MOTS.join('\n'),
  'users.txt': ['admin','root','frigo','user','technicien'].join('\n')
};

/* ---------- état ---------- */
const S = { temp: 4.2, alerte: null, perso: {} };

/* ---------- utilitaires ---------- */
function tok(s) {
  const out = []; let cur = '', q = null, has = false;
  for (const c of s) {
    if (q) { if (c === q) q = null; else cur += c; }
    else if (c === '"' || c === "'") { q = c; has = true; }
    else if (/\s/.test(c)) { if (cur || has) { out.push(cur); cur = ''; has = false; } }
    else cur += c;
  }
  if (q) return null;
  if (cur || has) out.push(cur);
  return out;
}
// lit les options : spec = { '-p': true (prend une valeur), '-v': false }
function opts(args, spec) {
  const o = { _: [] };
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a in spec) {
      if (spec[a]) { if (i + 1 >= args.length) return { err: `option ${a} : valeur manquante` }; (o[a] = o[a] || []).push(args[++i]); }
      else o[a] = true;
    } else if (/^-[a-zA-Z]{2,}$/.test(a) && [...a.slice(1)].every(c => ('-' + c) in spec && !spec['-' + c])) {
      for (const c of a.slice(1)) o['-' + c] = true;
    } else if (a.startsWith('-') && a !== '-') return { err: `option inconnue : ${a}` };
    else o._.push(a);
  }
  return o;
}
const hors = h => `Cible hors périmètre : ${h}\nLes règles du TP n'autorisent que ${CIBLE}. Commande annulée.`;
const estCible = h => h === CIBLE || h === 'frigo.local';

/* ---------- nmap ---------- */
const PORTS = {
  22:   { s: 'ssh',  v: 'OpenSSH 7.4 (protocol 2.0)' },
  80:   { s: 'http', v: 'FrostByte httpd 2.1' },
  1883: { s: 'mqtt', v: 'Mosquitto version 1.4.15' },
  4444: { s: 'krb524', v: null }
};
function nmap(args) {
  if (!args.length || args.includes('-h') || args.includes('--help'))
    return `Nmap 7.94 — usage : nmap [options] <cible>
  -sV        détecter les services et leurs versions
  -sC        lancer les scripts par défaut
  -A         -sV + -sC + détection d'OS
  -p <ports> ports à scanner (ex : -p 22,80 ou -p 1-1000)
  -p-        TOUS les ports (1 à 65535)
  -Pn / -T4  acceptées (sans effet ici)`;
  const o = opts(args, { '-sV': false, '-sC': false, '-A': false, '-p': true, '-p-': false, '-Pn': false, '-T4': false, '-T3': false, '-v': false, '-sS': false, '-sT': false, '-O': false });
  if (o.err) return 'nmap : ' + o.err;
  if (o._.length !== 1) return 'nmap : indique une seule cible (ex : nmap ' + CIBLE + ')';
  const h = o._[0];
  if (!estCible(h)) return hors(h);
  const sv = o['-sV'] || o['-A'], sc = o['-sC'] || o['-A'];
  let liste = [22, 80, 1883], total = 1000;
  if (o['-p-']) { liste = [22, 80, 1883, 4444]; total = 65535; }
  else if (o['-p']) {
    const spec = o['-p'][o['-p'].length - 1];
    if (spec === '-') { liste = [22, 80, 1883, 4444]; total = 65535; }
    else {
      const voulus = new Set(); let n = 0;
      for (const part of spec.split(',')) {
        const m = part.match(/^(\d*)-(\d*)$/);
        if (m) { const a = +(m[1] || 1), b = +(m[2] || 65535); if (a > b) return 'nmap : plage de ports invalide'; n += b - a + 1; for (const p of [22, 80, 1883, 4444]) if (p >= a && p <= b) voulus.add(p); }
        else if (/^\d+$/.test(part)) { n++; voulus.add(+part); }
        else return 'nmap : liste de ports invalide : ' + spec;
      }
      liste = [...voulus].sort((a, b) => a - b); total = n;
    }
  }
  const L = [`Starting Nmap 7.94 ( https://nmap.org )`, `Nmap scan report for ${CIBLE}`, `Host is up (0.0021s latency).`];
  const ouverts = liste.filter(p => PORTS[p]), fermes = liste.filter(p => !PORTS[p]);
  if (total - ouverts.length > 0 && total > 20) L.push(`Not shown: ${total - ouverts.length} closed tcp ports (reset)`);
  const w = sv && ouverts.includes(4444) ? 15 : 8;
  L.push(sv ? 'PORT     STATE SERVICE'.padEnd(15 + w) + 'VERSION' : 'PORT     STATE SERVICE');
  for (const p of (total <= 20 ? liste : ouverts)) {
    const d = PORTS[p];
    const col = (p + '/tcp').padEnd(9);
    if (!d) { L.push(`${col}closed unknown`); continue; }
    let s = d.s, v = d.v;
    if (p === 4444 && sv) { s = 'frostbyte-diag'; v = `FrostByte diag shell 0.9 (build dev ${F(1)})`; }
    L.push(`${col}open  ${s.padEnd(sv ? w : 7)}${sv && v ? v : ''}`.trimEnd());
    if (sc && p === 80) L.push('| http-title: FrostByte FX-900 - Interface web', '| http-robots.txt: 1 disallowed entry', '|_/backup/');
    if (sc && p === 1883) L.push('| mqtt-subscribe:', '|   Topics and their most recent payloads:', `|     frigo/capteurs/temperature: ${S.temp}`, '|_    frigo/capteurs/porte: fermee');
    if (sc && p === 22) L.push('| ssh-auth-methods:', '|   Supported authentication methods:', '|_    publickey');
  }
  if (sv && ouverts.includes(4444) === false && !o['-p-'] && !o['-p']) L.push('', '(Astuce : sans -p, nmap ne regarde que les 1000 ports les plus courants.)');
  L.push('', `Nmap done: 1 IP address (1 host up) scanned in ${(sv ? 11.8 : 1.3) * (total > 1000 ? 9 : 1)} seconds`);
  return L.join('\n');
}

/* ---------- serveur web ---------- */
function authentifie(req) {
  const a = req.headers['authorization'] || '';
  if (/^Bearer\s+/i.test(a) && a.replace(/^Bearer\s+/i, '').trim() === JETON) return true;
  if ((req.headers['cookie'] || '').split(/;\s*/).includes('session=' + JETON)) return true;
  if (req.user === 'admin:' + MDP) return true;
  if (/^Basic\s+/i.test(a)) { try { if (atob(a.replace(/^Basic\s+/i, '').trim()) === 'admin:' + MDP) return true; } catch (e) {} }
  return false;
}
function champs(data) {
  const r = {};
  if (!data) return r;
  const t = data.trim();
  if (t.startsWith('{')) { try { const j = JSON.parse(t); for (const k in j) r[k] = String(j[k]); return r; } catch (e) { r.__json = 'invalide'; return r; } }
  for (const kv of t.split('&')) { const i = kv.indexOf('='); if (i < 0) continue; try { r[decodeURIComponent(kv.slice(0, i).replace(/\+/g, ' '))] = decodeURIComponent(kv.slice(i + 1).replace(/\+/g, ' ')); } catch (e) {} }
  return r;
}
const J = o => JSON.stringify(o, null, 2);
function web(req) {
  const p = req.path.split('?')[0].replace(/\/{2,}/g, '/');
  const H = { 'Server': 'FrostByte httpd 2.1', 'Content-Type': 'text/html; charset=utf-8' };
  const rep = (status, body, h = {}) => ({ status, headers: Object.assign({}, H, h), body });
  const json = (status, o, h = {}) => rep(status, J(o), Object.assign({ 'Content-Type': 'application/json' }, h));
  const M = req.method;

  if (p === '/' || p === '/index.html') return rep(200,
`<!DOCTYPE html>
<html><head><title>FrostByte FX-900 - Interface web</title></head>
<body>
  <h1>FrostByte FX-900</h1>
  <p>Température : ${S.temp} °C — Porte : fermée</p>
  <p>Ce frigo est connecté. Pour le configurer, connectez-vous.</p>
  <a href="/login">Espace administrateur</a>
  <!-- appli mobile : l'API est sous /api/v1/ -->
</body></html>`);
  if (p === '/robots.txt') return rep(200, `User-agent: *\nDisallow: /backup/\n\n# ${F(2)}\n# (rappel : robots.txt demande poliment aux robots de ne pas regarder. Il ne cache rien.)`, { 'Content-Type': 'text/plain' });
  if (p === '/backup' || p === '/backup/') return rep(200,
`<html><head><title>Index of /backup/</title></head><body>
<h1>Index of /backup/</h1><pre>
<a href="../">../</a>
<a href="config.bak">config.bak</a>          12-Mar-2024 09:14     612
</pre></body></html>`);
  if (p === '/backup/config.bak') return rep(200,
`# FrostByte FX-900 — sauvegarde de configuration
# ${F(3)}
[reseau]
ip = ${CIBLE}
web_port = 80

[mqtt]
port = 1883
allow_anonymous = true      ; TODO : activer l'authentification un jour
topic_racine = frigo/

[admin]
utilisateur = admin
; mot de passe changé après l'audit : il est maintenant dans la liste
; des mots de passe faibles interdits... enfin, normalement.

[api]
base = /api/v1/
; mode debug du firmware : envoyer l'en-tête  X-FrostByte-Debug: on`, { 'Content-Type': 'text/plain' });

  if (p === '/login' || p === '/login/') {
    if (M === 'GET' || M === 'HEAD') return rep(200,
`<html><head><title>Connexion</title></head><body>
<h2>Espace administrateur</h2>
<form method="POST" action="/login">
  <input name="user" placeholder="Identifiant">
  <input name="pass" type="password" placeholder="Mot de passe">
  <button>Entrer</button>
</form></body></html>`);
    if (M !== 'POST') return rep(405, 'Méthode non autorisée');
    const c = champs(req.data);
    if (c.user === 'admin' && c.pass === MDP)
      return rep(200, `<p>Bienvenue admin !</p>\n<p>Jeton API : ${JETON}</p>\n<p>${F(7)}</p>`, { 'Set-Cookie': `session=${JETON}; Path=/` });
    return rep(200, '<p class="erreur">Identifiants incorrects</p>');
  }

  if (p === '/api' || p === '/api/' || p === '/api/v1' || p === '/api/v1/')
    return json(200, { api: 'FrostByte v1', auth: 'Authorization: Bearer <jeton>', endpoints: ['/api/v1/status', '/api/v1/firmware', '/api/v1/porte'] });
  if (p.startsWith('/api/v1/')) {
    const ep = p.slice(8).replace(/\/$/, '');
    if (!['status', 'firmware', 'porte'].includes(ep)) return json(404, { erreur: 'endpoint inconnu' });
    if (!authentifie(req)) return json(401, { erreur: 'authentification requise', aide: 'Authorization: Bearer <jeton>' }, { 'WWW-Authenticate': 'Bearer' });
    if (ep === 'status') return json(200, { modele: 'FX-900', temperature: S.temp, porte: 'verrouillee', proprietaire: 'famille Martin', drapeau: F(8) });
    if (ep === 'firmware') {
      if ((req.headers['x-frostbyte-debug'] || '').toLowerCase() === 'on')
        return json(200, { version: '2.1.7', debug: true, cle_mise_a_jour: 'aucune signature verifiee', drapeau: F(9) });
      return json(200, { version: '2.1.7', debug: 'désactivé (voir la configuration)' });
    }
    if (ep === 'porte') {
      if (M === 'POST' || M === 'PUT') {
        const c = champs(req.data);
        if (c.__json) return json(400, { erreur: 'JSON invalide' });
        if ((c.action || '').toLowerCase() === 'ouvrir') return json(200, { porte: 'ouverte', message: 'Clac ! La porte du frigo est déverrouillée. Bonne glace.', drapeau: F(10) });
        return json(400, { erreur: 'action attendue : ouvrir' });
      }
      return json(200, { porte: 'verrouillee', usage: 'POST avec {"action":"ouvrir"}' });
    }
  }
  return rep(404, '<h1>404 Not Found</h1>');
}

const RAISON = { 200: 'OK', 400: 'Bad Request', 401: 'Unauthorized', 404: 'Not Found', 405: 'Method Not Allowed' };
function curl(args) {
  if (!args.length || args.includes('-h') || args.includes('--help'))
    return `curl — usage : curl [options] <url>
  -i            afficher les en-têtes de la réponse
  -I            seulement les en-têtes (requête HEAD)
  -v            mode bavard (requête + réponse)
  -X <méthode>  GET, POST, PUT...
  -d <données>  envoyer des données (passe en POST)
  -H <en-tête>  ajouter un en-tête, ex : -H "Nom: valeur"
  -u <id:mdp>   authentification Basic
  -b <cookie>   envoyer un cookie, ex : -b "session=..."
  -s / -L       acceptées`;
  const o = opts(args, { '-i': false, '-I': false, '-v': false, '-s': false, '-L': false, '-k': false, '-X': true, '-d': true, '--data': true, '-H': true, '-u': true, '-b': true, '-A': true, '-o': true, '--request': true, '--header': true });
  if (o.err) return 'curl : ' + o.err;
  if (o._.length !== 1) return 'curl : une seule URL attendue';
  let u = o._[0];
  if (!/^https?:\/\//.test(u)) u = 'http://' + u;
  const m = u.match(/^(https?):\/\/([^\/:?]+)(?::(\d+))?(\/[^\s]*)?$/);
  if (!m) return 'curl: (3) URL mal formée';
  const [, sch, host, port0, path0] = m;
  if (!estCible(host)) return hors(host);
  const port = +(port0 || (sch === 'https' ? 443 : 80));
  if (sch === 'https' || port === 443) return `curl: (7) Failed to connect to ${host} port 443: Connection refused`;
  if (port === 1883) return 'curl: (52) Empty reply from server\n(ce port parle MQTT, pas HTTP : essaie mosquitto_sub)';
  if (port === 22) return 'curl: (1) Received HTTP/0.9 when not allowed\n(SSH-2.0-OpenSSH_7.4 : ce n\'est pas un serveur web)';
  if (port === 4444) return 'curl: (52) Empty reply from server\n(service de diagnostic, pas du HTTP)';
  if (port !== 80) return `curl: (7) Failed to connect to ${host} port ${port}: Connection refused`;
  const data = (o['-d'] || []).concat(o['--data'] || []);
  let method = (o['-X'] || o['--request'] || [])[0] || (data.length ? 'POST' : o['-I'] ? 'HEAD' : 'GET');
  method = method.toUpperCase();
  const headers = {};
  for (const h of (o['-H'] || []).concat(o['--header'] || [])) { const i = h.indexOf(':'); if (i > 0) headers[h.slice(0, i).trim().toLowerCase()] = h.slice(i + 1).trim(); }
  if (o['-b']) headers['cookie'] = o['-b'][0];
  if (o['-A']) headers['user-agent'] = o['-A'][0];
  const req = { method, path: path0 || '/', headers, data: data.join('&'), user: o['-u'] ? o['-u'][0] : null };
  const r = web(req);
  const hl = [`HTTP/1.1 ${r.status} ${RAISON[r.status] || ''}`].concat(Object.entries(r.headers).map(([k, v]) => `${k}: ${v}`));
  const L = [];
  if (o['-v']) {
    L.push(`*   Trying ${CIBLE}:80...`, `* Connected to ${host} (${CIBLE}) port 80`, `> ${method} ${req.path} HTTP/1.1`, `> Host: ${host}`, `> User-Agent: ${headers['user-agent'] || 'curl/8.5.0'}`);
    for (const [k, v] of Object.entries(headers)) if (k !== 'user-agent') L.push(`> ${k}: ${v}`);
    if (req.user) L.push('> Authorization: Basic ' + (typeof btoa === 'function' ? btoa(unescape(encodeURIComponent(req.user))) : '...'));
    L.push('>');
    hl.forEach(x => L.push('< ' + x)); L.push('<');
  } else if (o['-i'] || o['-I']) { L.push(...hl, ''); }
  if (!o['-I'] && method !== 'HEAD') L.push(r.body);
  return L.join('\n').replace(/\n+$/, '');
}

/* ---------- hydra ---------- */
function lire(f) { return Object.prototype.hasOwnProperty.call(FICHIERS, f) ? FICHIERS[f].split('\n') : null; }
function hydra(args) {
  if (!args.length || args.includes('-h') || args.includes('--help'))
    return `Hydra v9.5 — usage : hydra [options] <cible> <service> ["module"]
  -l <login> / -L <fichier>   un identifiant ou une liste
  -p <mdp>   / -P <fichier>   un mot de passe ou une liste
  -V                          afficher chaque essai
  -f                          s'arrêter au premier trouvé
Services : ssh, http-post-form, http-get
Formulaire web : "/page:champ1=^USER^&champ2=^PASS^:F=texte_si_echec"`;
  const o = opts(args, { '-l': true, '-L': true, '-p': true, '-P': true, '-t': true, '-s': true, '-V': false, '-f': false, '-v': false, '-I': false });
  if (o.err) return 'hydra : ' + o.err;
  let [cible, service, module] = o._;
  if (cible && /^[a-z-]+:\/\//.test(cible)) { const m = cible.match(/^([a-z-]+):\/\/([^\/:]+)(?::\d+)?(\/.*)?$/); if (m) { module = service; service = m[1]; cible = m[2]; } }
  if (!cible || !service) return 'hydra : il faut une cible et un service (ex : hydra -l admin -P wordlist.txt ' + CIBLE + ' http-post-form "...")';
  if (!estCible(cible)) return hors(cible);
  let logins, mdps;
  if (o['-l']) logins = [o['-l'][0]]; else if (o['-L']) { logins = lire(o['-L'][0]); if (!logins) return `[ERROR] File for logins not found: ${o['-L'][0]}`; }
  if (o['-p']) mdps = [o['-p'][0]]; else if (o['-P']) { mdps = lire(o['-P'][0]); if (!mdps) return `[ERROR] File for passwords not found: ${o['-P'][0]}\n(fichiers disponibles : tape ls)`; }
  if (!logins || !mdps) return '[ERROR] I need at least either the -l, -L or -C option to know the login, and -p or -P for passwords';
  const n = logins.length * mdps.length;
  const tete = [`Hydra v9.5 (c) 2023 by van Hauser/THC — à n'utiliser que sur des cibles autorisées.`, '', `[DATA] max 16 tasks per 1 server, overall 16 tasks, ${n} login tries (l:${logins.length}/p:${mdps.length})`];
  if (service === 'ssh') return tete.concat([`[DATA] attacking ssh://${CIBLE}:22/`, `[ERROR] target ssh://${CIBLE}:22/ does not support password authentication (method reply 4).`, '(le SSH du frigo n\'accepte que les clés : bonne pratique ! Cherche une autre porte.)']).join('\n');
  if (service === 'mqtt') return tete.concat(['(le broker MQTT accepte les connexions anonymes : rien à deviner, connecte-toi directement avec mosquitto_sub)']).join('\n');
  if (service === 'http-get') return tete.concat([`[DATA] attacking http-get://${CIBLE}:80/`, '[ERROR] the page does not require basic authentication (le login du frigo est un formulaire : essaie http-post-form)']).join('\n');
  if (service !== 'http-post-form' && service !== 'http-form-post') return `[ERROR] Unknown service: ${service}`;
  if (!module) return '[ERROR] the http-post-form module needs a parameter: "/page:paramètres:condition"';
  const parts = module.split(':');
  if (parts.length < 3) return '[ERROR] module invalide. Format : "/login:user=^USER^&pass=^PASS^:F=Identifiants incorrects"';
  const [page, params] = parts, cond = parts.slice(2).join(':');
  const L = tete.concat([`[DATA] attacking http-post-form://${CIBLE}:80${page}:${params}:${cond}`]);
  if (o['-V']) { let k = 0; outer: for (const l of logins) for (const p of mdps) { L.push(`[ATTEMPT] target ${CIBLE} - login "${l}" - pass "${p}" - ${++k} of ${n}`); if (o['-f'] && l === 'admin' && p === MDP) break outer; } }
  const trouves = [];
  if (!/^\/login\/?$/.test(page)) { /* page sans formulaire : aucun résultat */ }
  else if (!/\^USER\^/.test(params) || !/\^PASS\^/.test(params)) return L.concat(['[ERROR] les paramètres doivent contenir ^USER^ et ^PASS^']).join('\n');
  else {
    const c = cond.match(/^(F|S)=(.*)$/);
    const echec = '<p class="erreur">Identifiants incorrects</p>', succes = `<p>Bienvenue admin !</p>`;
    const rep = (l, p) => { const ch = champs(params.replace('^USER^', encodeURIComponent(l)).replace('^PASS^', encodeURIComponent(p))); return ch.user === 'admin' && ch.pass === MDP ? succes : echec; };
    for (const l of logins) for (const p of mdps) {
      const body = rep(l, p);
      let ok;
      if (!c) ok = !body.includes(cond); else if (c[1] === 'F') ok = !body.includes(c[2]); else ok = body.includes(c[2]);
      if (ok) { trouves.push([l, p]); if (o['-f']) break; }
    }
  }
  for (const [l, p] of trouves) L.push(`[80][http-post-form] host: ${CIBLE}   login: ${l}   password: ${p}`);
  L.push(`1 of 1 target ${trouves.length ? 'successfully ' : ''}completed, ${trouves.length} valid password${trouves.length > 1 ? 's' : ''} found`);
  if (trouves.length > 3) L.push('', '(Beaucoup trop de « mots de passe valides » : ta condition d\'échec F=... ne correspond pas au vrai message d\'erreur de la page.)');
  return L.join('\n');
}

/* ---------- MQTT ---------- */
function correspond(filtre, topic) {
  if (topic.startsWith('$') && (filtre[0] === '#' || filtre[0] === '+')) return false;
  const f = filtre.split('/'), t = topic.split('/');
  for (let i = 0; i < f.length; i++) {
    if (f[i] === '#') return true;
    if (i >= t.length) return false;
    if (f[i] !== '+' && f[i] !== t[i]) return false;
  }
  return f.length === t.length;
}
function messages() {
  const m = [
    ['frigo/capteurs/temperature', String(S.temp)],
    ['frigo/capteurs/porte', 'fermee'],
    ['frigo/capteurs/humidite', '41'],
    ['frigo/inventaire', '{"lait":1,"oeufs":6,"yaourts":8,"glace_vanille":1}'],
    ['frigo/commande/aide', '{"cmd":"set_temp","valeur":<nombre>} ou {"cmd":"degivrage"} sur le topic frigo/commande'],
    ['frigo/debug', 'diag=ok ' + F(4)],
    ['$SYS/broker/version', 'mosquitto version 1.4.15'],
    ['$SYS/broker/uptime', '864213 seconds'],
    ['$SYS/broker/clients/connected', '3'],
    ['$SYS/broker/note_du_technicien', F(5)]
  ];
  if (S.alerte) m.push(['frigo/alerte', S.alerte]);
  for (const k in S.perso) m.push([k, S.perso[k]]);
  return m;
}
function connexion(o, outil) {
  const h = o['-h'] ? o['-h'][0] : 'localhost';
  if (h === 'localhost' || h === '127.0.0.1') return 'Error: Connection refused (pas de broker sur ta machine : précise l\'hôte avec -h)';
  if (!estCible(h)) return hors(h);
  const port = o['-p'] ? +o['-p'][0] : 1883;
  if (port !== 1883) return `Error: Connection refused (rien n'écoute en MQTT sur le port ${port})`;
  return null;
}
function msub(args) {
  if (!args.length || args.includes('--help'))
    return `mosquitto_sub — écouter des messages MQTT
  -h <hôte>   le broker
  -p <port>   (défaut 1883)
  -t <topic>  topic à écouter (répétable). Jokers : + (un niveau), # (tout)
  -v          afficher le nom du topic devant chaque message
  -C <n>      s'arrêter après n messages`;
  const o = opts(args, { '-h': true, '-p': true, '-t': true, '-v': false, '-C': true, '-u': true, '-P': true, '-W': true, '-d': false, '-q': true, '-R': false });
  if (o.err) return 'mosquitto_sub : ' + o.err;
  if (!o['-t']) return 'Error: You must specify a topic to subscribe to. (-t)';
  const e = connexion(o); if (e) return e;
  let lst = messages().filter(([t]) => o['-t'].some(f => correspond(f, t)));
  if (o['-C']) lst = lst.slice(0, Math.max(0, parseInt(o['-C'][0], 10) || 0));
  const L = lst.map(([t, v]) => o['-v'] ? `${t} ${v}` : v);
  if (!lst.length) L.push('(aucun message reçu sur ce topic...)');
  if (!o['-C']) L.push('^C');
  return L.join('\n');
}
function mpub(args) {
  if (!args.length || args.includes('--help'))
    return `mosquitto_pub — envoyer un message MQTT
  -h <hôte>  -p <port>  -t <topic>  -m <message>  -r (retenu)`;
  const o = opts(args, { '-h': true, '-p': true, '-t': true, '-m': true, '-r': false, '-u': true, '-P': true, '-q': true, '-d': false });
  if (o.err) return 'mosquitto_pub : ' + o.err;
  if (!o['-t'] || !o['-m']) return 'Error: Both topic and message must be supplied.';
  const e = connexion(o); if (e) return e;
  const t = o['-t'][0], m = o['-m'][0];
  if (/[#+]/.test(t)) return 'Error: Invalid publish topic, does it contain \'+\' or \'#\'?';
  if (t.startsWith('$SYS')) return '';
  if (t === 'frigo/commande') {
    let j; try { j = JSON.parse(m); } catch (x) { S.alerte = 'erreur : JSON invalide (voir frigo/commande/aide)'; return ''; }
    if (j.cmd === 'set_temp') {
      const v = Number(j.valeur);
      if (!isFinite(v)) { S.alerte = 'erreur : valeur numérique attendue'; return ''; }
      S.temp = Math.round(v * 10) / 10;
      S.alerte = v >= 10 ? `ALERTE température ${S.temp}°C — commande acceptée sans aucune authentification ! ${F(6)}` : `température réglée à ${S.temp}°C`;
    } else if (j.cmd === 'degivrage') S.alerte = 'dégivrage lancé (durée 20 min)';
    else S.alerte = 'erreur : commande inconnue (voir frigo/commande/aide)';
    return '';
  }
  S.perso[t] = m;
  return '';
}

/* ---------- shell ---------- */
const AIDE = `Commandes disponibles :
  ls, cat <fichier>          lire les fichiers fournis (commence par cat mission.txt)
  nmap ...                   découvrir les portes (ports) ouvertes
  curl ...                   parler au serveur web
  hydra ...                  tester des mots de passe en masse
  mosquitto_sub ...          écouter les messages MQTT
  mosquitto_pub ...          envoyer un message MQTT
  clear, whoami, history, reset
Chaque outil affiche son aide avec --help (ex : nmap --help).
Raccourcis : flèches haut/bas = historique, Tab = complétion.`;
function executer(ligne) {
  const t = tok(ligne);
  if (t === null) return 'erreur : guillemet non fermé';
  if (!t.length) return '';
  const [c, ...a] = t;
  switch (c) {
    case 'help': case 'aide': return AIDE;
    case 'ls': return Object.keys(FICHIERS).join('   ');
    case 'cat':
      if (!a.length) return 'cat : quel fichier ?';
      return a.map(f => Object.prototype.hasOwnProperty.call(FICHIERS, f) ? FICHIERS[f] : `cat: ${f}: Aucun fichier ou dossier de ce type`).join('\n');
    case 'whoami': return 'raton (équipe Violette)';
    case 'pwd': return '/home/raton';
    case 'nmap': return nmap(a);
    case 'curl': return curl(a);
    case 'hydra': return hydra(a);
    case 'mosquitto_sub': return msub(a);
    case 'mosquitto_pub': return mpub(a);
    case 'sudo': return 'raton n\'est pas dans le fichier sudoers. Cet incident sera signalé.';
    case 'ssh': return 'ssh : outil non installé sur ce poste (et le frigo n\'accepte que les clés).';
    case 'ping': return a.length && estCible(a[a.length - 1]) ? `PING ${CIBLE}: 64 bytes, time=2.1 ms\n--- 1 paquet, 0% de perte ---` : (a.length ? hors(a[a.length - 1]) : 'ping : cible ?');
    default: return `${c} : commande introuvable (tape help)`;
  }
}
function verifier(n, saisie) { return typeof saisie === 'string' && saisie.trim() === F(n); }

const API = { executer, verifier, tok, correspond, COMMANDES: ['help', 'ls', 'cat', 'nmap', 'curl', 'hydra', 'mosquitto_sub', 'mosquitto_pub', 'clear', 'whoami', 'history', 'reset'], FICHIERS: Object.keys(FICHIERS) };
if (typeof module !== 'undefined') module.exports = API; else root.Frigo = API;
})(this);
