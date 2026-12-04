(function () {
'use strict';
const $ = s => document.querySelector(s);
const esc = s => String(s).replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));

const DEFIS = [
  { t: 'La porte cachée', o: 'nmap', d: 'Le frigo a plus de portes ouvertes qu’il n’y paraît.',
    h: ['Un scan normal ne regarde que les 1000 ports les plus courants. Et les 64 535 autres ?', 'Une fois le port trouvé, demande à nmap la version du service qui tourne dessus.'] },
  { t: 'Les robots', o: 'curl', d: 'Le serveur web a un fichier destiné aux moteurs de recherche.',
    h: ['Tous les sites peuvent avoir un fichier qui liste ce que les robots ne doivent pas visiter.', 'Son nom : robots.txt, à la racine du site.'] },
  { t: 'Sauvegarde oubliée', o: 'curl', d: 'Quelqu’un a laissé traîner un fichier de configuration.',
    h: ['Le fichier robots.txt mentionne un dossier.', 'Les dossiers mal configurés affichent la liste de leurs fichiers.'] },
  { t: 'Le frigo bavard', o: 'mosquitto_sub', d: 'Le frigo publie ses mesures en MQTT. Qui a le droit d’écouter ?',
    h: ['Le broker MQTT (port 1883) accepte les connexions sans mot de passe.', 'Abonne-toi à tous les topics d’un coup : le joker « # » sert à ça. Pense à -v pour voir le nom des topics.'] },
  { t: 'Les coulisses du broker', o: 'mosquitto_sub', d: 'Le broker lui-même publie des informations sur son fonctionnement.',
    h: ['Le joker « # » ne capte pas les topics qui commencent par « $ ».', 'Ces topics système sont sous $SYS/. Mets le topic entre apostrophes pour que le shell ne touche pas au $.'] },
  { t: 'Les yaourts en danger', o: 'mosquitto_pub', d: 'Si tout le monde peut écouter… tout le monde peut-il aussi parler ?',
    h: ['Un des topics explique le format des commandes acceptées.', 'Envoie une température beaucoup trop chaude, puis écoute le topic où le frigo réagit.'] },
  { t: 'Une clé trop faible', o: 'hydra', d: 'L’espace administrateur est protégé par un mot de passe. Vraiment protégé ?',
    h: ['La config donne l’identifiant. Le fichier wordlist.txt contient des mots de passe courants. Regarde le formulaire /login : noms des champs, message en cas d’échec.', 'hydra … http-post-form "/login:user=^USER^&pass=^PASS^:F=<message d’échec>". Puis connecte-toi avec curl -d.'] },
  { t: 'Le jeton', o: 'curl', d: 'L’application mobile utilise une API. Elle réclame une authentification.',
    h: ['La page d’accueil indique où se trouve l’API, et le login t’a donné un jeton.', 'Ajoute un en-tête avec -H "Authorization: Bearer <jeton>".'] },
  { t: 'Mode debug', o: 'curl', d: 'Le firmware garde un mode caché pour les techniciens.',
    h: ['Relis la sauvegarde de configuration jusqu’au bout.', 'Un en-tête HTTP personnalisé active le debug sur /api/v1/firmware.'] },
  { t: 'La porte du frigo', o: 'curl', d: 'Dernière étape : ouvre la porte à distance.',
    h: ['Commence par une simple requête GET sur l’endpoint de la porte : il explique comment l’utiliser.', 'Il faut une requête POST avec des données JSON (-X POST -d \'…\'), et toujours ton jeton.'] }
];

const CLE = 'frigo-ctf-v1';
let fait = [];
try { fait = JSON.parse(localStorage.getItem(CLE) || '[]'); } catch (e) {}
const sauver = () => { try { localStorage.setItem(CLE, JSON.stringify(fait)); } catch (e) {} };

function rendreDefis() {
  const ol = $('#defis');
  ol.innerHTML = DEFIS.map((d, i) => {
    const n = i + 1, ok = fait.includes(n);
    return `<li class="defi${ok ? ' fait' : ''}" data-n="${n}">
      <h3>${n}. ${esc(d.t)} <small>${esc(d.o)}</small></h3>
      <p>${esc(d.d)}</p>
      ${ok ? '<div class="msg ok">Validé · +100 pts</div>' : `<form><input aria-label="Drapeau ${n}" placeholder="FRIGO{...}"><button>Valider</button></form><div class="msg"></div>`}
      <details><summary>Indice 1</summary><p>${esc(d.h[0])}</p></details>
      <details><summary>Indice 2</summary><p>${esc(d.h[1])}</p></details>
    </li>`;
  }).join('');
  $('#pts').textContent = fait.length * 100;
}
$('#defis').addEventListener('submit', e => {
  e.preventDefault();
  const li = e.target.closest('.defi'), n = +li.dataset.n, v = li.querySelector('input').value;
  if (Frigo.verifier(n, v)) {
    if (!fait.includes(n)) fait.push(n);
    sauver(); rendreDefis();
    if (fait.length === DEFIS.length) ecrire('\n*** 10/10 — Le frigo est entièrement compromis. Bravo Raton, l’équipe Violette gagne 1000 points ! ***\n', 'f');
  } else {
    const m = li.querySelector('.msg'); m.className = 'msg ko';
    m.textContent = /^FRIGO\{.+\}$/.test(v.trim()) ? 'Ce n’est pas le drapeau de ce défi.' : 'Format attendu : FRIGO{...}';
  }
});
$('#raz').onclick = () => { if (confirm('Effacer ta progression ?')) { fait = []; sauver(); rendreDefis(); } };

/* ---------- terminal ---------- */
const out = $('#out'), cmd = $('#cmd');
function ecrire(t, cls) {
  const d = document.createElement('div');
  if (cls) d.className = cls;
  d.innerHTML = esc(t).replace(/FRIGO\{[^}\s]*\}/g, m => `<span class="f">${m}</span>`);
  out.appendChild(d); out.scrollTop = out.scrollHeight;
}
const hist = []; let hi = 0;
function majFrigo() {
  const r = Frigo.executer('mosquitto_sub -h 10.13.0.233 -t frigo/capteurs/temperature -C 1');
  const t = parseFloat(r); if (!isNaN(t)) { $('#t-ecran').textContent = t; $('#t-ecran').parentNode.classList.toggle('chaud', t >= 10); }
}
$('#ligne').addEventListener('submit', e => {
  e.preventDefault();
  const l = cmd.value; cmd.value = '';
  const d = document.createElement('div'); d.className = 'c';
  d.innerHTML = '<b>raton@kali:~$</b> ' + esc(l); out.appendChild(d);
  if (l.trim()) { hist.push(l); } hi = hist.length;
  const c = l.trim().split(/\s+/)[0];
  if (c === 'clear') { out.innerHTML = ''; return; }
  if (c === 'history') { ecrire(hist.map((h, i) => `${String(i + 1).padStart(4)}  ${h}`).join('\n')); return; }
  if (c === 'reset') { location.reload(); return; }
  const r = Frigo.executer(l);
  if (r) ecrire(r);
  if (/porte"?:\s*"ouverte/.test(r)) $('#led').classList.add('ouvert');
  out.scrollTop = out.scrollHeight;
  majFrigo();
});
cmd.addEventListener('keydown', e => {
  if (e.key === 'ArrowUp') { if (hi > 0) cmd.value = hist[--hi]; e.preventDefault(); }
  else if (e.key === 'ArrowDown') { hi = Math.min(hist.length, hi + 1); cmd.value = hist[hi] || ''; e.preventDefault(); }
  else if (e.key === 'Tab') {
    e.preventDefault();
    const parts = cmd.value.split(' '), last = parts[parts.length - 1];
    const pool = parts.length === 1 ? Frigo.COMMANDES : Frigo.FICHIERS.concat(['10.13.0.233']);
    const m = pool.filter(x => x.startsWith(last));
    if (m.length === 1) { parts[parts.length - 1] = m[0]; cmd.value = parts.join(' ') + (parts.length === 1 ? ' ' : ''); }
    else if (m.length > 1) ecrire(m.join('   '), 'n');
  }
});
document.querySelector('.term').addEventListener('click', () => { if (!getSelection().toString()) cmd.focus(); });

rendreDefis();
ecrire(`FrostByte FX-900 — TP « Pirater un frigo connecté »
Ta cible : 10.13.0.233. Tu as 10 drapeaux à trouver.
Commence par :  cat mission.txt      (ou help pour la liste des commandes)
`, 'n');
})();
