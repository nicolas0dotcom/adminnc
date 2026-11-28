// AdminNC : surveillance et réveil à distance des tablettes de l'Écurie Roubaud.
//
// Réservé au compte personnel de Nicolas (rôle « admin » dans la base) :
//  - er_admin_overview : appareils (état envoyé par les tablettes, réveil) et santé de la base ;
//  - fonction Edge tablet-wake avec { device, workspace } : réveil par Firebase.
// Le compte commun de l'écurie est refusé par la base (ADMIN_ONLY).
(function () {
  'use strict';

  const $ = (s, root = document) => root.querySelector(s);
  const esc = v => String(v ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  // Lien reçu par e-mail (« Mot de passe oublié ») : lu avant que Supabase n'efface l'adresse.
  const linkParams = new URLSearchParams(location.hash.slice(1));
  let recovery = linkParams.get('type') === 'recovery';
  const linkError = linkParams.get('error_code') || linkParams.get('error');
  const cleanUrl = () => history.replaceState(null, '', location.pathname + location.search);

  const client = window.supabase.createClient(CONFIG.url, CONFIG.key, {
    auth: { persistSession: true, autoRefreshToken: true, storageKey: 'adminnc-connexion' }
  });

  let data = null;          // dernière vue d'ensemble
  let published = null;     // latest.json (version publiée de l'appli Android)
  let timer = null;
  const waking = new Map(); // appareil -> { id, since, message }

  // --- Outils -------------------------------------------------------------------
  let toastTimer = null;
  function toast(message, isError = false) {
    const box = $('#toast');
    box.textContent = message;
    box.className = 'toast visible' + (isError ? ' error' : '');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => { box.className = 'toast'; }, isError ? 7000 : 3500);
  }
  function friendly(error) {
    const text = (error && (error.message || error.code || String(error))) || 'Erreur inconnue';
    if (/ADMIN_ONLY/.test(text)) return 'Ce compte n’est pas administrateur. AdminNC est réservée au compte personnel de Nicolas.';
    if (/Invalid login credentials/.test(text)) return 'Identifiant ou mot de passe incorrect.';
    if (/Session revoked/.test(text)) return 'Session expirée. Reconnectez-vous.';
    if (/Failed to fetch|NetworkError|Load failed/.test(text)) return 'Pas de connexion Internet.';
    if (/different from the old password|same_password/.test(text)) return 'Le nouveau mot de passe doit être différent de l’ancien.';
    if (/Password should|weak_password/.test(text)) return 'Mot de passe trop faible. Choisissez-en un plus long, avec lettres et chiffres.';
    if (/rate limit|For security purposes/i.test(text)) return 'Trop de demandes. Attendez quelques minutes avant de réessayer.';
    if (/Auth session missing/.test(text)) return 'Lien expiré ou déjà utilisé. Demandez un nouveau lien.';
    return text;
  }
  const ago = iso => {
    if (!iso) return 'jamais';
    const s = Math.max(0, Math.round((Date.now() - Date.parse(iso)) / 1000));
    if (s < 60) return 'à l’instant';
    if (s < 3600) return `il y a ${Math.round(s / 60)} min`;
    if (s < 86400) return `il y a ${Math.floor(s / 3600)} h ${String(Math.round(s % 3600 / 60)).padStart(2, '0')}`;
    return `il y a ${Math.round(s / 86400)} j`;
  };
  const clock = value => value ? new Intl.DateTimeFormat('fr-FR', { timeZone: 'Europe/Paris', day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' }).format(new Date(value)) : '—';
  const versionCode = v => String(v || '').split('.').map(n => parseInt(n, 10) || 0).reduce((a, n) => a * 1000 + n, 0);
  const platformLabel = p => ({ android: 'Tablette Android', ios: 'iPhone / iPad', web: 'Page web', inconnu: 'Navigateur' }[p] || p || 'Appareil');

  // --- Connexion ------------------------------------------------------------------
  function showLogin(message = '') {
    document.body.classList.remove('connected');
    stopTimer();
    $('#main').innerHTML = `
      <form id="login" class="login">
        <img src="images/logo.png" alt="" width="96" height="96">
        <h1>AdminNC</h1>
        <p class="muted">Réservé au compte personnel de Nicolas.</p>
        <label>Adresse e-mail<input id="l-email" type="email" autocomplete="username" required></label>
        <label>Mot de passe<input id="l-password" type="password" autocomplete="current-password" required></label>
        <p class="error-text" role="alert">${esc(message)}</p>
        <button class="button primary" id="l-submit">Se connecter</button>
        <button type="button" class="link-button" id="l-forgot">Mot de passe oublié ?</button>
      </form>`;
    $('#l-forgot').onclick = () => showForgot($('#l-email').value.trim());
    $('#login').onsubmit = async e => {
      e.preventDefault();
      const button = $('#l-submit');
      button.disabled = true; button.textContent = 'Connexion…';
      const { error } = await client.auth.signInWithPassword({ email: $('#l-email').value.trim(), password: $('#l-password').value });
      if (error) { showLogin(friendly(error)); return; }
      start();
    };
  }

  // --- Mot de passe oublié -----------------------------------------------------------
  // 1. On demande l'envoi d'un lien par e-mail. Le message est le même que l'adresse
  //    existe ou non, pour ne pas révéler quels comptes existent.
  function showForgot(email = '', message = '') {
    document.body.classList.remove('connected');
    stopTimer();
    $('#main').innerHTML = `
      <form id="forgot" class="login">
        <img src="images/logo.png" alt="" width="96" height="96">
        <h1>Mot de passe oublié</h1>
        <p class="muted">Indiquez l’adresse e-mail du compte. Vous recevrez un lien pour choisir un nouveau mot de passe.</p>
        <label>Adresse e-mail<input id="f-email" type="email" autocomplete="username" required value="${esc(email)}"></label>
        <p class="error-text" role="alert">${esc(message)}</p>
        <button class="button primary" id="f-submit">Envoyer le lien</button>
        <button type="button" class="link-button" id="f-back">Retour à la connexion</button>
      </form>`;
    $('#f-back').onclick = () => showLogin();
    $('#forgot').onsubmit = async e => {
      e.preventDefault();
      const address = $('#f-email').value.trim();
      const button = $('#f-submit');
      button.disabled = true; button.textContent = 'Envoi…';
      const { error } = await client.auth.resetPasswordForEmail(address, { redirectTo: location.origin + location.pathname });
      if (error) { showForgot(address, friendly(error)); return; }
      $('#main').innerHTML = `
        <div class="login">
          <img src="images/logo.png" alt="" width="96" height="96">
          <h1>E-mail envoyé</h1>
          <p>Si <strong>${esc(address)}</strong> correspond au compte, un e-mail vient de partir.</p>
          <p class="muted">Ouvrez le lien qu’il contient pour choisir un nouveau mot de passe. Pensez à regarder dans les courriers indésirables. Le lien n’est valable qu’un temps limité.</p>
          <button type="button" class="button" id="f-done">Retour à la connexion</button>
        </div>`;
      $('#f-done').onclick = () => showLogin();
    };
  }

  // 2. Au retour du lien, Supabase ouvre une session de récupération : on demande le nouveau mot de passe.
  function showNewPassword(email, message = '') {
    document.body.classList.remove('connected');
    stopTimer();
    $('#main').innerHTML = `
      <form id="reset" class="login">
        <img src="images/logo.png" alt="" width="96" height="96">
        <h1>Nouveau mot de passe</h1>
        <label>Compte<input id="r-email" type="email" autocomplete="username" value="${esc(email)}" readonly></label>
        <label>Nouveau mot de passe<input id="r-password" type="password" autocomplete="new-password" minlength="8" required></label>
        <label>Confirmer le mot de passe<input id="r-confirm" type="password" autocomplete="new-password" minlength="8" required></label>
        <p class="error-text" role="alert">${esc(message)}</p>
        <button class="button primary" id="r-submit">Enregistrer</button>
      </form>`;
    $('#reset').onsubmit = async e => {
      e.preventDefault();
      const password = $('#r-password').value;
      if (password !== $('#r-confirm').value) { showNewPassword(email, 'Les deux mots de passe ne sont pas identiques.'); return; }
      const button = $('#r-submit');
      button.disabled = true; button.textContent = 'Enregistrement…';
      const { error } = await client.auth.updateUser({ password });
      if (error) { showNewPassword(email, friendly(error)); return; }
      recovery = false;
      cleanUrl();
      toast('Mot de passe changé.');
      start();
    };
  }

  async function start() {
    document.body.classList.add('connected');
    $('#main').innerHTML = '<p class="loading">Chargement de l’écurie…</p>';
    try {
      await load();
    } catch (error) {
      const text = friendly(error);
      if (/administrateur|expirée/.test(text)) { await client.auth.signOut(); showLogin(text); return; }
      $('#main').innerHTML = `<p class="loading">${esc(text)}</p>`;
    }
    startTimer();
  }

  // --- Données --------------------------------------------------------------------
  async function load() {
    const { data: overview, error } = await client.rpc('er_admin_overview', { p_workspace: null });
    if (error) throw error;
    data = overview;
    if (!published || Date.now() - published.at > 10 * 60000) loadPublished();
    render();
  }

  async function loadPublished() {
    try {
      const r = await fetch(CONFIG.url + '/storage/v1/object/updates/latest.json?t=' + Date.now(), { headers: { apikey: CONFIG.key }, cache: 'no-store' });
      if (!r.ok) throw new Error(String(r.status));
      published = { ...(await r.json()), at: Date.now() };
      render();
    } catch (e) { published = { error: true, at: Date.now() }; }
  }

  function startTimer() {
    stopTimer();
    timer = setInterval(() => { if (document.visibilityState === 'visible') load().catch(error => toast(friendly(error), true)); }, waking.size ? 2500 : 30000);
  }
  function stopTimer() { if (timer) clearInterval(timer); timer = null; }

  // --- Réveil -----------------------------------------------------------------------
  async function wake(device) {
    const { data: { session } } = await client.auth.getSession();
    if (!session) { showLogin('Reconnectez-vous.'); return; }
    waking.set(device, { since: Date.now(), message: 'Envoi de la demande…' });
    render(); startTimer();
    try {
      const r = await fetch(CONFIG.url + '/functions/v1/tablet-wake', {
        method: 'POST',
        headers: { Authorization: 'Bearer ' + session.access_token, apikey: CONFIG.key, 'Content-Type': 'application/json' },
        body: JSON.stringify({ device, workspace: data.workspace })
      });
      const body = await r.json().catch(() => ({}));
      if (!r.ok) {
        const reasons = {
          rate_limited: 'Une demande a déjà été envoyée il y a moins de 30 s.',
          not_registered: 'Cette tablette n’est pas inscrite à Firebase (ouvrir l’appli une fois avec Internet).',
          tablet_not_allowed: 'Demande refusée par la base (compte ou tablette).',
          firebase_send_failed: 'Firebase a refusé l’envoi.',
          sign_in: 'Reconnectez-vous.'
        };
        throw new Error(reasons[body.error] || body.message || 'Réveil impossible (' + r.status + ').');
      }
      waking.set(device, { id: body.id, since: Date.now(), message: 'Envoyé · en attente de la tablette…' });
      await load();
    } catch (error) {
      waking.delete(device);
      toast(friendly(error), true);
      render(); startTimer();
    }
  }

  // Suivi : la tablette accuse réception (receivedAt) ; abandon après 60 s.
  function followWakes() {
    for (const [device, w] of waking) {
      const d = (data?.devices || []).find(x => x.device === device);
      if (w.id && d?.wake?.id === w.id && d.wake.receivedAt) {
        const s = Math.max(0, (Date.parse(d.wake.receivedAt) - Date.parse(d.wake.requestedAt)) / 1000);
        toast(`${d.name} a reçu le réveil en ${s.toFixed(1).replace('.', ',')} s.`);
        waking.delete(device);
      } else if (Date.now() - w.since > 60000) {
        toast(`${d?.name || 'La tablette'} n’a pas confirmé le réveil (éteinte, sans réseau ou sans Google Play ?).`, true);
        waking.delete(device);
      }
    }
    if (!waking.size && timer) startTimer();
  }

  // --- Affichage ------------------------------------------------------------------------
  function alertsFor(d) {
    const s = d.status || {}, e = s.energy || {}, live = s.live || {};
    const out = [];
    const silentMin = d.lastSeen ? (Date.now() - Date.parse(d.lastSeen)) / 60000 : Infinity;
    if (d.state !== 'approved' && d.state !== 'legacy') out.push({ level: 'bad', text: 'Bloquée' });
    if (d.platform === 'android') {
      if (silentMin > 24 * 60) out.push({ level: 'bad', text: 'Silencieuse depuis plus de 24 h' });
      else if (silentMin > 120) out.push({ level: 'warn', text: 'Pas de nouvelles depuis ' + ago(d.lastSeen).replace('il y a ', '') });
      if (e.criticalBattery) out.push({ level: 'bad', text: 'Batterie critique' });
      else if (e.lowBattery) out.push({ level: 'warn', text: 'Batterie faible' });
      if (published?.versionName && d.version && versionCode(d.version) < versionCode(published.versionName)) out.push({ level: 'warn', text: `Version ${d.version} (publiée : ${published.versionName})` });
      if (!d.wake) out.push({ level: 'warn', text: 'Réveil Firebase non inscrit' });
      if (s.directError) out.push({ level: 'warn', text: 'Direct : ' + s.directError });
      if (s.busy && live.sessionId && !live.paused && silentMin > 5) out.push({ level: 'warn', text: 'Séance en cours sans nouvelles' });
    }
    return out;
  }

  function sensor(label, connected, battery) {
    const cls = connected ? 'ok' : 'off';
    return `<span class="sensor ${cls}">${esc(label)} ${connected ? 'connecté' : 'absent'}${Number.isFinite(battery) ? ' · ' + battery + ' %' : ''}</span>`;
  }

  function tabletCard(d) {
    const s = d.status || {}, e = s.energy || {}, live = s.live || {}, screen = s.screen || {}, dash = s.dashboard || {};
    const online = d.lastSeen && Date.now() - Date.parse(d.lastSeen) < 2 * 60000;
    const alerts = alertsFor(d);
    const w = waking.get(d.device);
    const battery = Number.isFinite(e.batteryPercent) ? e.batteryPercent : dash.batteryLevel;
    const session = s.busy && live.sessionId
      ? `<p class="session"><strong>${esc(dash.horseName || 'Séance')}</strong> · ${esc(live.driver || '—')} · ${live.paused ? 'en pause' : 'en cours'}${live.elapsed ? ' · ' + Math.round(live.elapsed / 60) + ' min' : ''}</p>`
      : `<p class="session muted">${esc(dash.screen === 'session' ? 'Écran de séance' : 'Aucune séance en cours')}</p>`;
    return `<article class="card tablet ${alerts.some(a => a.level === 'bad') ? 'bad' : alerts.length ? 'warn' : 'good'}">
      <header class="card-head">
        <span class="led ${online ? 'on' : ''}" aria-hidden="true"></span>
        <div class="grow"><h3>${esc(d.name || d.device)}</h3><small>${esc(platformLabel(d.platform))} · v${esc(d.version || '?')} · vue ${esc(ago(d.lastSeen))}</small></div>
        ${Number.isFinite(battery) ? `<span class="battery ${battery <= 20 ? 'low' : ''}" title="Batterie">${battery} %${e.charging || e.plugged ? ' ⚡' : ''}</span>` : ''}
      </header>
      ${alerts.length ? `<ul class="alerts">${alerts.map(a => `<li class="${a.level}">${esc(a.text)}</li>`).join('')}</ul>` : '<p class="all-good">Tout va bien</p>'}
      ${session}
      <div class="sensors">
        ${sensor('Cardio', live.hrConnected, live.hrBatteryPercent)}
        ${sensor('Roue', live.wheelConnected, live.wheelBatteryPercent)}
        <span class="sensor ${live.gpsStatus && !/coupé|indisponible/i.test(live.gpsStatus) ? 'ok' : 'off'}">GPS : ${esc(live.gpsStatus || '—')}</span>
      </div>
      <dl class="facts">
        <dt>Écran</dt><dd>${esc(screen.status || (screen.sleeping ? 'Éteint' : '—'))}</dd>
        <dt>Réglages</dt><dd>${esc(s.settingsMessage || '—')}</dd>
        <dt>Réveil</dt><dd>${d.wake ? `inscrit · dernier envoi ${esc(clock(d.wake.requestedAt))}${d.wake.receivedAt ? ', reçu ' + esc(clock(d.wake.receivedAt)) : d.wake.requestedAt ? ', non confirmé' : ''}` : 'non inscrit'}</dd>
        <dt>Mises à jour</dt><dd>${dash.autoUpdates === false ? 'automatiques désactivées' : 'automatiques'}</dd>
      </dl>
      ${d.platform === 'android' && d.wake ? `<button type="button" class="button ${w ? '' : 'primary'}" data-wake="${esc(d.device)}" ${w ? 'disabled' : ''}>${w ? esc(w.message) : 'Réveiller la tablette'}</button>` : ''}
    </article>`;
  }

  function healthCard(h) {
    const counts = h.counts || {};
    const last = h.lastSession;
    const cron = (h.cron || []).map(c => `${esc(c.job)} (${esc(c.schedule)}) : ${c.last ? esc(c.last.status) + ' le ' + esc(clock(c.last.end)) : 'pas encore lancée'}`).join('<br>') || '—';
    const pub = published?.versionName ? `v${esc(published.versionName)} (${Math.round((published.size || 0) / 1048576)} Mo)` : published?.error ? 'illisible' : '…';
    return `<section class="card health">
      <h2>Santé de la base</h2>
      <div class="tiles">
        <div><em>Séances aujourd’hui</em><strong>${esc(h.sessionsToday ?? '—')}</strong></div>
        <div><em>Planning</em><strong>${esc(h.plansToday ?? 0)} / ${esc(h.plansTomorrow ?? 0)}</strong><span>aujourd’hui / demain</span></div>
        <div><em>File de notifications</em><strong>${esc(h.pushQueue ?? 0)}</strong></div>
        <div><em>Taille</em><strong>${esc(h.dbSize || '—')}</strong></div>
      </div>
      <dl class="facts">
        <dt>Dernière séance</dt><dd>${last ? `${esc(last.horse || '?')} · ${esc(last.driver || '?')} · ${esc(clock(last.started))} (${esc(last.device || '?')})` : '—'}</dd>
        <dt>Fiches</dt><dd>${esc(counts.horse || 0)} chevaux · ${esc(counts.plan || 0)} plans · ${esc(counts.session || 0)} séances · ${esc(counts.sessionChunk || 0)} blocs de mesures</dd>
        <dt>Révision</dt><dd>${esc(h.revision ?? '—')}</dd>
        <dt>Reçus de synchro</dt><dd>${esc(h.receipts?.count ?? 0)} (plus ancien : ${esc(clock(h.receipts?.oldest))}, purgés après 90 j)</dd>
        <dt>Tâches planifiées</dt><dd>${cron}</dd>
        <dt>Appli publiée</dt><dd>${pub}</dd>
      </dl>
      ${(h.deviceAudit || []).length ? `<details><summary>Derniers changements d’appareils</summary><ul class="audit">${h.deviceAudit.map(a => `<li>${esc(clock(a.created_at))} · ${esc(a.action)} · ${esc(nameOf(a.device))}</li>`).join('')}</ul></details>` : ''}
    </section>`;
  }

  const nameOf = device => (data?.devices || []).find(d => d.device === device)?.name || (device || '').slice(0, 8);

  function render() {
    if (!data || !document.body.classList.contains('connected')) return;
    followWakes();
    const devices = data.devices || [];
    const tablets = devices.filter(d => d.platform === 'android');
    const others = devices.filter(d => d.platform !== 'android');
    const problems = tablets.reduce((n, d) => n + (alertsFor(d).some(a => a.level === 'bad') ? 1 : 0), 0);
    const warnings = tablets.reduce((n, d) => n + (alertsFor(d).length ? 1 : 0), 0) - problems;
    $('#refreshed').textContent = 'Actualisé ' + new Intl.DateTimeFormat('fr-FR', { hour: '2-digit', minute: '2-digit', second: '2-digit' }).format(new Date());
    $('#main').innerHTML = `
      <div class="summary ${problems ? 'bad' : warnings ? 'warn' : 'good'}">
        <strong>${problems ? `${problems} tablette${problems > 1 ? 's' : ''} en problème` : warnings ? `${warnings} point${warnings > 1 ? 's' : ''} à surveiller` : 'Tout va bien'}</strong>
        <span>${tablets.length} tablette${tablets.length > 1 ? 's' : ''} · ${others.length} autre${others.length > 1 ? 's' : ''} appareil${others.length > 1 ? 's' : ''}</span>
      </div>
      <h2 class="section">Tablettes</h2>
      <div class="grid">${tablets.map(tabletCard).join('') || '<p class="muted">Aucune tablette.</p>'}</div>
      <div class="columns">
        ${healthCard(data.health || {})}
        <section class="card">
          <h2>Autres appareils</h2>
          <ul class="others">${others.map(d => `<li><span class="led ${d.lastSeen && Date.now() - Date.parse(d.lastSeen) < 120000 ? 'on' : ''}"></span><span class="grow"><strong>${esc(d.name || d.device)}</strong><small>${esc(platformLabel(d.platform))}${d.version ? ' · ' + esc(d.version) : ''}</small></span><small class="${d.state === 'approved' || d.state === 'legacy' ? '' : 'bad-text'}">${d.state === 'approved' || d.state === 'legacy' ? esc(ago(d.lastSeen)) : 'bloqué'}</small></li>`).join('') || '<li class="muted">Aucun.</li>'}</ul>
        </section>
      </div>`;
    for (const b of document.querySelectorAll('[data-wake]')) b.onclick = () => {
      const name = nameOf(b.dataset.wake);
      if (confirm(`Réveiller ${name} ?\n\nSon écran s’allume, une notification apparaît et l’appli reste éveillée 5 minutes.`)) wake(b.dataset.wake);
    };
  }

  // --- Démarrage ----------------------------------------------------------------------
  $('#refresh').onclick = () => load().then(() => toast('Actualisé.')).catch(error => toast(friendly(error), true));
  $('#logout').onclick = async () => { if (!confirm('Se déconnecter d’AdminNC ?')) return; await client.auth.signOut(); data = null; showLogin(); };
  document.addEventListener('visibilitychange', () => { if (document.visibilityState === 'visible' && data) load().catch(() => {}); });

  client.auth.onAuthStateChange(event => { if (event === 'PASSWORD_RECOVERY') recovery = true; });

  (async () => {
    const { data: { session } } = await client.auth.getSession();
    if (linkError && !session) { cleanUrl(); showForgot('', 'Ce lien n’est plus valable (expiré ou déjà utilisé). Demandez-en un nouveau.'); return; }
    if (session && recovery) showNewPassword(session.user.email || '');
    else if (session) start();
    else showLogin();
  })();
})();
