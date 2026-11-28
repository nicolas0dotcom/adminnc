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
  // Lien « mot de passe oublié » reçu par e-mail : à lire avant que supabase-js n'efface l'adresse.
  const linkHash = new URLSearchParams(location.hash.slice(1));
  const recoveryLink = linkHash.get('type') === 'recovery';
  const linkError = linkHash.get('error_description');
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
    if (/Device changed/.test(text)) return 'La tablette vient de changer : actualisez puis recommencez.';
    if (/Invalid name/.test(text)) return 'Nom refusé : 1 à 80 caractères, sans caractère spécial invisible.';
    if (/Administrator required/.test(text)) return 'Ce compte n’a pas le droit de modifier les appareils.';
    if (/Cannot disable current administration device/.test(text)) return 'Impossible de supprimer l’appareil depuis lequel vous administrez.';
    if (/rate limit/i.test(text)) return 'Trop d’e-mails demandés : utilisez le dernier lien reçu, ou réessayez dans une heure.';
    if (/Failed to fetch|NetworkError|Load failed/.test(text)) return 'Pas de connexion Internet.';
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
        <button type="button" class="button" id="l-forgot">Mot de passe oublié</button>
      </form>`;
    $('#l-forgot').onclick = async () => {
      const email = $('#l-email').value.trim();
      if (!email) { toast('Indiquez d’abord l’adresse e-mail.', true); return; }
      const { error } = await client.auth.resetPasswordForEmail(email, { redirectTo: location.origin + location.pathname });
      if (error) toast(friendly(error), true);
      else toast('Si ce compte existe, un lien de réinitialisation vient d’être envoyé par e-mail.');
    };
    $('#login').onsubmit = async e => {
      e.preventDefault();
      const button = $('#l-submit');
      button.disabled = true; button.textContent = 'Connexion…';
      const { error } = await client.auth.signInWithPassword({ email: $('#l-email').value.trim(), password: $('#l-password').value });
      if (error) { showLogin(friendly(error)); return; }
      start();
    };
  }

  // Double authentification : Supabase exige une session AAL2 pour changer le mot de passe.
  let totpFactor;
  async function findTotpFactor() {
    if (totpFactor !== undefined) return totpFactor;
    const { data: factors, error } = await client.auth.mfa.listFactors();
    totpFactor = error ? null : ((factors?.totp || []).find(f => f.status === 'verified') || null);
    return totpFactor;
  }

  async function showNewPassword(message = '') {
    document.body.classList.remove('connected');
    stopTimer();
    const factor = await findTotpFactor();
    $('#main').innerHTML = `
      <form id="newpass" class="login">
        <img src="images/logo.png" alt="" width="96" height="96">
        <h1>Nouveau mot de passe</h1>
        <p class="muted">Choisissez le nouveau mot de passe d’AdminNC (10 caractères au moins).</p>
        <label>Nouveau mot de passe<input id="n-password" type="password" autocomplete="new-password" minlength="10" required></label>
        <label>Confirmer<input id="n-confirm" type="password" autocomplete="new-password" minlength="10" required></label>
        ${factor ? '<label>Code de l’application d’authentification<input id="n-code" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" maxlength="6" required></label>' : ''}
        <p class="error-text" role="alert">${esc(message)}</p>
        <button class="button primary" id="n-submit">Enregistrer</button>
      </form>`;
    $('#newpass').onsubmit = async e => {
      e.preventDefault();
      const password = $('#n-password').value;
      if (password !== $('#n-confirm').value) { showNewPassword('Les deux mots de passe sont différents.'); return; }
      $('#n-submit').disabled = true;
      if (factor) {
        const { error: mfaError } = await client.auth.mfa.challengeAndVerify({ factorId: factor.id, code: $('#n-code').value.trim() });
        if (mfaError) { showNewPassword(/invalid|expired/i.test(mfaError.message || '') ? 'Code d’authentification incorrect ou expiré.' : friendly(mfaError)); return; }
      }
      const { error } = await client.auth.updateUser({ password });
      if (error) { showNewPassword(friendly(error)); return; }
      history.replaceState(null, '', location.pathname);
      toast('Mot de passe enregistré.');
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

  // --- Renommer ----------------------------------------------------------------------
  // er_device_admin (rôle owner ou admin) : le nom choisi ici reste prioritaire sur celui envoyé par la tablette.
  // Boîte de saisie dans la page (pas de prompt() : certains navigateurs le bloquent).
  function rename(device) {
    const current = nameOf(device);
    let dlg = document.getElementById('rename-dialog');
    if (!dlg) { dlg = document.createElement('dialog'); dlg.id = 'rename-dialog'; dlg.className = 'rename-dialog'; document.body.appendChild(dlg); }
    dlg.innerHTML = `
      <form method="dialog" class="rename-form">
        <h2>Renommer</h2>
        <label>Nouveau nom<input id="r-name" maxlength="80" required value="${esc(current)}"></label>
        <p class="error-text" id="r-error" role="alert"></p>
        <div class="rename-actions">
          <button type="button" class="button" id="r-cancel">Annuler</button>
          <button type="submit" class="button primary" id="r-save">Enregistrer</button>
        </div>
      </form>`;
    const input = dlg.querySelector('#r-name'), save = dlg.querySelector('#r-save'), errorBox = dlg.querySelector('#r-error');
    dlg.querySelector('#r-cancel').onclick = () => dlg.close();
    dlg.querySelector('form').onsubmit = async e => {
      e.preventDefault();
      const name = input.value.trim();
      if (!name) { errorBox.textContent = 'Indiquez un nom.'; return; }
      if (name === current) { dlg.close(); return; }
      save.disabled = true; save.textContent = 'Enregistrement…'; errorBox.textContent = '';
      try {
        const { data: list, error: listError } = await client.rpc('er_device_admin', { p_workspace: data.workspace, p_action: 'list', p_body: {} });
        if (listError) throw listError;
        const d = (list?.devices || []).find(x => x.id === device);
        if (!d) throw new Error('Appareil introuvable dans la base : actualisez.');
        const { error } = await client.rpc('er_device_admin', { p_workspace: data.workspace, p_action: 'rename', p_body: { device, revision: d.revision, name } });
        if (error) throw error;
        dlg.close();
        toast(`Renommée « ${name} ».`);
        await load();
      } catch (error) {
        errorBox.textContent = friendly(error);
        save.disabled = false; save.textContent = 'Enregistrer';
      }
    };
    if (typeof dlg.showModal === 'function') dlg.showModal(); else dlg.setAttribute('open', '');
    input.focus(); input.select();
  }

  // --- Supprimer --------------------------------------------------------------------
  // er_device_admin 'delete' : l'appareil est bloqué et retiré de la liste. S'il se reconnecte,
  // il reste refusé ; aucune restauration depuis AdminNC.
  function removeDevice(device) {
    const current = nameOf(device);
    let dlg = document.getElementById('remove-dialog');
    if (!dlg) { dlg = document.createElement('dialog'); dlg.id = 'remove-dialog'; dlg.className = 'rename-dialog'; document.body.appendChild(dlg); }
    dlg.innerHTML = `
      <form method="dialog" class="rename-form">
        <h2>Supprimer « ${esc(current)} » ?</h2>
        <p>L’appareil disparaît de la liste et il est bloqué : s’il se reconnecte, la base le refusera.</p>
        <p class="bad-text">Cette suppression est définitive : AdminNC ne permet pas de la récupérer.</p>
        <p class="muted">Appareil ${esc(device)}</p>
        <p class="error-text" id="x-error" role="alert"></p>
        <div class="rename-actions">
          <button type="button" class="button" id="x-cancel">Annuler</button>
          <button type="submit" class="button danger" id="x-confirm">Supprimer</button>
        </div>
      </form>`;
    const confirmButton = dlg.querySelector('#x-confirm'), errorBox = dlg.querySelector('#x-error');
    dlg.querySelector('#x-cancel').onclick = () => dlg.close();
    dlg.querySelector('form').onsubmit = async e => {
      e.preventDefault();
      confirmButton.disabled = true; confirmButton.textContent = 'Suppression…'; errorBox.textContent = '';
      try {
        const { data: list, error: listError } = await client.rpc('er_device_admin', { p_workspace: data.workspace, p_action: 'list', p_body: {} });
        if (listError) throw listError;
        const d = (list?.devices || []).find(x => x.id === device);
        if (!d) throw new Error('Appareil introuvable dans la base : actualisez.');
        const { error } = await client.rpc('er_device_admin', { p_workspace: data.workspace, p_action: 'delete', p_body: { device, revision: d.revision } });
        if (error) throw error;
        dlg.close();
        toast(`« ${current} » supprimé.`);
        await load();
      } catch (error) {
        errorBox.textContent = friendly(error);
        confirmButton.disabled = false; confirmButton.textContent = 'Supprimer';
      }
    };
    if (typeof dlg.showModal === 'function') dlg.showModal(); else dlg.setAttribute('open', '');
    dlg.querySelector('#x-cancel').focus();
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
      <div class="card-actions">
        <button type="button" class="button" data-rename="${esc(d.device)}">Renommer</button>
        <button type="button" class="button danger" data-remove="${esc(d.device)}">Supprimer</button>
      </div>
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
          <ul class="others">${others.map(d => `<li><span class="led ${d.lastSeen && Date.now() - Date.parse(d.lastSeen) < 120000 ? 'on' : ''}"></span><span class="grow"><strong>${esc(d.name || d.device)}</strong><small>${esc(platformLabel(d.platform))}${d.version ? ' · ' + esc(d.version) : ''}</small></span><small class="${d.state === 'approved' || d.state === 'legacy' ? '' : 'bad-text'}">${d.state === 'approved' || d.state === 'legacy' ? esc(ago(d.lastSeen)) : 'bloqué'}</small><button type="button" class="icon-button remove-small" data-remove="${esc(d.device)}" aria-label="Supprimer ${esc(d.name || d.device)}" title="Supprimer">✕</button></li>`).join('') || '<li class="muted">Aucun.</li>'}</ul>
        </section>
      </div>`;
    for (const b of document.querySelectorAll('[data-rename]')) b.onclick = () => rename(b.dataset.rename);
    for (const b of document.querySelectorAll('[data-remove]')) b.onclick = () => removeDevice(b.dataset.remove);
    for (const b of document.querySelectorAll('[data-wake]')) b.onclick = () => {
      const name = nameOf(b.dataset.wake);
      if (confirm(`Réveiller ${name} ?\n\nSon écran s’allume, une notification apparaît et l’appli reste éveillée 5 minutes.`)) wake(b.dataset.wake);
    };
  }

  // --- Démarrage ----------------------------------------------------------------------
  $('#refresh').onclick = () => load().then(() => toast('Actualisé.')).catch(error => toast(friendly(error), true));
  $('#logout').onclick = async () => { if (!confirm('Se déconnecter d’AdminNC ?')) return; await client.auth.signOut(); data = null; showLogin(); };
  document.addEventListener('visibilitychange', () => { if (document.visibilityState === 'visible' && data) load().catch(() => {}); });

  (async () => {
    const { data: { session } } = await client.auth.getSession();
    if (linkError) { history.replaceState(null, '', location.pathname); showLogin('Lien invalide ou expiré : redemandez-en un.'); }
    else if (session && recoveryLink) showNewPassword();
    else if (session) start(); else showLogin();
  })();
})();
