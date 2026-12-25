import * as auth from './supabase.js';

const cfg = window.AG_CONFIG;
const $ = (id) => document.getElementById(id);
const VIEWS = ['explorer', 'wizard', 'dashboard'];

let currentUser = null;
let isAdmin = false;
let step = 1;
let scanResult = null;

// ---------- helpers

function el(tag, attrs = {}, text) {
  const node = document.createElement(tag);
  Object.entries(attrs).forEach(([key, value]) => {
    if (value != null) node.setAttribute(key, value);
  });
  if (text != null) node.textContent = text;
  return node;
}

function setStatus(node, message = '', isError = false) {
  if (!node) return;
  node.textContent = message;
  node.classList.toggle('error', Boolean(isError && message));
}

function normalizeDomain(raw) {
  let value = (raw || '').trim().toLowerCase();
  if (!value) return '';
  if (!value.includes('://')) value = 'https://' + value;
  try {
    return new URL(value).hostname.replace(/^www\./, '');
  } catch (e) {
    return '';
  }
}

function isValidDomain(domain) {
  return /^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(domain);
}

function isValidEmail(value) {
  return /^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(value);
}

function errorText(data, fallback) {
  return typeof data?.detail === 'string' ? data.detail : fallback;
}

async function accessToken() {
  const session = await auth.getCurrentSession();
  return session?.access_token || null;
}

// ---------- views

function showView(name) {
  if (name === 'dashboard' && !currentUser) {
    openAuth('login');
    return;
  }
  VIEWS.forEach((view) => {
    const panel = $(`view-${view}`);
    if (panel) panel.hidden = view !== name;
  });
  document.querySelectorAll('.nav-btn').forEach((btn) => {
    if (btn.dataset.view === name) btn.setAttribute('aria-current', 'page');
    else btn.removeAttribute('aria-current');
  });
  if (name === 'dashboard') {
    loadResults();
    loadShareStores();
  }
  window.scrollTo({ top: 0 });
}

// ---------- explorer

function renderSectors() {
  const grid = $('sector-grid');
  grid.replaceChildren();
  cfg.SECTORS.forEach((sector) => {
    const count = cfg.productsInSector(sector.key).length;
    const countLabel = count === 1 ? '1 protected category' : `${count} protected categories`;
    const btn = el('button', {
      type: 'button',
      class: 'sector-btn',
      'aria-pressed': 'false',
      'data-sector': sector.key,
    });
    btn.append(
      el('span', { class: 'count' }, countLabel),
      el('span', { class: 'sector-title' }, sector.label),
      el('span', { class: 'sector-blurb' }, sector.blurb)
    );
    grid.appendChild(btn);
  });
}

function productCard(product) {
  const card = el('article', { class: 'product' });
  let tier = '';
  if (product.tier && cfg.TIERS[product.tier]) tier = cfg.TIERS[product.tier].name;
  else if (product.shield && cfg.SHIELDS[product.shield]) tier = cfg.SHIELDS[product.shield].name;
  const price = product.priceUsd == null
    ? 'Price on request'
    : `${cfg.formatUsd(product.priceUsd)} per month`;

  card.append(el('h4', {}, product.name), el('p', {}, product.description));
  card.append(el('p', { class: 'meta' }, [tier, price].filter(Boolean).join(' · ')));
  if (product.priceUsd == null) {
    if (!product.gumroadUrl) card.append(el('p', { class: 'muted' }, 'Checkout link pending'));
    return card;
  }
  if (product.gumroadUrl) {
    card.append(el('a', {
      class: 'btn btn-secondary',
      href: product.gumroadUrl,
      target: '_blank',
      rel: 'noopener noreferrer',
    }, 'Open checkout'));
  } else {
    card.append(el('p', { class: 'muted' }, 'Checkout link pending'));
  }
  return card;
}

function selectSector(key) {
  document.querySelectorAll('.sector-btn').forEach((btn) => {
    btn.setAttribute('aria-pressed', String(btn.dataset.sector === key));
  });
  const sector = cfg.SECTORS.find((s) => s.key === key);
  const panel = $('sector-panel');
  panel.replaceChildren();
  if (!sector) return;
  const grid = el('div', { class: 'product-grid' });
  cfg.productsInSector(key).forEach((p) => grid.appendChild(productCard(p)));
  panel.append(el('h3', {}, sector.label), grid);
}

// ---------- wizard

function fillNiches() {
  const key = $('ob-sector').value;
  const niche = $('ob-niche');
  niche.replaceChildren(
    el('option', { value: '' }, key ? 'Choose a niche' : 'Choose a sector first')
  );
  cfg.productsInSector(key).forEach((p) => {
    niche.appendChild(el('option', { value: p.id }, p.name));
  });
}

function populateWizard() {
  const sectorSelect = $('ob-sector');
  sectorSelect.replaceChildren(el('option', { value: '' }, 'Choose a sector'));
  cfg.SECTORS.forEach((s) => {
    sectorSelect.appendChild(el('option', { value: s.key }, s.label));
  });
  fillNiches();
}

function goToStep(n) {
  step = n;
  for (let i = 1; i <= 3; i++) $(`step-${i}`).hidden = i !== n;
  document.querySelectorAll('.steps li').forEach((li) => {
    if (Number(li.dataset.step) === n) li.setAttribute('aria-current', 'step');
    else li.removeAttribute('aria-current');
  });
}

function selectedNicheName() {
  const product = cfg.PRODUCTS.find((p) => p.id === $('ob-niche').value);
  return product ? product.name : 'Not selected';
}

function nextFromStep1() {
  if (!$('ob-sector').value || !$('ob-niche').value) {
    setStatus($('step1-status'), 'Choose a sector and a niche to continue.', true);
    return;
  }
  setStatus($('step1-status'), '');
  goToStep(2);
}

function renderResult(box = $('scan-result')) {
  box.replaceChildren();
  const r = scanResult;

  if (!r.valid) {
    box.append(
      el('p', {}, `No store was detected at ${r.domain}.`),
      el('p', { class: 'muted' }, r.message || 'This page does not appear to be a store or product catalog.')
    );
    return;
  }

  const rows = [
    ['Store', r.domain],
    ['Detected category', r.detected_category || 'Not detected'],
    ['Product images found', String(r.catalog_images_indexed ?? 'Unknown')],
    ['Suggested plan', r.recommended_tier || 'Not available'],
    ['Niche you selected', selectedNicheName()],
  ];
  const list = el('dl', { class: 'ledger' });
  rows.forEach(([label, value]) => {
    const row = el('div');
    row.append(el('dt', {}, label), el('dd', {}, value));
    list.appendChild(row);
  });
  box.append(list);

  if (r.inspection_note) box.append(el('p', { class: 'muted' }, r.inspection_note));
  box.append(el('p', { class: 'muted' },
    'Plan prices are listed in the explorer. Your trial starts once you have an account.'));
}

async function runScan(options = {}) {
  const status = options.status || $('scan-status');
  const input = options.input || $('ob-url');
  const domain = normalizeDomain(input.value);
  const errorBox = options.errorBox || $('ob-url-error');

  if (!domain || !isValidDomain(domain)) {
    input.setAttribute('aria-invalid', 'true');
    errorBox.textContent = 'Enter a valid store URL, e.g. https://yourstore.com';
    errorBox.hidden = false;
    input.focus();
    return;
  }
  input.removeAttribute('aria-invalid');
  errorBox.hidden = true;

  const button = options.button || $('run-scan');
  const resultBox = options.resultBox || $('scan-result');
  button.disabled = true;
  setStatus(status, 'Checking your public store pages…');

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 25000);
  try {
    const response = await fetch('/api/v1/inspect-domain', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: domain }),
      signal: controller.signal,
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) {
      throw new Error(errorText(data, 'The inspection service is unavailable right now.'));
    }
    scanResult = { domain, ...data };
    renderResult(resultBox);
    setStatus(status, 'Inspection complete.');
    if (options.navigateToResult !== false) goToStep(3);
  } catch (err) {
    const message = err.name === 'AbortError'
      ? 'The check took too long. Please try again.'
      : (err.message || 'Inspection failed.');
    setStatus(status, message, true);
  } finally {
    clearTimeout(timer);
    button.disabled = false;
  }
}

// ---------- sign-in dialog

function openAuth(view = 'login') {
  const dialog = $('auth-dialog');
  if (typeof dialog.showModal === 'function') {
    if (!dialog.open) dialog.showModal();
  } else {
    dialog.setAttribute('open', '');
  }
  switchAuth(view);
}

function switchAuth(view) {
  ['login', 'signup', 'forgot'].forEach((name) => {
    $(`form-${name}`).hidden = name !== view;
  });
  $('auth-tabs').hidden = view === 'forgot';
  $('tab-login').setAttribute('aria-selected', String(view === 'login'));
  $('tab-signup').setAttribute('aria-selected', String(view === 'signup'));
  $('auth-title').textContent = view === 'signup' ? 'Create account'
    : view === 'forgot' ? 'Reset password' : 'Sign in';
  setStatus($('auth-status'), '');
  const first = $(`form-${view}`).querySelector('input');
  if (first) first.focus();
}

function setFieldError(id, message) {
  const input = $(id);
  const error = $(`${id}-error`);
  input.setAttribute('aria-invalid', message ? 'true' : 'false');
  error.textContent = message;
  error.hidden = !message;
}

function validateSignup() {
  const values = {
    name: $('s-name').value.trim(),
    email: $('s-email').value.trim().toLowerCase(),
    domain: normalizeDomain($('s-url').value),
    password: $('s-password').value,
    confirm: $('s-confirm').value,
  };
  const errors = {
    's-name': values.name ? '' : 'Enter your name.',
    's-email': isValidEmail(values.email) ? '' : 'Enter a valid email address.',
    's-url': isValidDomain(values.domain) ? '' : 'Enter a valid store URL, e.g. https://acmestore.com',
    's-password': values.password.length >= 8 ? '' : 'Password must be at least 8 characters.',
    's-confirm': values.confirm === values.password ? '' : 'Passwords do not match.',
  };
  Object.entries(errors).forEach(([id, message]) => setFieldError(id, message));
  const firstBad = Object.keys(errors).find((id) => errors[id]);
  if (firstBad) {
    $(firstBad).focus();
    return null;
  }
  return values;
}

async function handleLogin(event) {
  event.preventDefault();
  const email = $('l-email').value.trim().toLowerCase();
  const password = $('l-password').value;
  if (!isValidEmail(email) || !password) {
    setStatus($('auth-status'), 'Enter your email and password.', true);
    return;
  }
  setStatus($('auth-status'), 'Signing in…');
  try {
    const data = await auth.handleSignIn(email, password);
    const user = data?.session?.user || data?.user;
    if (!user) throw new Error('Sign in failed. Please try again.');
    applySession(user);
    $('auth-dialog').close();
    showView('dashboard');
  } catch (err) {
    setStatus($('auth-status'), err.message || 'Sign in failed.', true);
  }
}

async function postRegistration(user, storeUrl, consent) {
  // The server checks the session and writes the consent record. Nothing is stored in user metadata.
  const session = await auth.getCurrentSession();
  const token = session?.access_token;
  if (!token || !user?.email) return { email_dispatched: false };
  const response = await fetch('/api/v1/auth/register', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
    body: JSON.stringify({
      email: user.email,
      name: user.user_metadata?.full_name || 'User',
      store_url: storeUrl || '',
      consent_ownership: consent.ownership === true,
      consent_review: consent.review === true,
      consent_terms: consent.terms === true,
    }),
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(data.detail || 'Could not complete registration.');
  return data;
}

async function handleSignup(event) {
  event.preventDefault();
  const values = validateSignup();
  if (!values) return;
  const email = values.email;
  const password = values.password;
  const fullName = values.name;
  const storeUrl = values.domain;
  setStatus($('auth-status'), 'Creating your account…');
  try {
    const availability = await fetch('/api/v1/auth/check-availability', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: values.email, store_url: values.domain }),
    }).catch(() => null);
    if (availability && availability.status === 400) {
      const info = await availability.json().catch(() => ({}));
      throw new Error(errorText(info, 'This email or store is already registered.'));
    }

    const consent = {
      ownership: document.getElementById('s-consent-ownership')?.checked === true,
      review: document.getElementById('s-consent-review')?.checked === true,
      terms: document.getElementById('s-consent-terms')?.checked === true,
    };
    if (!consent.ownership || !consent.review || !consent.terms) {
      setStatus($('auth-status'), 'Please tick all three confirmations to create an account.', true);
      return;
    }

    const result = await auth.handleSignUp(email, password, fullName, storeUrl);
    if (result?.session) {
      await postRegistration({ email, user_metadata: { full_name: fullName } }, storeUrl, consent);
      applySession(result.session.user || result.user);
      $('auth-dialog').close();
      showView('dashboard');
    } else {
      switchAuth('login');
      setStatus($('auth-status'), 'Account created. Confirm your email, then sign in.');
    }
  } catch (err) {
    setStatus($('auth-status'), err.message || 'Could not create your account.', true);
  }
}

async function handleForgot(event) {
  event.preventDefault();
  const email = $('f-email').value.trim().toLowerCase();
  if (!isValidEmail(email)) {
    setStatus($('auth-status'), 'Enter a valid email address.', true);
    return;
  }
  setStatus($('auth-status'), 'Sending…');
  try {
    await auth.handlePasswordReset(email);
    // Same message whether or not the account exists, so the form can't reveal who has an account.
    setStatus($('auth-status'), 'If an account exists for that email, a reset link has been sent.');
  } catch (err) {
    console.error('Password reset failed:', err);
    setStatus($('auth-status'), 'Password reset is unavailable right now. Please try again later.', true);
  }
}

async function handleSignOut() {
  try {
    await auth.handleSignOut();
  } catch (err) {
    console.error('Sign out failed:', err);
  }
  applySession(null);
  showView('explorer');
}

function startTrial() {
  if (!currentUser) openAuth('signup');
  else showView('dashboard');
}

// ---------- session, trial and dashboard

function renderTrial() {
  let headline = currentUser ? 'Trial status unavailable' : 'No active subscription';
  let plan = 'No plan';
  let detail = 'Sign in to see your plan.';
  const trial = window.AG_TRIAL;
  if (currentUser && trial && typeof trial.deriveTrialStatus === 'function') {
    const status = trial.deriveTrialStatus(isAdmin ? null : currentUser);
    headline = status.headline;
    plan = status.planLabel;
    detail = status.detail;
  }
  $('dash-trial').textContent = headline;
  $('dash-plan').textContent = plan;
  $('plan-detail').textContent = detail;
  $('case-status').textContent = headline.toUpperCase();
}

function applySession(user) {
  currentUser = user && user.email ? user : null;
  isAdmin = Boolean(currentUser) && ['admin', 'legal'].includes(currentUser.app_metadata?.role);

  const label = currentUser
    ? (currentUser.user_metadata?.store_name || currentUser.user_metadata?.full_name || currentUser.email)
    : '';
  $('user-label').textContent = label;
  $('user-label').hidden = !currentUser;
  $('sign-in-btn').hidden = Boolean(currentUser);
  $('sign-out-btn').hidden = !currentUser;
  $('dash-store').textContent = currentUser ? 'Your stores' : 'Your store';
  $('admin-panel').hidden = !isAdmin;

  renderTrial();
  if (!currentUser && !$('view-dashboard').hidden) showView('explorer');
}

function formatResultTime(value) {
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? 'Unknown time' : date.toLocaleString();
}

function resultUrlLink(value) {
  const label = typeof value === 'string' && value ? value : '—';
  try {
    const url = new URL(label);
    if (!['http:', 'https:'].includes(url.protocol)) return document.createTextNode(label);
    return el('a', { href: url.href, target: '_blank', rel: 'noopener noreferrer' }, label);
  } catch {
    return document.createTextNode(label);
  }
}

function approvalQueueElements() {
  let section = $('pending-approval-section');
  if (!section) {
    section = el('section', { id: 'pending-approval-section', 'aria-labelledby': 'pending-approval-title' });
    section.append(
      el('h3', { id: 'pending-approval-title' }, 'Waiting for your approval'),
      el(
        'p',
        { class: 'warn' },
        'Approving lets AlphaGuard send this exact notice on your behalf. Nothing is sent without both your approval and ours.'
      ),
      el('p', { id: 'pending-approval-status', class: 'status', role: 'status', 'aria-live': 'polite' }),
      el('ul', { id: 'pending-approval-list' })
    );
    const resultsCard = $('results-list').parentElement;
    resultsCard.insertBefore(section, resultsCard.firstChild);
  }
  return {
    status: $('pending-approval-status'),
    list: $('pending-approval-list'),
  };
}

async function loadPendingApprovals(token) {
  const { status, list } = approvalQueueElements();
  list.replaceChildren();
  setStatus(status, 'Loading…');
  try {
    const response = await fetch('/api/v1/me/notices/pending-approval', {
      headers: { Authorization: `Bearer ${token}` },
      cache: 'no-store',
    });
    const notices = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(errorText(notices, 'Could not load notices awaiting your approval.'));
    if (!Array.isArray(notices)) throw new Error('Unexpected response from the server.');
    if (!notices.length) {
      setStatus(status, 'No notices waiting for your approval.');
      return;
    }

    notices.forEach((notice) => {
      const item = el('li');
      item.append(
        el('p', {}, `Target: ${notice.target_url || '—'}`),
        el('p', {}, `Original: ${notice.original_url || '—'}`),
        el('p', {}, notice.score == null ? 'Score unavailable' : `Similarity: ${Number(notice.score).toFixed(1)}%`),
        el('p', {}, `Found: ${formatResultTime(notice.created_at)}`)
      );
      const button = el('button', { type: 'button', class: 'btn btn-primary' }, 'Approve this notice');
      button.addEventListener('click', () => approveClientNotice(notice.id, button));
      item.appendChild(button);
      list.appendChild(item);
    });
    setStatus(status, `${notices.length} notice(s) waiting for your approval.`);
  } catch (err) {
    setStatus(status, err.message || 'Could not load notices awaiting your approval.', true);
  }
}

async function approveClientNotice(id, button) {
  const { status } = approvalQueueElements();
  button.disabled = true;
  setStatus(status, 'Recording your approval…');
  try {
    const token = await accessToken();
    if (!token) throw new Error('Sign in again to approve this notice.');
    const response = await fetch(`/api/v1/me/notices/${encodeURIComponent(id)}/approve`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${token}` },
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(errorText(data, 'Could not approve this notice.'));
    await loadResults();
  } catch (err) {
    button.disabled = false;
    setStatus(status, err.message || 'Could not approve this notice.', true);
  }
}

async function loadResults() {
  if (!currentUser) return;
  const empty = $('results-empty');
  const list = $('results-list');
  const summary = $('copy-summary');
  list.replaceChildren();
  list.hidden = true;
  empty.hidden = false;
  empty.textContent = 'Loading results…';
  summary.textContent = '';

  try {
    const token = await accessToken();
    if (!token) throw new Error('Sign in again to view your results.');
    await loadPendingApprovals(token);
    const response = await fetch('/api/v1/me/results', {
      headers: { Authorization: `Bearer ${token}` },
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(errorText(data, 'Could not load results.'));
    if (!Array.isArray(data)) throw new Error('Could not load results.');
    const total = data.length;
    const awaitingApproval = data.filter((result) =>
      ['ready', 'draft'].includes(result.status) && !result.client_authorized_at
    ).length;
    const sent = data.filter((result) =>
      result.status === 'sent' || Boolean(result.sent_at)
    ).length;
    const removed = data.filter((result) => result.recheck_status === 'removed').length;
    summary.textContent = total
      ? `Copies found: ${total} · Awaiting your approval: ${awaitingApproval} · Sent: ${sent} · Removed: ${removed}`
      : 'No copies found yet.';
    if (!data.length) {
      empty.textContent = "Matches are reviewed before anything is sent. You'll see confirmed results here.";
      return;
    }

    data.forEach((result) => list.appendChild(renderNoticeResult(result)));
    list.hidden = false;
    empty.hidden = true;
  } catch (err) {
    empty.textContent = err.message || 'Could not load results right now.';
  }
}

function renderNoticeResult(result) {
  const item = el('li');
  const sent = result.status === 'sent' || Boolean(result.sent_at);
  const target = el('p');
  target.append('Target: ', resultUrlLink(result.target_url));
  const original = el('p');
  original.append('Original: ', resultUrlLink(result.original_url));
  item.append(
    target,
    original,
    el('p', {}, result.score == null ? 'Similarity unavailable' : `Similarity: ${Number(result.score).toFixed(1)}%`),
    el('p', {}, `Status: ${result.status || 'unknown'}`)
  );
  if (!sent) {
    const createdAt = new Date(result.created_at).getTime();
    const days = Number.isFinite(createdAt)
      ? Math.max(0, Math.floor((Date.now() - createdAt) / 86400000))
      : 0;
    const age = el('p');
    age.textContent = `Found ${days} days ago, no action yet.`;
    item.appendChild(age);
  }

  const hasBody = typeof result.body_text === 'string' && result.body_text.length > 0;
  const authorized = Boolean(result.client_authorized_at);
  const approved = Boolean(result.admin_approved_at);
  const lawyerStatus = result.lawyer_review_status || 'not_required';
  const steps = el('ol', { 'aria-label': 'Notice steps' });
  [
    ['Found', Boolean(result.created_at)],
    ['Draft ready', hasBody],
    ['Authorized by you', authorized],
    [`Lawyer review (${lawyerStatus})`, lawyerStatus === 'approved'],
    ['Approved by AlphaGuard', approved],
    ['Sent', sent],
    ['Rechecked', Boolean(result.recheck_status || result.recheck_at)],
  ].forEach(([label, complete]) => {
    steps.appendChild(el('li', {}, `${label}: ${complete ? 'complete' : 'waiting'}`));
  });
  item.appendChild(steps);

  const editor = el('textarea', { rows: '10', maxlength: '8000', 'aria-label': 'Notice body' });
  editor.textContent = hasBody ? result.body_text : '';
  editor.disabled = authorized || sent;
  item.append(
    el('label', {}, 'Notice wording'),
    editor,
    el('p', { class: 'muted' }, 'Edit the wording above. The signature lines are fixed. You will authorize the exact text in the next step.')
  );
  const actionStatus = el('p', { class: 'status', role: 'status', 'aria-live': 'polite' });
  const actions = el('div', { class: 'step-actions' });

  if (!hasBody && !authorized && !sent) {
    const generate = el('button', { type: 'button', class: 'btn btn-secondary' }, 'Generate notice');
    generate.addEventListener('click', () => updateNotice(result.id, 'draft', null, generate, actionStatus));
    actions.appendChild(generate);
  }
  if (hasBody && !authorized && !sent) {
    const save = el('button', { type: 'button', class: 'btn btn-secondary' }, 'Save changes');
    save.addEventListener('click', () => updateNotice(result.id, 'body', editor.value, save, actionStatus));
    actions.appendChild(save);
    const authorize = el('button', { type: 'button', class: 'btn btn-primary' }, 'Authorize this notice');
    authorize.addEventListener('click', () => {
      if (editor.value !== result.body_text) {
        setStatus(actionStatus, 'Save changes before authorizing this text.', true);
        return;
      }
      updateNotice(result.id, 'authorize', null, authorize, actionStatus);
    });
    actions.append(
      authorize,
      el('p', { class: 'muted' }, 'Authorizing lets AlphaGuard send this exact text to the host or platform named on the notice, after AlphaGuard approves it. Nothing is sent without both approvals and a legal review.')
    );
  }
  if (authorized && !approved) {
    actionStatus.textContent = 'Authorized. Waiting for AlphaGuard review.';
  }
  if (result.status === 'approved' || result.status === 'sent') {
    const report = el('button', { type: 'button', class: 'btn btn-secondary' }, 'Download notice report (PDF)');
    report.addEventListener('click', () => downloadOwnerPdf(
      `/api/v1/me/notices/${encodeURIComponent(result.id)}/report.pdf`,
      `notice-${result.id}-report.pdf`,
      actionStatus
    ));
    actions.appendChild(report);
  }
  if (result.status === 'sent') {
    const recheck = el('button', { type: 'button', class: 'btn btn-secondary' }, 'Check if still live');
    recheck.addEventListener('click', () => recheckNotice(result.id, recheck, actionStatus));
    actions.appendChild(recheck);
  }
  item.append(actions, actionStatus);
  if (Array.isArray(result.history) && result.history.length) {
    const history = el('ul');
    result.history.forEach((entry) => {
      history.appendChild(el('li', {}, `${formatResultTime(entry.created_at)} · ${entry.action}`));
    });
    item.append(el('p', {}, 'Notice history'), history);
  }
  return item;
}

async function recheckNotice(id, button, status) {
  button.disabled = true;
  setStatus(status, 'Checking copy status…');
  try {
    const token = await accessToken();
    if (!token) throw new Error('Sign in again to check this copy.');
    const response = await fetch(`/api/v1/me/notices/${encodeURIComponent(id)}/recheck`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${token}` },
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(errorText(data, 'Could not check this copy.'));
    if (!['still live', 'removed', 'unreachable'].includes(data.status)) {
      throw new Error('Could not check this copy.');
    }
    status.textContent = `Re-check status: ${data.status}`;
  } catch (err) {
    setStatus(status, err.message || 'Could not check this copy.', true);
  } finally {
    button.disabled = false;
  }
}

async function updateNotice(id, operation, bodyText, button, status) {
  button.disabled = true;
  setStatus(status, 'Saving…');
  try {
    const token = await accessToken();
    if (!token) throw new Error('Sign in again to update this notice.');
    const path = operation === 'draft' ? 'draft' : operation === 'body' ? 'body' : 'authorize';
    const method = operation === 'body' ? 'PATCH' : 'POST';
    const response = await fetch(`/api/v1/me/notices/${encodeURIComponent(id)}/${path}`, {
      method,
      headers: {
        Authorization: `Bearer ${token}`,
        ...(operation === 'body' ? { 'Content-Type': 'application/json' } : {}),
      },
      ...(operation === 'body' ? { body: JSON.stringify({ body_text: bodyText }) } : {}),
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(errorText(data, 'Could not update this notice.'));
    if (operation === 'authorize') setStatus(status, 'Authorized. Waiting for AlphaGuard review.');
    await loadResults();
  } catch (err) {
    button.disabled = false;
    setStatus(status, err.message || 'Could not update this notice.', true);
  }
}

async function downloadOwnerFile(path, filename, status, successMessage) {
  try {
    const token = await accessToken();
    if (!token) throw new Error('Sign in again to download this report.');
    const response = await fetch(path, {
      headers: { Authorization: `Bearer ${token}` },
      cache: 'no-store',
    });
    if (!response.ok) {
      const data = await response.json().catch(() => ({}));
      throw new Error(errorText(data, `Could not download the report (HTTP ${response.status}).`));
    }
    const blob = await response.blob();
    const objectUrl = URL.createObjectURL(blob);
    const link = el('a', { href: objectUrl, download: filename });
    document.body.appendChild(link);
    link.click();
    link.remove();
    window.setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
    setStatus(status, successMessage);
  } catch (err) {
    setStatus(status, err.message || 'Could not download the report.', true);
  }
}

function downloadCopiesCsv() {
  return downloadOwnerFile(
    '/api/v1/me/copies.csv',
    'alphaguard-copies.csv',
    $('store-report-status'),
    'CSV downloaded.'
  );
}

function renderStoreSerpApiKeys(stores, token) {
  let container = $('store-serpapi-key-settings');
  if (!container) {
    container = el('div', { id: 'store-serpapi-key-settings' });
    const resultsCard = $('results-list').parentElement;
    $('view-dashboard').insertBefore(container, resultsCard);
  }
  container.replaceChildren();

  stores.forEach((store) => {
    if (store.id == null) return;
    const storeId = String(store.id);
    const section = el('section', { class: 'card', 'aria-label': 'SerpApi key settings' });
    const input = el('input', { type: 'password', autocomplete: 'off' });
    const label = el('label', {}, 'SerpApi key');
    const status = el('p', { class: 'status', role: 'status', 'aria-live': 'polite' });
    const saveButton = el('button', { type: 'button', class: 'btn btn-primary' }, 'Save key');
    const removeButton = el('button', { type: 'button', class: 'btn btn-secondary' }, 'Remove key');
    label.appendChild(input);

    section.append(
      el('h3', {}, 'SerpApi key (optional)'),
      el('p', {}, typeof store.store_url === 'string' ? store.store_url : `Store ${storeId}`),
      el('p', {}, "Use your own SerpApi key to pay for your own searches. Leave it empty to use AlphaGuard's key."),
      label,
      saveButton,
      removeButton,
      status
    );
    container.appendChild(section);

    const endpoint = `/api/v1/me/stores/${encodeURIComponent(storeId)}/serpapi-key`;
    const buttons = [saveButton, removeButton];

    async function loadStatus() {
      try {
        const response = await fetch(`${endpoint}-status`, {
          headers: { Authorization: `Bearer ${token}` },
          cache: 'no-store',
        });
        const data = await response.json().catch(() => ({}));
        if (!response.ok) throw new Error(errorText(data, 'Could not load the SerpApi key status.'));
        if (data.source === 'customer' && typeof data.last4 === 'string') {
          setStatus(status, `Key saved, ending in ${data.last4}.`);
        } else if (data.source === 'platform') {
          setStatus(status, "Using AlphaGuard's key.");
        } else {
          throw new Error('Unexpected response from the server.');
        }
      } catch (err) {
        setStatus(status, err.message || 'Could not load the SerpApi key status.', true);
      }
    }

    saveButton.addEventListener('click', async () => {
      buttons.forEach((button) => { button.disabled = true; });
      try {
        const response = await fetch(endpoint, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${token}`,
          },
          body: JSON.stringify({ api_key: input.value.trim() }),
        });
        const data = await response.json().catch(() => ({}));
        if (!response.ok) throw new Error(errorText(data, 'Could not save the SerpApi key.'));
        if (typeof data.last4 !== 'string') throw new Error('The server did not return the saved key suffix.');
        input.value = '';
        setStatus(status, `Key saved, ending in ${data.last4}.`);
      } catch (err) {
        setStatus(status, err.message || 'Could not save the SerpApi key.', true);
      } finally {
        buttons.forEach((button) => { button.disabled = false; });
      }
    });

    removeButton.addEventListener('click', async () => {
      buttons.forEach((button) => { button.disabled = true; });
      try {
        const response = await fetch(endpoint, {
          method: 'DELETE',
          headers: { Authorization: `Bearer ${token}` },
        });
        const data = await response.json().catch(() => ({}));
        if (!response.ok) throw new Error(errorText(data, 'Could not remove the SerpApi key.'));
        input.value = '';
        setStatus(status, "Using AlphaGuard's key.");
      } catch (err) {
        setStatus(status, err.message || 'Could not remove the SerpApi key.', true);
      } finally {
        buttons.forEach((button) => { button.disabled = false; });
      }
    });

    loadStatus();
  });
}

async function loadShareStores() {
  const select = $('share-store');
  const partnerStore = $('partner-store');
  const button = $('share-results');
  const status = $('share-status');
  select.replaceChildren();
  partnerStore.replaceChildren();
  button.disabled = true;
  $('partner-add').disabled = true;

  let token = null;
  try {
    token = await accessToken();
  } catch (err) {
    setStatus(status, 'Could not read your sign-in session.', true);
    return;
  }
  if (!token) {
    setStatus(status, 'Sign in again.', true);
    return;
  }

  let stores;
  try {
    const response = await fetch('/api/v1/me/stores', {
      headers: { Authorization: `Bearer ${token}` },
      cache: 'no-store',
    });
    stores = await response.json().catch(() => null);
    if (!response.ok || !Array.isArray(stores)) {
      setStatus(status, errorText(stores, 'Could not load your stores.'), true);
      return;
    }
  } catch (err) {
    setStatus(status, 'Could not reach the server to load your stores.', true);
    return;
  }

  if (!stores.length) {
    setStatus(status, 'Add a store before sharing results.', true);
    await loadPartners(token);
    return;
  }

  stores.forEach((store) => {
    const option = document.createElement('option');
    option.value = String(store.id);
    option.textContent = store.store_url;
    select.appendChild(option);
    const partnerOption = document.createElement('option');
    partnerOption.value = String(store.id);
    partnerOption.textContent = store.store_url;
    partnerStore.appendChild(partnerOption);
  });
  select.value = String(stores[0].id);
  partnerStore.value = String(stores[0].id);
  $('partner-add').disabled = false;
  button.disabled = false;
  setStatus(status, `${stores.length} store(s) loaded.`);
  renderStoreSerpApiKeys(stores, token);
  await loadPartners(token);
}

async function loadPartners(token) {
  const status = $('partner-status');
  const list = $('partner-list');
  list.replaceChildren();
  setStatus(status, 'Loading…');
  try {
    const response = await fetch('/api/v1/me/partners', {
      headers: { Authorization: `Bearer ${token}` },
      cache: 'no-store',
    });
    const partners = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(errorText(partners, 'Could not load your partners.'));
    if (!Array.isArray(partners)) throw new Error('Unexpected response from the server.');
    partners.forEach((partner) => {
      const item = el('li');
      const details = el('p', {}, [
        partner.partner_name || '',
        partner.partner_website || '',
        partner.relationship || '',
      ].filter(Boolean).join(' · '));
      details.append(
        document.createTextNode(' · '),
        el('span', {}, partner.verified ? 'Verified by AlphaGuard' : 'Pending verification')
      );
      const remove = el('button', { type: 'button', class: 'btn btn-ghost' }, 'Remove');
      remove.addEventListener('click', () => removePartner(partner.id, remove));
      item.append(details, remove);
      list.appendChild(item);
    });
    setStatus(status, `${partners.length} partner(s).`);
  } catch (err) {
    setStatus(status, err.message || 'Could not load your partners.', true);
  }
}

async function removePartner(id, button) {
  button.disabled = true;
  setStatus($('partner-status'), 'Removing partner…');
  try {
    const token = await accessToken();
    if (!token) throw new Error('Sign in again to manage partners.');
    const response = await fetch(`/api/v1/me/partners/${encodeURIComponent(id)}`, {
      method: 'DELETE',
      headers: { Authorization: `Bearer ${token}` },
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(errorText(data, 'Could not remove the partner.'));
    await loadPartners(token);
  } catch (err) {
    button.disabled = false;
    setStatus($('partner-status'), err.message || 'Could not remove the partner.', true);
  }
}

async function submitPartner(event) {
  event.preventDefault();
  const status = $('partner-status');
  const button = $('partner-add');
  const payload = {
    partner_name: $('partner-name').value.trim(),
    partner_website: $('partner-website').value.trim(),
    relationship: $('partner-relationship').value.trim(),
    store_id: $('partner-store').value,
  };
  if (!payload.partner_name || !payload.partner_website || !payload.store_id) {
    setStatus(status, 'Enter a partner name, website, and store.', true);
    return;
  }
  button.disabled = true;
  setStatus(status, 'Adding partner…');
  try {
    const token = await accessToken();
    if (!token) throw new Error('Sign in again to manage partners.');
    const response = await fetch('/api/v1/me/partners', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify(payload),
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(errorText(data, 'Could not add the partner.'));
    $('partner-name').value = '';
    $('partner-website').value = '';
    $('partner-relationship').value = '';
    await loadPartners(token);
  } catch (err) {
    setStatus(status, err.message || 'Could not add the partner.', true);
  } finally {
    button.disabled = !$('partner-store').value;
  }
}

async function shareResults() {
  const select = $('share-store');
  const button = $('share-results');
  const status = $('share-status');
  const linkBox = $('share-link');
  const storeId = select.value;
  if (!storeId) {
    setStatus(status, 'Choose a store first.', true);
    return;
  }
  linkBox.replaceChildren();
  linkBox.hidden = true;
  button.disabled = true;
  setStatus(status, 'Creating a share link…');
  try {
    const token = await accessToken();
    if (!token) throw new Error('Sign in again to share results.');
    const response = await fetch('/api/v1/me/results/share', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({ store_id: storeId }),
      cache: 'no-store',
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(errorText(data, 'Could not create a share link.'));
    if (typeof data.token !== 'string' || !data.token) {
      throw new Error('The server did not return a share link.');
    }
    const shareUrl = new URL(`/api/v1/shared/${encodeURIComponent(data.token)}`, window.location.origin);
    const anchor = el('a', { href: shareUrl.href, target: '_blank', rel: 'noopener noreferrer' }, shareUrl.href);
    linkBox.append(el('span', {}, 'Share this link: '), anchor);
    linkBox.hidden = false;
    setStatus(status, 'This link expires in 14 days.');
  } catch (err) {
    setStatus(status, err.message || 'Could not create a share link.', true);
  } finally {
    button.disabled = false;
  }
}

async function restoreSession() {
  try {
    const session = await auth.getCurrentSession();
    applySession(session?.user || null);
    auth.onAuthStateChange((next) => applySession(next?.user || null));
  } catch (err) {
    console.error('Could not restore session:', err);
    applySession(null);
  }
}

// ---------- admin

async function loadNotices() {
  const status = $('notice-status');
  const body = $('notice-rows');
  body.replaceChildren();
  if (!isAdmin) {
    setStatus(status, 'Admin access required.', true);
    return;
  }
  setStatus(status, 'Loading…');
  try {
    const token = await accessToken();
    if (!token) throw new Error('Sign in again to load notices.');
    const response = await fetch('/api/v1/admin/notices', {
      headers: { Authorization: `Bearer ${token}` },
    });
    if (!response.ok) throw new Error(`Could not load notices (HTTP ${response.status}).`);
    const notices = await response.json();
    if (!Array.isArray(notices)) throw new Error('Unexpected response from the server.');
    if (!notices.length) {
      setStatus(status, 'No notices yet.');
      return;
    }
    notices.forEach((n) => {
      const row = el('tr');
      const bodyMatchesAuthorization = Boolean(
        n.body_hash && n.authorized_body_hash === n.body_hash
      );
      const verification = el('td');
      verification.append(
        el('p', {}, `Authorized by owner: ${n.client_authorized_at ? 'yes' : 'no'}`),
        el('p', {}, `Body matches authorization: ${bodyMatchesAuthorization ? 'yes' : 'no'}`),
        el('p', {}, `Partner list match: ${n.partner_match ? 'yes' : 'no'}`)
      );
      row.append(
        el('td', {}, `#${n.id ?? ''} · ${n.target_url ?? ''}`),
        el('td', {}, n.original_url ?? ''),
        el('td', {}, n.score != null ? `${n.score}%` : ''),
        el('td', {}, n.status ?? ''),
        verification
      );
      body.appendChild(row);
    });
    setStatus(status, `${notices.length} notice(s) loaded.`);
  } catch (err) {
    setStatus(status, err.message || 'Could not load notices.', true);
  }
}

async function prepareDraft(event) {
  event.preventDefault();
  const status = $('draft-status');
  const output = $('draft-output');
  output.hidden = true;
  output.textContent = '';

  if (!$('d-confirm').checked) {
    setStatus(status, 'Tick the confirmation box to continue.', true);
    $('d-confirm').focus();
    return;
  }

  const payload = {
    store_id: Number($('d-store-id').value),
    host_abuse_email: $('d-abuse').value.trim(),
    target_infringing_url: $('d-target').value.trim(),
    infringing_image_url: $('d-infr-img').value.trim(),
    original_image_url: $('d-orig-img').value.trim(),
    platform: $('d-platform').value,
  };
  if (!payload.store_id || !isValidEmail(payload.host_abuse_email)
      || !payload.target_infringing_url || !payload.infringing_image_url || !payload.original_image_url) {
    setStatus(status, 'Fill in every field with valid values.', true);
    return;
  }

  setStatus(status, 'Preparing draft…');
  try {
    const token = await accessToken();
    if (!token) throw new Error('Sign in again to continue.');
    const response = await fetch('/api/v1/scan/execute-takedown', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify(payload),
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) {
      throw new Error(errorText(data, `Request failed (HTTP ${response.status}).`));
    }
    setStatus(status, `${data.message || 'Draft prepared.'} Review all evidence before sending.`);
    if (data.notice_draft) {
      output.textContent = data.notice_draft.html || JSON.stringify(data.notice_draft, null, 2);
      output.hidden = false;
    }
  } catch (err) {
    setStatus(status, err.message || 'Could not prepare the draft.', true);
  }
}

// ---------- theme and sample data

function setTheme(mode) {
  document.documentElement.setAttribute('data-theme', mode);
  try {
    localStorage.setItem('theme', mode);
  } catch (e) {
    // Storage blocked: the theme still applies for this visit.
  }
  const btn = $('theme-toggle');
  btn.textContent = mode === 'dark' ? 'Light mode' : 'Dark mode';
  btn.setAttribute('aria-pressed', String(mode === 'dark'));
}

function fillSample() {
  const s = cfg.SAMPLE_SNAPSHOT;
  $('sample-scans').textContent = s.scans.toLocaleString('en-US');
  $('sample-threats').textContent = s.threats.toLocaleString('en-US');
  $('sample-notices').textContent = s.notices.toLocaleString('en-US');
  $('sample-as-of').textContent = s.asOf;
  $('sample-summary').textContent =
    `Sample data: ${s.notices} of ${s.threats} example threats have a notice dispatched (${cfg.percent(s.notices, s.threats)}).`;
}

// ---------- wiring

function bindEvents() {
  document.querySelectorAll('.nav-btn').forEach((btn) => {
    btn.addEventListener('click', () => showView(btn.dataset.view));
  });

  document.querySelectorAll('[data-action]').forEach((btn) => {
    btn.addEventListener('click', () => {
      if (btn.dataset.action === 'start-trial') startTrial();
      if (btn.dataset.action === 'close-auth') $('auth-dialog').close();
    });
  });

  $('sign-in-btn').addEventListener('click', () => openAuth('login'));
  $('sign-out-btn').addEventListener('click', handleSignOut);
  $('theme-toggle').addEventListener('click', () => {
    const next = document.documentElement.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
    setTheme(next);
  });

  $('sector-grid').addEventListener('click', (event) => {
    const btn = event.target.closest('[data-sector]');
    if (btn) selectSector(btn.dataset.sector);
  });

  $('free-store-check-form').addEventListener('submit', (event) => {
    event.preventDefault();
    runScan({
      input: $('free-check-url'),
      errorBox: $('free-check-error'),
      status: $('free-check-status'),
      button: $('free-check-button'),
      resultBox: $('free-check-result'),
      navigateToResult: false,
    });
  });

  $('ob-sector').addEventListener('change', fillNiches);
  document.querySelectorAll('[data-step-next]').forEach((btn) => {
    btn.addEventListener('click', nextFromStep1);
  });
  document.querySelectorAll('[data-step-prev]').forEach((btn) => {
    btn.addEventListener('click', () => goToStep(Number(btn.dataset.stepPrev)));
  });
  $('run-scan').addEventListener('click', runScan);
  // Pressing Enter in the URL field runs the check, not a page reload.
  $('wizard-form').addEventListener('submit', (event) => {
    event.preventDefault();
    if (step === 2) runScan();
  });

  $('auth-dialog').addEventListener('click', (event) => {
    const btn = event.target.closest('[data-auth-view]');
    if (btn) switchAuth(btn.dataset.authView);
  });
  $('form-login').addEventListener('submit', handleLogin);
  $('form-signup').addEventListener('submit', handleSignup);
  $('form-forgot').addEventListener('submit', handleForgot);

  $('load-notices').addEventListener('click', loadNotices);
  $('download-store-report').addEventListener('click', () => downloadOwnerFile(
    '/api/v1/me/report.pdf',
    'store-report.pdf',
    $('store-report-status'),
    'PDF downloaded.'
  ));
  $('download-copies-csv').addEventListener('click', downloadCopiesCsv);
  $('partner-form').addEventListener('submit', submitPartner);
  $('share-results').addEventListener('click', shareResults);
  $('connect-store-form').addEventListener('submit', async (event) => {
    event.preventDefault();
    const input = $('connect-store-url');
    const error = $('connect-store-error');
    const status = $('connect-store-status');
    const storeUrl = input.value.trim();
    error.textContent = '';
    error.hidden = true;
    if (!storeUrl) {
      error.textContent = 'Enter your store address.';
      error.hidden = false;
      return;
    }

    const session = await auth.getCurrentSession();
    if (!session?.access_token) {
      status.textContent = 'Sign in again to connect a store.';
      return;
    }

    const button = $('connect-store-button');
    button.disabled = true;
    let data = {};
    try {
      const response = await fetch('/api/v1/me/stores', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${session.access_token}`,
        },
        body: JSON.stringify({ store_url: storeUrl }),
      });
      data = await response.json().catch(() => ({}));
      if (!response.ok) {
        status.textContent = errorText(data, 'Could not connect the store.');
        return;
      }

      input.value = '';
      status.textContent = 'Store connected. The first scan has started. Possible copies will appear here once reviewed.';
      await loadShareStores();
    } catch {
      status.textContent = errorText(data, 'Could not connect the store.');
    } finally {
      button.disabled = false;
    }
  });
  $('draft-form').addEventListener('submit', prepareDraft);
}

function init() {
  const saved = document.documentElement.getAttribute('data-theme') === 'dark' ? 'dark' : 'light';
  setTheme(saved);
  bindEvents();

  if (!cfg || !Array.isArray(cfg.SECTORS) || !Array.isArray(cfg.PRODUCTS)) {
    $('sector-panel').textContent = 'Plan data failed to load. Please refresh the page.';
    return;
  }

  renderSectors();
  populateWizard();
  fillSample();
  applySession(null);
  restoreSession();
}

init();