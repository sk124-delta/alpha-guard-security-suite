import { supabase, getCurrentSession, handleSignOut } from './supabase.js';

const $ = (id) => document.getElementById(id);
const ADMIN_ROLES = ['admin', 'legal'];
const TICKET_STATUSES = ['open', 'in_progress', 'resolved'];
let adminEmail = '';
let LEGAL_TEMPLATE_HASH = '';
let legalTemplateApproved = false;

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

function formatTime(value) {
  if (!value) return '';
  return new Date(value).toLocaleString();
}

async function noticeBodyMatchesAuthorization(notice) {
  if (!notice.body_text || !notice.body_hash || !notice.authorized_body_hash
      || notice.authorized_body_hash !== notice.body_hash || !window.crypto?.subtle) return false;
  const digest = await window.crypto.subtle.digest('SHA-256', new TextEncoder().encode(notice.body_text));
  const actualHash = Array.from(new Uint8Array(digest))
    .map((byte) => byte.toString(16).padStart(2, '0'))
    .join('');
  return actualHash === notice.body_hash;
}

// Only http and https links are shown as clickable, so a stored value can never run as script.
function safeLink(url, label) {
  let parsed;
  try {
    parsed = new URL(url);
  } catch (e) {
    return document.createTextNode(url || '');
  }
  if (!['http:', 'https:'].includes(parsed.protocol)) return document.createTextNode(url || '');
  return el('a', { href: parsed.href, target: '_blank', rel: 'noopener noreferrer' }, label);
}

function isAdmin(user) {
  return ADMIN_ROLES.includes(user?.app_metadata?.role);
}

// Records every admin action. The database policy only lets admins insert here.
async function audit(action, targetId) {
  const { error } = await supabase.from('admin_audit_log').insert({
    actor: adminEmail,
    action,
    target_id: String(targetId ?? ''),
  });
  if (error) console.error('Audit write failed:', error.message);
  return !error;
}

// ---------- access gate

function showDenied(title, text) {
  $('gate-title').textContent = title;
  $('gate-text').textContent = text;
  $('gate-link').hidden = false;
  $('admin-app').hidden = true;
}

async function checkAccess() {
  if (!supabase) {
    showDenied('Admin is unavailable', 'Sign-in is not configured on this page.');
    return false;
  }
  const session = await getCurrentSession().catch(() => null);
  const user = session?.user;
  if (!user) {
    showDenied('Sign in required', 'Sign in on the public site with your admin account, then open this page again.');
    return false;
  }
  if (!isAdmin(user)) {
    showDenied('Access denied', 'This account does not have admin access.');
    return false;
  }
  adminEmail = user.email;
  $('admin-user').textContent = user.email;
  $('gate').hidden = true;
  $('admin-app').hidden = false;
  return true;
}

// ---------- tabs

function showTab(name) {
  ['support', 'support-messages', 'notices', 'auth', 'audit'].forEach((tab) => {
    $(`tab-${tab}`).hidden = tab !== name;
  });
  document.querySelectorAll('[data-tab]').forEach((btn) => {
    btn.setAttribute('aria-selected', String(btn.dataset.tab === name));
  });
}

// ---------- support tickets

async function loadTickets() {
  const status = $('support-status');
  const body = $('support-rows');
  body.replaceChildren();
  setStatus(status, 'Loading…');

  let query = supabase
    .from('support_tickets')
    .select('id, store_domain, subject, message, status, escalated_from_ai, created_at')
    .order('created_at', { ascending: false })
    .limit(100);

  const filter = $('ticket-filter').value;
  if (filter === 'ai') query = query.eq('escalated_from_ai', true);
  else if (filter !== 'all') query = query.eq('status', filter);

  const { data, error } = await query;
  if (error) {
    setStatus(status, `Could not load tickets: ${error.message}`, true);
    return;
  }
  if (!data.length) {
    setStatus(status, 'No tickets match this filter.');
    return;
  }
  setStatus(status, `${data.length} ticket(s).`);

  data.forEach((ticket) => {
    const row = el('tr');

    const select = el('select', { 'aria-label': 'Ticket status' });
    TICKET_STATUSES.forEach((value) => {
      const option = el('option', { value }, value.replace('_', ' '));
      if (value === ticket.status) option.selected = true;
      select.appendChild(option);
    });
    select.addEventListener('change', () => changeTicketStatus(ticket.id, select.value, select));

    const statusCell = el('td');
    statusCell.appendChild(select);

    row.append(
      el('td', {}, formatTime(ticket.created_at)),
      el('td', {}, ticket.store_domain || '—'),
      el('td', {}, ticket.subject),
      el('td', {}, ticket.message),
      statusCell,
      el('td', {}, ticket.escalated_from_ai ? 'From AI chat' : 'Direct')
    );
    body.appendChild(row);
  });
}

async function changeTicketStatus(id, nextStatus, select) {
  const status = $('support-status');
  const { error } = await supabase
    .from('support_tickets')
    .update({ status: nextStatus })
    .eq('id', id);
  if (error) {
    setStatus(status, `Could not update the ticket: ${error.message}`, true);
    await loadTickets();
    return;
  }
  await audit('ticket_status:' + nextStatus, id);
  setStatus(status, 'Ticket updated.');
  select.blur();
}

async function loadSupportMessages() {
  const status = $('support-messages-status');
  const body = $('support-messages-rows');
  body.replaceChildren();
  setStatus(status, 'Loading…');
  try {
    const session = await getCurrentSession();
    const token = session?.access_token;
    if (!token) throw new Error('Sign in again to view support messages.');
    const response = await fetch('/api/v1/admin/messages', {
      headers: { Authorization: `Bearer ${token}` },
      cache: 'no-store',
    });
    const messages = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(typeof messages?.detail === 'string'
      ? messages.detail : 'Could not load support messages.');
    if (!Array.isArray(messages)) throw new Error('Unexpected response from the server.');
    if (!messages.length) {
      setStatus(status, 'No support messages yet.');
      return;
    }
    messages.forEach((message) => {
      const row = el('tr');
      row.append(
        el('td', {}, formatTime(message.created_at)),
        el('td', {}, message.topic || ''),
        el('td', {}, message.sender_email || '—'),
        el('td', {}, message.store_url || '—'),
        el('td', {}, message.message || '')
      );
      body.appendChild(row);
    });
    setStatus(status, `${messages.length} message(s).`);
  } catch (err) {
    setStatus(status, err.message || 'Could not load support messages.', true);
  }
}

// ---------- notice queue

async function loadLegalTemplateApproval() {
  const status = $('legal-template-status');
  setStatus(status, 'Loading…');
  legalTemplateApproved = false;
  try {
    const session = await getCurrentSession();
    const token = session?.access_token;
    if (!token) throw new Error('Sign in again to load the legal template approval.');
    const response = await fetch('/api/v1/admin/legal-template', {
      headers: { Authorization: `Bearer ${token}` },
      cache: 'no-store',
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(data.detail || 'Could not load the legal template approval.');
    LEGAL_TEMPLATE_HASH = typeof data.template_hash === 'string' ? data.template_hash : '';
    $('legal-template-hash').value = LEGAL_TEMPLATE_HASH;
    legalTemplateApproved = data.approved === true && Boolean(data.approval);
    if (legalTemplateApproved) {
      const approval = data.approval;
      setStatus(status, `Approved by ${approval.lawyer_name} on ${approval.approved_on} (letter ${approval.letter_reference})`);
    } else {
      setStatus(status, 'Not approved');
    }
  } catch (err) {
    LEGAL_TEMPLATE_HASH = '';
    $('legal-template-hash').value = '';
    setStatus(status, err.message || 'Could not load the legal template approval.', true);
  }
}

async function recordLegalTemplateApproval(event) {
  event.preventDefault();
  const status = $('legal-template-status');
  try {
    const session = await getCurrentSession();
    const token = session?.access_token;
    if (!token) throw new Error('Sign in again to record legal template approval.');
    if (!$('legal-template-written-approval').checked) {
      throw new Error("Confirm that the lawyer's written approval is in your records.");
    }
    const response = await fetch('/api/v1/admin/legal-template/approve', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({
        lawyer_name: $('legal-template-lawyer-name').value.trim(),
        letter_reference: $('legal-template-letter-reference').value.trim(),
        approved_on: $('legal-template-approved-on').value,
        template_hash: $('legal-template-hash').value,
      }),
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(data.detail || 'Could not record legal template approval.');
    await loadLegalTemplateApproval();
    setStatus($('notice-status'), 'Legal template approval recorded.');
  } catch (err) {
    setStatus(status, err.message || 'Could not record legal template approval.', true);
  }
}

async function loadNotices() {
  const status = $('notice-status');
  const body = $('notice-rows');
  body.replaceChildren();
  setStatus(status, 'Loading…');
  await loadLegalTemplateApproval();

  // Highest match first, so the strongest cases are reviewed first.
  const { data, error } = await supabase
    .from('notice_reviews')
    .select('id, target_url, original_url, score, status, decided_by, created_at, sent_at, client_authorized_at, admin_approved_at, body_text, body_hash, authorized_body_hash, template_hash, partner_match, lawyer_review_status, lawyer_review_name, lawyer_reviewed_at, lawyer_approved_template_hash, manual_sent_at, recipient, recipient_source')
    .order('score', { ascending: false, nullsFirst: false })
    .order('created_at', { ascending: false })
    .limit(100);
  if (error) {
    setStatus(status, `Could not load notices: ${error.message}`, true);
    return;
  }
  if (!data.length) {
    setStatus(status, 'Nothing waiting for review.');
    return;
  }
  setStatus(status, `${data.length} notice(s), highest match first.`);

  for (const notice of data) {
    const row = el('tr');
    const decision = el('td');
    let bodyMatchesAuthorization = false;
    try {
      bodyMatchesAuthorization = await noticeBodyMatchesAuthorization(notice);
    } catch (e) {
      bodyMatchesAuthorization = false;
    }
    const ownerAuthorized = Boolean(notice.client_authorized_at);
    const templateApproved = legalTemplateApproved
      && notice.template_hash === LEGAL_TEMPLATE_HASH;
    const recipient = typeof notice.recipient === 'string' && notice.recipient.trim()
      ? notice.recipient.trim()
      : null;

    if (['ready', 'draft', 'client_authorized'].includes(notice.status)) {
      const approve = el('button', { type: 'button', class: 'btn btn-primary' }, 'Approve');
      const lawyerApprovedExact = notice.lawyer_review_status === 'approved'
        && notice.lawyer_approved_template_hash === notice.body_hash;
      approve.disabled = !ownerAuthorized || !bodyMatchesAuthorization
        || !(lawyerApprovedExact || templateApproved);
      const reject = el('button', { type: 'button', class: 'btn btn-ghost' }, 'Reject');
      approve.addEventListener('click', () => decideNotice(notice.id, 'approved'));
      reject.addEventListener('click', () => decideNotice(notice.id, 'rejected'));
      decision.append(approve, ' ', reject);
      if (approve.disabled) {
        decision.appendChild(el('p', { class: 'muted' }, !ownerAuthorized
          ? 'Disabled: owner authorization is required.'
          : !bodyMatchesAuthorization
            ? 'Disabled: body does not match the authorized text.'
            : 'Disabled: lawyer approval of the exact text is required.'));
      }
    } else if (['approved', 'sending', 'sent'].includes(notice.status)) {
      const manual = el('button', { type: 'button', class: 'btn btn-primary' }, 'Record manual send');
      const lawyerApprovedExact = notice.lawyer_review_status === 'approved'
        && notice.lawyer_approved_template_hash === notice.body_hash;
      manual.disabled = !notice.admin_approved_at || !ownerAuthorized || !bodyMatchesAuthorization
        || !(lawyerApprovedExact || templateApproved) || Boolean(notice.sent_at || notice.manual_sent_at)
        || notice.status !== 'approved' || !recipient;
      manual.addEventListener('click', () => recordManualSend(notice.id));
      decision.appendChild(manual);
      if (manual.disabled) {
        decision.appendChild(el('p', { class: 'muted' }, notice.sent_at
          ? 'Disabled: this notice was already sent.'
          : !notice.admin_approved_at
            ? 'Disabled: admin approval is required before recording a send.'
            : !ownerAuthorized
              ? 'Disabled: owner authorization is required.'
              : !(lawyerApprovedExact || templateApproved)
                ? 'Disabled: lawyer approval of this notice or its exact template is required.'
                : 'Disabled: body does not match the authorized text.'));
      }
    } else {
      decision.textContent = notice.decided_by
        ? `${notice.status} by ${notice.decided_by}`
        : notice.status;
    }
    const history = el('button', { type: 'button', class: 'btn btn-ghost' }, 'History');
    const evidenceBtn = el('button', { type: 'button', class: 'btn btn-ghost' }, 'Evidence PDF');
    evidenceBtn.addEventListener('click', () => {
      downloadEvidence(notice.id);
    });
    decision.append(' ', history, ' ', evidenceBtn);
    if (notice.status === 'ready') {
      const review = el('a', {
        href: `admin.html?review=${encodeURIComponent(notice.id)}`,
        class: 'btn btn-ghost',
      }, 'Review');
      decision.append(' ', review);
    }
    const links = el('td');
    links.append(
      safeLink(notice.target_url, 'Copy page'),
      ' · ',
      safeLink(notice.original_url, 'Original image')
    );

    const scoreText = notice.score == null ? 'manual' : `${Number(notice.score).toFixed(1)}%`;
    row.append(
      el('td', {}, formatTime(notice.created_at)),
      links,
      el('td', {}, scoreText),
      el('td', {}, notice.status || ''),
      (() => {
        const verification = el('td');
        verification.append(
          el('p', {}, `Recipient: ${recipient || 'missing'}`),
          el('p', {}, `Source: ${notice.recipient_source === 'whois'
            ? 'WHOIS (check before sending)'
            : notice.recipient_source === 'provided' ? 'provided' : 'unknown'}`),
          el('p', {}, `Authorized by owner: ${ownerAuthorized ? 'yes' : 'no'}`),
          el('p', {}, `Body matches authorization: ${bodyMatchesAuthorization ? 'yes' : 'no'}`),
          el('p', {}, `Lawyer review: ${notice.lawyer_review_status || 'not_required'}`),
          el('p', {}, `Partner list match: ${notice.partner_match ? 'yes' : 'no'}`)
        );
        if (!recipient) {
          const input = el('input', {
            type: 'email',
            'aria-label': 'Abuse contact email',
          });
          const save = el('button', { type: 'button', class: 'btn btn-ghost' }, 'Save contact');
          save.addEventListener('click', () => saveContact(notice.id, input.value.trim()));
          verification.append(input, save);
        }
        return verification;
      })(),
      decision
    );
    body.appendChild(row);

    const panelCell = el('td', { colspan: '6', hidden: true });
    const panelRow = el('tr');
    panelRow.appendChild(panelCell);
    body.appendChild(panelRow);

    history.addEventListener('click', async () => {
      if (!panelCell.hidden) {
        panelCell.hidden = true;
        return;
      }
      panelCell.hidden = false;
      panelCell.textContent = 'Loading…';

      const { data: historyEntries, error: historyError } = await supabase
        .from('admin_audit_log')
        .select('actor, action, created_at')
        .eq('target_id', String(notice.id))
        .order('created_at', { ascending: true });
      if (historyError) {
        panelCell.textContent = `Could not load history: ${historyError.message}`;
        return;
      }
      if (!historyEntries.length) {
        panelCell.textContent = 'No history yet.';
        return;
      }

      const list = el('ul');
      historyEntries.forEach((entry) => {
        const item = el('li');
        item.textContent = `${formatTime(entry.created_at)} · ${entry.action} · ${entry.actor}`;
        list.appendChild(item);
      });
      panelCell.appendChild(list);
    });
  }
}

async function downloadEvidence(id) {
  const status = $('notice-status');
  try {
    const session = await getCurrentSession();
    const token = session?.access_token;
    if (!token) throw new Error('Sign in again to download evidence.');
    const response = await fetch(`/api/v1/admin/notices/${encodeURIComponent(id)}/evidence.pdf`, {
      headers: { Authorization: `Bearer ${token}` },
      cache: 'no-store',
    });
    if (!response.ok) {
      const data = await response.json().catch(() => ({}));
      throw new Error(data.detail || `Could not download evidence (HTTP ${response.status}).`);
    }
    const blob = await response.blob();
    const objectUrl = URL.createObjectURL(blob);
    const link = el('a', { href: objectUrl, download: `notice-${id}-evidence.pdf` });
    document.body.appendChild(link);
    link.click();
    link.remove();
    window.setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
    setStatus(status, 'Evidence PDF downloaded.');
  } catch (err) {
    setStatus(status, err.message || 'Could not download evidence.', true);
  }
}

async function loadNoticeReview(id) {
  const page = $('notice-review-page');
  const status = $('notice-review-status');
  const approve = $('notice-review-approve');
  page.hidden = false;
  approve.hidden = true;
  setStatus(status, 'Loading notice for review…');
  try {
    const session = await getCurrentSession();
    const token = session?.access_token;
    if (!token) throw new Error('Sign in again to review this notice.');
    const response = await fetch(`/api/v1/admin/notices/${encodeURIComponent(id)}/review`, {
      headers: { Authorization: `Bearer ${token}` },
      cache: 'no-store',
    });
    const notice = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(notice.detail || 'Could not load this notice for review.');
    if (!notice || String(notice.id) !== String(id) || notice.status !== 'ready') {
      throw new Error('This notice is unavailable for review.');
    }
    $('notice-review-target').textContent = `Target URL: ${notice.target_url || '—'}`;
    $('notice-review-original').textContent = `Original URL: ${notice.original_url || '—'}`;
    $('notice-review-score').textContent = `Score: ${notice.score == null ? 'manual' : `${Number(notice.score).toFixed(1)}%`}`;
    $('notice-template-hash').value = notice.body_hash || '';
    let bodyMatchesAuthorization = false;
    try {
      bodyMatchesAuthorization = await noticeBodyMatchesAuthorization(notice);
    } catch (e) {
      bodyMatchesAuthorization = false;
    }
    const lawyerApprovedExact = notice.lawyer_review_status === 'approved'
      && notice.lawyer_approved_template_hash === notice.body_hash;
    const templateApproved = legalTemplateApproved
      && notice.template_hash === LEGAL_TEMPLATE_HASH;
    approve.disabled = !notice.client_authorized_at || !bodyMatchesAuthorization
      || !(lawyerApprovedExact || templateApproved);
    approve.onclick = () => decideNotice(notice.id, 'approved');
    $('notice-lawyer-approve').onclick = () => lawyerReviewNotice(notice.id, 'approved');
    $('notice-lawyer-changes').onclick = () => lawyerReviewNotice(notice.id, 'changes_requested');
    approve.hidden = false;
    setStatus(status, approve.disabled
      ? (!notice.client_authorized_at
        ? 'Approve disabled: owner authorization is required.'
        : !bodyMatchesAuthorization
          ? 'Approve disabled: body does not match the authorized text.'
          : 'Approve disabled: lawyer approval of this notice or its exact template is required.')
      : 'Review the evidence before approving.');
  } catch (err) {
    setStatus(status, err.message || 'Could not load this notice for review.', true);
  }
}

async function lawyerReviewNotice(id, reviewStatus) {
  const status = $('notice-review-status');
  const reviewerName = $('notice-reviewer-name').value.trim();
  const templateHash = $('notice-template-hash').value.trim();
  if (!reviewerName) {
    setStatus(status, 'Enter the reviewer name.', true);
    return;
  }
  try {
    const session = await getCurrentSession();
    const token = session?.access_token;
    const response = await fetch(`/api/v1/admin/notices/${encodeURIComponent(id)}/lawyer-review`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({
        status: reviewStatus,
        reviewer_name: reviewerName,
        template_hash: templateHash,
      }),
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(data.detail || 'Could not record the lawyer review.');
    setStatus(status, `Lawyer review: ${data.status}.`);
    await loadNoticeReview(id);
  } catch (err) {
    setStatus(status, err.message || 'Could not record the lawyer review.', true);
  }
}

async function recordManualSend(id) {
  const status = $('notice-status');
  const recipientDomain = window.prompt('Recipient domain (domain only):', '');
  if (recipientDomain === null) return;
  const note = window.prompt('Manual send note (optional):', '') || '';
  setStatus(status, 'Recording manual send…');
  try {
    const session = await getCurrentSession();
    const token = session?.access_token;
    const response = await fetch(`/api/v1/admin/notices/${encodeURIComponent(id)}/record-manual-send`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({ recipient_domain: recipientDomain.trim(), note }),
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(data.detail || 'Could not record the manual send.');
    setStatus(status, 'Manual send recorded.');
  } catch (err) {
    setStatus(status, err.message || 'Could not record the manual send.', true);
  }
  await loadNotices();
}

async function saveContact(id, email) {
  const status = $('notice-status');
  if (!email) {
    setStatus(status, 'Enter the abuse contact email first.', true);
    return;
  }
  try {
    const session = await getCurrentSession();
    const response = await fetch(`/api/v1/admin/notices/${id}/contact`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${session?.access_token}` },
      body: JSON.stringify({ email }),
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(data.detail || 'Could not save the contact.');
    setStatus(status, 'Contact saved. Review the page, then approve the notice.');
  } catch (err) {
    setStatus(status, err.message, true);
  }
  await loadNotices();
}

async function decideNotice(id, decision) {
  const status = $('notice-status');
  try {
    const session = await getCurrentSession();
    const token = session?.access_token;
    if (!token) throw new Error('Sign in again to decide this notice.');
    const response = await fetch(`/api/v1/admin/notices/${encodeURIComponent(id)}/decide`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({ decision }),
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(data.detail || `Could not record the decision (HTTP ${response.status}).`);
    setStatus(status, `Notice ${data.status || decision}.`);
  } catch (err) {
    setStatus(status, err.message || 'Could not record the decision.', true);
    return;
  }
  await loadNotices();
}

async function sendNotice(id) {
  const status = $('notice-status');
  const confirmed = window.confirm(
    'Send this notice to the host or platform abuse contact stored on the notice? Continue only if the evidence and both approvals have been verified.'
  );
  if (!confirmed) return;

  setStatus(status, 'Sending…');
  try {
    const session = await getCurrentSession();
    const token = session?.access_token;
    if (!token) throw new Error('Sign in again to send notices.');
    const response = await fetch(`/api/v1/admin/notices/${id}/send`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${token}` },
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(data.detail || `Send failed (HTTP ${response.status}).`);
    setStatus(status, 'Notice sent.');
  } catch (err) {
    setStatus(status, err.message || 'Could not send the notice.', true);
  }
  await loadNotices();
}

// ---------- authorizations

async function loadAuthorizations() {
  const status = $('auth-status');
  const body = $('auth-rows');
  body.replaceChildren();
  setStatus(status, 'Loading…');

  const { data, error } = await supabase
    .from('consents')
    .select('user_id, email, consent_ownership, consent_review, consent_terms, terms_version, accepted_at')
    .order('accepted_at', { ascending: false });
  if (error) {
    setStatus(status, `Could not load consent records: ${error.message}`, true);
    return;
  }
  if (!data.length) {
    setStatus(status, 'No consent records found.');
    return;
  }

  const latestByCustomer = new Map();
  data.forEach((consent) => {
    const customerId = consent.user_id || consent.email;
    if (!latestByCustomer.has(customerId)) latestByCustomer.set(customerId, consent);
  });
  latestByCustomer.forEach((consent) => {
    const row = el('tr');
    row.append(
      el('td', {}, consent.email),
      el('td', {}, consent.consent_ownership ? 'Yes' : 'No'),
      el('td', {}, consent.consent_review ? 'Yes' : 'No'),
      el('td', {}, consent.consent_terms ? 'Yes' : 'No'),
      el('td', {}, consent.terms_version),
      el('td', {}, formatTime(consent.accepted_at))
    );
    body.appendChild(row);
  });
  setStatus(status, `${latestByCustomer.size} customer consent record(s).`);
}

// ---------- audit log

async function loadAudit() {
  const status = $('audit-status');
  const body = $('audit-rows');
  body.replaceChildren();
  setStatus(status, 'Loading…');

  const { data, error } = await supabase
    .from('admin_audit_log')
    .select('actor, action, target_id, created_at')
    .order('created_at', { ascending: false })
    .limit(200);
  if (error) {
    setStatus(status, `Could not load the audit log: ${error.message}`, true);
    return;
  }
  if (!data.length) {
    setStatus(status, 'No actions recorded yet.');
    return;
  }
  setStatus(status, `${data.length} entr${data.length === 1 ? 'y' : 'ies'}.`);

  data.forEach((entry) => {
    const row = el('tr');
    row.append(
      el('td', {}, formatTime(entry.created_at)),
      el('td', {}, entry.actor),
      el('td', {}, entry.action),
      el('td', { class: 'mono' }, entry.target_id || '')
    );
    body.appendChild(row);
  });
}

// ---------- wiring

function bind() {
  document.querySelectorAll('[data-tab]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const tab = btn.dataset.tab;
      showTab(tab);
      if (tab === 'support') await loadTickets();
      if (tab === 'support-messages') await loadSupportMessages();
      if (tab === 'notices') await loadNotices();
      if (tab === 'auth') await loadAuthorizations();
      if (tab === 'audit') await loadAudit();
    });
  });
  document.querySelectorAll('[data-refresh]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const which = btn.dataset.refresh;
      if (which === 'support') loadTickets();
      if (which === 'support-messages') loadSupportMessages();
      if (which === 'notices') loadNotices();
      if (which === 'audit') loadAudit();
    });
  });
  $('ticket-filter').addEventListener('change', loadTickets);
  $('legal-template-approval-form').addEventListener('submit', recordLegalTemplateApproval);
  $('sign-out').addEventListener('click', async () => {
    await handleSignOut().catch(() => {});
    window.location.href = 'index.html';
  });
}

async function init() {
  bind();
  $('admin-clock').textContent = new Date().toLocaleDateString();
  const ok = await checkAccess();
  if (ok) {
    await loadTickets();
    const reviewId = new URLSearchParams(window.location.search).get('review');
    if (reviewId) {
      showTab('notices');
      $('notice-queue').hidden = true;
      await loadLegalTemplateApproval();
      await loadNoticeReview(reviewId);
    }
  }
}

init();