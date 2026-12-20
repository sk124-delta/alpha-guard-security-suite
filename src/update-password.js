import { getCurrentSession, handlePasswordUpdate, handleSignOut } from './supabase.js';

const form = document.getElementById('password-form');
const newPassword = document.getElementById('new-password');
const confirmPassword = document.getElementById('confirm-password');
const savePassword = document.getElementById('save-password');
const expiredMessage = document.getElementById('expired-message');
const status = document.getElementById('password-status');

async function initialize() {
  try {
    const session = await getCurrentSession();
    if (!session) {
      form.hidden = true;
      expiredMessage.hidden = false;
      expiredMessage.textContent =
        'This reset link has expired or was already used. Request a new one from the sign-in page.';
      return;
    }

    form.hidden = false;
  } catch (error) {
    form.hidden = true;
    expiredMessage.hidden = false;
    expiredMessage.textContent = error.message ||
      'This reset link has expired or was already used. Request a new one from the sign-in page.';
  }
}

form.addEventListener('submit', async (event) => {
  event.preventDefault();

  const password = newPassword.value;
  const confirmation = confirmPassword.value;

  if (password.length < 8) {
    status.textContent = 'Password must be at least 8 characters.';
    return;
  }

  if (password !== confirmation) {
    status.textContent = 'Passwords do not match.';
    return;
  }

  savePassword.disabled = true;
  status.textContent = '';

  try {
    await handlePasswordUpdate(password);
    status.textContent = 'Password updated. You can now sign in with your new password.';
    await handleSignOut();
    window.setTimeout(() => {
      window.location.href = 'index.html';
    }, 2000);
  } catch (error) {
    status.textContent = error.message || 'Could not update your password.';
    savePassword.disabled = false;
  }
});

initialize();
