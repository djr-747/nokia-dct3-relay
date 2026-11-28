const button = document.getElementById('copy');
const status = document.getElementById('status');
const tokens = new URLSearchParams(location.hash.slice(1)).getAll('invite');
if (tokens.length === 1 && /^[A-Za-z0-9_-]{43}$/.test(tokens[0])) {
  const invitation = `${location.origin}/link/#invite=${tokens[0]}`;
  button.disabled = false;
  status.textContent = 'Invitation ready. Copy it into the emulator join prompt.';
  button.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(invitation);
      status.textContent = 'Copied. Paste into the terminal join prompt.';
    } catch {
      status.textContent = 'Clipboard unavailable. Copy the full invitation from your address bar.';
    }
  });
}
