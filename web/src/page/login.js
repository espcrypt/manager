// Turns the key of the link into a session. The part after # never leaves the
// browser by itself, so the key is in no log and in no referrer.
const form = document.getElementById('form')
const input = document.getElementById('key')
const error = document.getElementById('error')
const button = document.getElementById('go')

async function signIn(key) {
  button.disabled = true
  error.textContent = ''
  try {
    const r = await fetch('/login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ key }) })
    if (!r.ok) throw new Error(await r.text())
    localStorage.setItem('espcrypt-web', (await r.json()).token)
    location.replace('/')
  } catch (e) {
    error.textContent = e instanceof TypeError ? 'espcrypt does not answer. Is it still running?' : e.message
    button.disabled = false
    input.focus()
  }
}

// A whole link pasted into the field is fine too.
const keyIn = (text) => new URLSearchParams(text.slice(text.indexOf('#') + 1)).get('key') ?? text.trim()

form.addEventListener('submit', (e) => {
  e.preventDefault()
  if (input.value.trim()) signIn(keyIn(input.value))
})

const given = new URLSearchParams(location.hash.slice(1)).get('key')
if (given) {
  history.replaceState(null, '', location.pathname)
  signIn(given)
}
