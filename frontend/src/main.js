import '@fontsource/ibm-plex-mono/500.css'
import './style.css'
import { mount } from 'svelte'
import { languages, loadLanguage } from './lib/i18n.js'

if (window.espcryptWeb) document.documentElement.classList.add('web')

// The window with the screen of a virtual machine is a second espcrypt.
const screen = window.go?.desktop?.Screen

async function start() {
  // Some texts are made when a page is loaded, so the language comes first.
  const chosen = await (screen ?? window.go?.app?.App)?.Language?.().catch(() => 'en')
  await loadLanguage(chosen || navigator.languages.map((l) => l.slice(0, 2)).find((l) => languages.some(([id]) => id === l)))
  const page = await (screen ? import('./MachineScreen.svelte') : import('./App.svelte'))
  mount(page.default, { target: document.getElementById('app') })
}
start()
