import '@fontsource/ibm-plex-mono/500.css'
import './style.css'
import { mount } from 'svelte'

// The window with the screen of a virtual machine is a second espcrypt.
const page = window.go?.main?.Screen ? import('./MachineScreen.svelte') : import('./App.svelte')

page.then((m) => mount(m.default, { target: document.getElementById('app') }))
