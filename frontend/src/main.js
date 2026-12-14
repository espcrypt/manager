import '@fontsource/ibm-plex-mono/500.css'
import './style.css'
import { mount } from 'svelte'
import App from './App.svelte'

export default mount(App, { target: document.getElementById('app') })
