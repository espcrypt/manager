import {defineConfig} from 'vite'
import {svelte} from '@sveltejs/vite-plugin-svelte'
import tailwindcss from '@tailwindcss/vite'
import { i18n } from './i18n.js'

export default defineConfig({
  plugins: [tailwindcss(), i18n(), svelte()]
})
