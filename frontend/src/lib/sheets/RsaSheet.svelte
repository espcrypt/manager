<script>
  import { app, Go, run, changed, go } from '../store.svelte.js'
  import Sheet from '../ui/Sheet.svelte'
  import Spinner from '../ui/Spinner.svelte'
  import Icon from '../ui/Icon.svelte'
  import Password from '../ui/Password.svelte'
  import { tr } from '../i18n.js'

  const generate = app.sheet.type === 'rsa-generate'
  let name = $state('')
  let bits = $state(2048)
  let alg = $state('rsa')
  const types = $derived(app.status.keyTypes?.length ? app.status.keyTypes : ['rsa'])
  const typeNames = { rsa: 'RSA', ed25519: 'Ed25519', p256: 'ECDSA P-256', p384: 'ECDSA P-384' }
  const typeHints = {
    rsa: 'Works everywhere: TLS, code signing, PGP, older systems.',
    ed25519: 'Small and fast. SSH, modern signing; not for PGP here, and not every CA takes it.',
    p256: 'Small and fast, widely supported: TLS, code signing, PGP, passkeys.',
    p384: 'Like P-256 with a larger margin; asked for by some governments and CAs.',
  }
  let busy = $state(false)
  let started = $state(0)
  let seconds = $state(0)

  // import: a picked file (kept by the app, never here) or pasted text
  let source = $state('')
  let text = $state('')
  let info = $state(null)
  let passphrase = $state('')
  let timer

  let ok = $derived(!!name.trim() && (generate || (info && !info.error)))
  const close = () => { if (!generate && source === 'file') Go.ForgetPickedRSAKey(); app.sheet = null }
  const sizes = { 2048: 'a few seconds', 3072: 'up to half a minute', 4096: 'up to a few minutes' }

  async function pick() {
    const picked = await run(() => Go.PickRSAKeyFile())
    if (!picked) return
    source = 'file'
    text = ''
    passphrase = ''
    info = picked
    if (!name.trim() && picked.name) name = picked.name
  }
  function pasted() {
    clearTimeout(timer)
    timer = setTimeout(async () => {
      if (!text.trim()) { info = null; source = ''; return }
      if (source === 'file') Go.ForgetPickedRSAKey()
      source = 'text'
      info = await Go.DescribeRSAKeyText(text)
      if (!name.trim() && info?.name) name = info.name
    }, 250)
  }

  async function save() {
    if (!ok || busy) return
    busy = true
    let done
    if (generate) {
      started = Date.now()
      const tick = setInterval(() => (seconds = Math.floor((Date.now() - started) / 1000)), 500)
      done = await run(() => Go.GenerateKey(name, alg, +bits), `${typeNames[alg]} key made on the espvault`)
      clearInterval(tick)
    } else {
      done = await run(() => (source === 'file' ? Go.ImportPickedRSAKey(name, passphrase) : Go.ImportRSAKeyText(name, text, passphrase)), 'Key stored')
    }
    busy = false
    if (!done) return
    text = ''
    passphrase = ''
    app.sheet = null
    go('rsa')
    changed()
  }
</script>

<Sheet title={generate ? 'Generate key' : 'Import key'} onclose={busy ? null : close} onsubmit={save}>
  {#if generate}
    <label class="field"><span>Name</span><input class="input" bind:value={name} maxlength="64" placeholder="e.g. code signing or backup server" disabled={busy} /></label>
    <label class="field"><span>Type</span>
      <select class="input" bind:value={alg} disabled={busy}>
        {#each types as t (t)}<option value={t}>{typeNames[t] ?? t}</option>{/each}
      </select>
    </label>
    {#if alg === 'rsa'}
      <label class="field"><span>Size</span>
        <select class="input" bind:value={bits} disabled={busy}>
          <option value={2048}>2048 bits (standard)</option>
          <option value={3072}>3072 bits</option>
          <option value={4096}>4096 bits</option>
        </select>
      </label>
    {/if}
    <p class="hint">{typeHints[alg]}</p>
    <p class="hint">The key is made on your espvault{alg === 'rsa' ? " by the chip's RSA hardware" : ''} and kept in its encrypted storage. The private key stays on the board unless you export it, which you confirm on the board. {alg === 'rsa' ? `This takes ${sizes[bits]}.` : 'This takes a moment.'}</p>
    {#if busy}<p class="hint text-accent">Making the key on the espvault… {seconds} s</p>{/if}
  {:else}
    <div class="flex items-center gap-2">
      <button type="button" class="btn" onclick={pick} disabled={busy}><Icon name="upload" /> Choose key file</button>
      <span class="hint min-w-0 truncate">{source === 'file' ? (info?.name || 'File chosen') : '.pem, .der, .key, id_rsa, id_ed25519, .pub or a certificate'}</span>
    </div>
    <label class="field"><span>Or paste the key</span>
      <textarea class="input !h-28 font-mono text-[11px]" bind:value={text} oninput={pasted} spellcheck="false" autocomplete="off" placeholder="-----BEGIN PRIVATE KEY-----  or  ssh-ed25519 AAAA…" disabled={busy}></textarea>
    </label>
    {#if info}
      {#if info.error}<p class="note note-warn">{tr(info.error)}</p>
      {:else if info.needsPassphrase}
        <label class="field"><span>Passphrase of the key file</span><Password class="input" bind:value={passphrase} autocomplete="off" disabled={busy} /></label>
      {:else}<p class="hint text-ok">{info.algName} {info.private ? 'private key' : 'public key'}{info.hasCert ? ' with its certificate' : ''}</p>{/if}
      {#if info.private && !info.error}<p class="hint">The private key is kept in the encrypted storage of your espvault (passphrase and, on boards with a chip key, the chip). Remove the file afterwards if you no longer need it.</p>{/if}
    {/if}
    <label class="field"><span>Name</span><input class="input" bind:value={name} maxlength="64" placeholder="Name on the espvault" disabled={busy} /></label>
  {/if}
  {#snippet footer()}
    <button type="button" class="btn" onclick={close} disabled={busy}>Cancel</button>
    <button type="submit" class="btn btn-primary" disabled={!ok || busy}>{#if busy}<Spinner class="h-3.5 w-3.5" />{/if}{generate ? 'Generate' : 'Store'}</button>
  {/snippet}
</Sheet>
