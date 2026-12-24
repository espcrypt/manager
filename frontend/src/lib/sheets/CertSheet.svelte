<script>
  import { app, Go, run, changed } from '../store.svelte.js'
  import Sheet from '../ui/Sheet.svelte'
  import Spinner from '../ui/Spinner.svelte'
  import Icon from '../ui/Icon.svelte'
  import Password from '../ui/Password.svelte'
  import { tr } from '../i18n.js'

  // app.sheet: { type: 'cert-new', key, mode: 'self'|'ca'|'csr'|'issue'|'sign-csr', keys }
  //            { type: 'cert-view', key } · { type: 'cert-import', key }
  //            { type: 'p12', key } · { type: 'cert-verify' }
  const sheet = app.sheet
  const key = sheet.key
  const mode = sheet.mode
  let busy = $state(false)
  let error = $state('')
  const close = () => { if (!busy) app.sheet = null }

  // what goes in the certificate
  let req = $state({ commonName: key?.label ?? '', organization: '', unit: '', country: '', province: '', locality: '', dns: '', ips: '', emails: '', days: mode === 'ca' ? 3650 : 365, ca: mode === 'ca', usage: '' })
  const cas = (sheet.keys ?? []).filter((k) => k.private && k.cert?.isCA && !k.cert.expired && k.id !== key?.id)
  let caId = $state(cas[0]?.id ?? 0)
  const titles = {
    self: 'Self-signed certificate', ca: 'CA certificate', csr: 'Certificate request (CSR)',
    issue: 'Certificate from a CA on this espvault', 'sign-csr': 'Sign a certificate request',
  }
  const usages = [['', 'TLS server and client'], ['server', 'TLS server (website)'], ['client', 'TLS client (log in)'], ['code', 'Code signing'], ['email', 'Email (S/MIME)']]

  // import
  let text = $state('')
  // p12
  let password = $state('')
  let password2 = $state('')
  // verify
  let check = $state(null)

  async function submit() {
    if (busy) return
    error = ''
    busy = true
    try {
      if (sheet.type === 'cert-new') {
        const r = $state.snapshot(req)
        r.days = +r.days
        if (mode === 'csr') {
          if (await run(() => Go.CreateCSR(key.id, r), 'Certificate request saved; send it to your CA')) app.sheet = null
        } else if (mode === 'sign-csr') {
          if (await run(() => Go.SignCSRFile(key.id, r), 'Certificate signed and saved')) app.sheet = null
        } else if (mode === 'issue') {
          if (!caId) throw new Error('There is no CA key with a CA certificate on this espvault yet.')
          if (await run(() => Go.IssueCertificate(caId, key.id, r), 'Certificate made and attached')) { app.sheet = null; changed() }
        } else {
          if (await run(() => Go.CreateSelfSigned(key.id, r), 'Certificate made and attached')) { app.sheet = null; changed() }
        }
      } else if (sheet.type === 'cert-import') {
        const done = text.trim() ? await run(() => Go.ImportCertificateText(key.id, text), 'Certificate attached') : await run(() => Go.ImportCertificate(key.id), 'Certificate attached')
        if (done) { app.sheet = null; changed() }
      } else if (sheet.type === 'p12') {
        if (password.length < 8) throw new Error('Use a password of at least 8 characters.')
        if (password !== password2) throw new Error('The two passwords are not the same.')
        if (await run(() => Go.ExportPKCS12(key.id, password), 'Saved as .p12')) app.sheet = null
        password = ''
        password2 = ''
      } else if (sheet.type === 'cert-verify') {
        check = await Go.VerifyCertificateFile()
      } else {
        app.sheet = null
      }
    } catch (e) {
      const text = String(e?.message ?? e)
      if (text !== 'cancelled') error = tr(text)
    }
    busy = false
  }

  const c = key?.cert
</script>

{#if sheet.type === 'cert-new'}
  <Sheet title={`${titles[mode]} · ${key.label}`} onclose={close} onsubmit={submit}>
    {#if mode === 'sign-csr'}
      <p class="hint">Pick a .csr file next. Its name and addresses come from the request; “{key.label}” signs it as the CA. The certificate is saved with the CA certificate after it.</p>
    {:else}
      {#if mode === 'issue'}
        {#if cas.length}
          <label class="field"><span>Signed by (CA)</span>
            <select class="input" bind:value={caId} disabled={busy}>{#each cas as k (k.id)}<option value={k.id}>{k.label} · {k.cert.commonName}</option>{/each}</select>
          </label>
        {:else}<p class="note note-warn">There is no CA key on this espvault yet. Make one first: generate a key, then “Make CA certificate”.</p>{/if}
      {/if}
      <label class="field"><span>Name (common name)</span><input class="input" bind:value={req.commonName} placeholder="example.com, or your own name" disabled={busy} /></label>
      <div class="grid grid-cols-2 gap-2">
        <label class="field"><span>Organization</span><input class="input" bind:value={req.organization} disabled={busy} /></label>
        <label class="field"><span>Country (2 letters)</span><input class="input" bind:value={req.country} maxlength="2" placeholder="NL" disabled={busy} /></label>
      </div>
      {#if mode !== 'ca'}
        <label class="field"><span>Domain names</span><input class="input" bind:value={req.dns} placeholder="example.com, www.example.com" disabled={busy} /></label>
        <div class="grid grid-cols-2 gap-2">
          <label class="field"><span>IP addresses</span><input class="input" bind:value={req.ips} placeholder="192.168.1.10" disabled={busy} /></label>
          <label class="field"><span>Email addresses</span><input class="input" bind:value={req.emails} disabled={busy} /></label>
        </div>
      {/if}
    {/if}
    {#if mode !== 'csr'}
      <div class="grid grid-cols-2 gap-2">
        <label class="field"><span>Valid for (days)</span><input class="input" type="number" min="1" max="36500" bind:value={req.days} disabled={busy} /></label>
        {#if mode !== 'ca'}
          <label class="field"><span>Used for</span>
            <select class="input" bind:value={req.usage} disabled={busy || req.ca}>{#each usages as [v, l] (v)}<option value={v}>{l}</option>{/each}</select>
          </label>
        {/if}
      </div>
      {#if mode === 'sign-csr' || mode === 'issue'}
        <label class="flex items-center gap-2 text-sm"><input type="checkbox" bind:checked={req.ca} disabled={busy} /> It may sign certificates itself (intermediate CA)</label>
      {/if}
    {/if}
    {#if mode === 'csr'}<p class="hint">The request is signed on your espvault; the private key stays there. Send the .csr to your CA (or sign it with a CA key on this espvault) and import the certificate you get back.</p>
    {:else if mode === 'ca'}<p class="hint">A CA certificate lets “{key.label}” sign certificates for your own servers, devices and other keys. Add the CA certificate to the trusted certificates of your computers to make them trusted.</p>
    {:else if mode === 'self'}<p class="hint">Signed by the key itself: fine for testing, your own servers and code signing among your own computers. Browsers warn unless you trust it by hand.</p>{/if}
    {#if error}<p class="note note-warn">{error}</p>{/if}
    {#snippet footer()}
      <button type="button" class="btn" onclick={close} disabled={busy}>Cancel</button>
      <button type="submit" class="btn btn-primary" disabled={busy || (mode === 'issue' && !cas.length)}>{#if busy}<Spinner class="h-3.5 w-3.5" />{/if}{mode === 'csr' ? 'Save request' : mode === 'sign-csr' ? 'Choose request and sign' : 'Make certificate'}</button>
    {/snippet}
  </Sheet>
{:else if sheet.type === 'cert-view'}
  <Sheet title={`Certificate · ${key.label}`} onclose={close} onsubmit={close}>
    <dl class="grid grid-cols-[auto_1fr] gap-x-3 gap-y-1.5 text-sm">
      <dt class="text-mute">Name</dt><dd class="min-w-0 break-words">{c.commonName || '—'}</dd>
      <dt class="text-mute">Subject</dt><dd class="min-w-0 break-words">{c.subject}</dd>
      <dt class="text-mute">Issued by</dt><dd class="min-w-0 break-words">{c.selfSigned ? 'itself (self-signed)' : c.issuer}</dd>
      <dt class="text-mute">Valid</dt><dd class={c.expired ? 'text-bad' : c.daysLeft < 30 ? 'text-warn' : ''}>{c.expired ? `${c.notBefore} to ${c.notAfter} · no longer valid` : `${c.notBefore} to ${c.notAfter} · ${c.daysLeft} days left`}</dd>
      {#if c.names?.length}<dt class="text-mute">For</dt><dd class="min-w-0 break-words">{c.names.join(', ')}</dd>{/if}
      {#if c.usage?.length}<dt class="text-mute">Use</dt><dd>{c.usage.join(', ')}</dd>{/if}
      <dt class="text-mute">Signature</dt><dd>{c.sigAlg}</dd>
      <dt class="text-mute">Serial</dt><dd class="min-w-0 break-all font-mono text-[11px]">{c.serial}</dd>
      <dt class="text-mute">SHA-256</dt><dd class="min-w-0 break-all font-mono text-[11px]">{c.fingerprint}</dd>
    </dl>
    <div class="flex flex-wrap gap-2">
      <button type="button" class="btn" onclick={() => run(() => Go.CopyText(c.pem), 'Copied')}><Icon name="copy" /> Copy PEM</button>
      <button type="button" class="btn" onclick={() => run(() => Go.ExportCertificate(key.id, 'pem'), 'Exported')}><Icon name="download" /> .crt</button>
      <button type="button" class="btn" onclick={() => run(() => Go.ExportCertificate(key.id, 'der'), 'Exported')}><Icon name="download" /> .cer (DER)</button>
      {#if !c.selfSigned}<button type="button" class="btn" onclick={() => run(() => Go.ExportCertificate(key.id, 'chain'), 'Exported')}><Icon name="download" /> Chain</button>{/if}
    </div>
    {#snippet footer()}<button type="submit" class="btn btn-primary">Close</button>{/snippet}
  </Sheet>
{:else if sheet.type === 'cert-import'}
  <Sheet title={`Import certificate · ${key.label}`} onclose={close} onsubmit={submit}>
    <label class="field"><span>Paste the certificate, or leave empty to choose a file</span>
      <textarea class="input !h-32 font-mono text-[11px]" bind:value={text} spellcheck="false" placeholder="-----BEGIN CERTIFICATE-----" disabled={busy}></textarea>
    </label>
    <p class="hint">The certificate must hold the public key of “{key.label}”. In a file with a chain, the right one is picked.</p>
    {#if error}<p class="note note-warn">{error}</p>{/if}
    {#snippet footer()}
      <button type="button" class="btn" onclick={close} disabled={busy}>Cancel</button>
      <button type="submit" class="btn btn-primary" disabled={busy}>{#if busy}<Spinner class="h-3.5 w-3.5" />{/if}{text.trim() ? 'Attach' : 'Choose file'}</button>
    {/snippet}
  </Sheet>
{:else if sheet.type === 'p12'}
  <Sheet title={`Export .p12 · ${key.label}`} onclose={close} onsubmit={submit}>
    <p class="leading-relaxed">The private key, its certificate and the CA certificates above it go into one .p12 file, for Windows, macOS, browsers and mail programs. The file is protected with this password.</p>
    <label class="field"><span>Password for the file</span><Password class="input" bind:value={password} autocomplete="new-password" disabled={busy} /></label>
    <label class="field"><span>Again</span><Password class="input" bind:value={password2} autocomplete="new-password" disabled={busy} /></label>
    <p class="hint">After you choose where to save it, confirm on the espvault: press BOOT, then hold BOOT for 2 seconds.</p>
    {#if busy}<p class="hint text-accent">Waiting for the board…</p>{/if}
    {#if error}<p class="note note-warn">{error}</p>{/if}
    {#snippet footer()}
      <button type="button" class="btn" onclick={close} disabled={busy}>Cancel</button>
      <button type="submit" class="btn btn-danger" disabled={busy || !password}>{#if busy}<Spinner class="h-3.5 w-3.5" />{/if}Export</button>
    {/snippet}
  </Sheet>
{:else if sheet.type === 'cert-verify'}
  <Sheet title="Check a certificate" onclose={close} onsubmit={submit}>
    <p class="hint">Checks a certificate (and the chain in its file) against the CA certificates on this espvault.</p>
    {#if check}
      {#if check.valid}
        <p class="note">Valid: {check.subject}</p>
        <ol class="ml-4 list-decimal text-sm">{#each check.chain as s, i (i)}<li class="break-words">{s}</li>{/each}</ol>
      {:else}<p class="note note-warn">NOT valid{check.subject ? `: ${check.subject}` : ''}. {tr(check.problem)}</p>{/if}
    {/if}
    {#if error}<p class="note note-warn">{error}</p>{/if}
    {#snippet footer()}
      <button type="button" class="btn" onclick={close} disabled={busy}>Close</button>
      <button type="submit" class="btn btn-primary" disabled={busy}>{#if busy}<Spinner class="h-3.5 w-3.5" />{/if}Choose certificate</button>
    {/snippet}
  </Sheet>
{/if}
