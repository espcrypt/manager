<script>
  import { onMount } from 'svelte'
  import { app, Go, run, withVaultPIN, changed, go } from '../store.svelte.js'
  import { serverAddress } from '../serverVaults.svelte.js'
  import Sheet from '../ui/Sheet.svelte'
  import Spinner from '../ui/Spinner.svelte'
  import Icon from '../ui/Icon.svelte'
  import Password from '../ui/Password.svelte'
  import { tr } from '../i18n.js'

  // 'ssh' (make), 'ssh-import', 'ssh-server', 'git-sign', 'ssh-cert'
  const type = app.sheet.type
  const key = app.sheet.key
  let busy = $state(false)
  let seconds = $state(0)
  const close = () => { if (busy) return; if (type === 'ssh-import' && source === 'file') Go.ForgetPickedRSAKey(); app.sheet = null }
  const copy = (text) => run(() => Go.CopyText(text), 'Copied')
  const done = () => { app.sheet = null; go('ssh'); changed() }

  // ---- make ----
  let name = $state('')
  let types = $state([])
  let choice = $state('ed25519:0')
  let picked = $derived(types.find((t) => `${t.alg}:${t.bits}` === choice))
  onMount(async () => {
    if (type === 'ssh') {
      types = (await Go.SSHKeyTypes().catch(() => [])) ?? []
      if (!types.find((t) => t.alg === 'ed25519')?.available) choice = 'p256:0'
    }
    if (type === 'ssh-server') {
      Go.ServerBoardKeys().then((k) => (boardKeys = (k ?? []).filter((b) => !key.line.startsWith(b.line)))).catch(() => {})
      servers = (await Go.ListServers().catch(() => [])) ?? []
      if (servers.length && !to.host) server = servers[0].id
    }
    if (type === 'git-sign') git = await Go.GitSigningStatus().catch(() => null)
    if (type === 'git-sign' && git?.email) email = git.email
  })
  async function make() {
    if (!name.trim() || busy || !picked?.available) return
    busy = true
    const started = Date.now()
    const tick = setInterval(() => (seconds = Math.floor((Date.now() - started) / 1000)), 500)
    const ok = await withVaultPIN(() => Go.NewSSHKey(name, picked.alg, picked.bits), `${picked.label} SSH key made on the espvault`)
    clearInterval(tick)
    busy = false
    if (ok) done()
  }

  // ---- import ----
  let source = $state('')
  let text = $state('')
  let info = $state(null)
  let passphrase = $state('')
  let timer
  async function pick() {
    const f = await run(() => Go.PickRSAKeyFile())
    if (!f) return
    source = 'file'
    text = ''
    info = f
    if (!name.trim() && f.name) name = f.name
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
  async function importKey() {
    if (busy || !name.trim() || !info || info.error) return
    if (!info.private && !info.needsPassphrase) return run(() => Promise.reject('An SSH key needs its private key; this is a public key only.'))
    busy = true
    const view = await run(() => (source === 'file' ? Go.ImportPickedRSAKey(name, passphrase) : Go.ImportRSAKeyText(name, text, passphrase)))
    const ok = view && (await run(() => Go.UseKeyForSSH(view.id, true), 'SSH key stored on the espvault'))
    busy = false
    text = ''
    passphrase = ''
    if (ok) done()
  }

  // ---- add to a server ----
  let servers = $state([])
  let boardKeys = $state([])
  let server = $state('') // the ID of a server of espcrypt, or empty for another
  let to = $state({ host: '', port: 22, user: '', method: 'password', password: '', keyPath: '', keyPassphrase: '', useKey: '' })
  let probe = $state(null)
  let added = $state(null)
  let ready = $derived(server || (to.host.trim() && (to.user.trim() || to.host.includes('@')) && +to.port > 0 && +to.port < 65536
    && (to.method === 'password' ? to.password : to.method === 'keyfile' ? to.keyPath : to.useKey)))
  async function chooseKeyFile() {
    const path = await run(() => Go.ChooseServerKey())
    if (typeof path === 'string') to.keyPath = path
  }
  async function addToServer() {
    if (busy || added || !ready) return
    busy = true
    try {
      if (!server && !probe) {
        const p = await run(() => Go.ProbeServer({ host: to.host, port: +to.port, user: to.user }))
        if (p && p !== true) probe = p
        return
      }
      // ssh only offers a key that is used for SSH.
      if (key.makeSSH && !(await run(() => Go.UseKeyForSSH(key.id, true)))) return
      key.makeSSH = false
      const setup = server ? {} : { ...probe.request, method: to.method, password: to.method === 'password' ? to.password : '', keyPath: to.method === 'keyfile' ? to.keyPath : '',
        keyPassphrase: to.method === 'keyfile' ? to.keyPassphrase : '', useKey: to.method === 'board' ? to.useKey : '' }
      const r = await run(() => Go.AddKeyToServer({ key: key.line, name: key.label, serverId: server, setup }))
      if (r && r !== true) { added = r; to.password = to.keyPassphrase = ''; changed() }
    } finally { busy = false }
  }

  // ---- git signing ----
  let git = $state(null)
  let email = $state('')
  async function gitSign() {
    if (busy || !email.trim()) return
    busy = true
    const ok = await run(() => Go.SetupGitSigning(key.deviceId, key.id, email), 'Git signs your commits with this key now')
    busy = false
    if (ok !== undefined) git = await Go.GitSigningStatus().catch(() => git)
  }
  async function gitStop() {
    await run(() => Go.StopGitSigning(), 'Git no longer signs commits')
    git = await Go.GitSigningStatus().catch(() => git)
  }
  let gitKeyIsThis = $derived(!!git?.key && !!key && key.authorized.includes(git.key.replace(/^key::/, '').split(' ')[1] ?? '\u0000'))

  // ---- SSH certificate ----
  let pub = $state('')
  let host = $state(false)
  let principals = $state('')
  let days = $state(30)
  let keyId = $state('')
  let cert = $state(null)
  async function signCert() {
    if (busy || !pub.trim() || !principals.trim()) return
    busy = true
    cert = (await run(() => Go.SignSSHCertificate(key.deviceId, key.id, { publicKey: pub, host, principals: [principals], days: +days, keyId }))) ?? null
    busy = false
  }

  const titles = { ssh: 'New SSH key', 'ssh-import': 'Import SSH key', 'ssh-server': `Add to a server · ${key?.label}`, 'git-sign': `Git commit signing · ${key?.label}`, 'ssh-cert': `SSH certificate · CA ${key?.label}` }
  const submit = { ssh: make, 'ssh-import': importKey, 'ssh-server': addToServer, 'git-sign': gitSign, 'ssh-cert': signCert }[type] ?? null
</script>

<Sheet title={titles[type]} onclose={busy ? null : close} onsubmit={submit}>
  {#if type === 'ssh'}
    <label class="field"><span>Name</span><input class="input" bind:value={name} maxlength="64" placeholder="e.g. laptop or github" disabled={busy} /></label>
    <div class="field"><span>Type</span>
      <div class="space-y-1">
        {#each types as t (`${t.alg}:${t.bits}`)}
          <label class="flex cursor-pointer items-start gap-2 rounded-sm px-2 py-1.5 hover:bg-hover {t.available ? '' : 'opacity-50'}">
            <input type="radio" class="mt-1" name="sshtype" value={`${t.alg}:${t.bits}`} bind:group={choice} disabled={busy || !t.available} />
            <span class="min-w-0 flex-1">
              <span class="block text-[12.5px] text-ink">{t.label}{#if t.alg === 'ed25519'}<span class="ml-1.5 text-accent">recommended</span>{/if}{#if t.hardware}<span class="ml-1.5 rounded-sm bg-raised px-1 text-[10.5px] text-ok">RSA accelerator</span>{/if}</span>
              <span class="hint block">{t.available ? tr(t.note) : 'Update the firmware for this type'}</span>
            </span>
          </label>
        {/each}
      </div>
    </div>
    <p class="hint">Made on your espvault and kept in its encrypted storage; the private key never leaves the board unless you export it (confirmed on the board).</p>
    {#if busy}<p class="hint text-accent">Making the key on the espvault… {seconds} s</p>{/if}
  {:else if type === 'ssh-import'}
    <div class="flex items-center gap-2">
      <button type="button" class="btn" onclick={pick} disabled={busy}><Icon name="upload" /> Choose key file</button>
      <span class="hint min-w-0 truncate">{source === 'file' ? (info?.name || 'File chosen') : 'id_ed25519, id_ecdsa, id_rsa or .pem'}</span>
    </div>
    <label class="field"><span>Or paste the private key</span>
      <textarea class="input !h-28 font-mono text-[11px]" bind:value={text} oninput={pasted} spellcheck="false" autocomplete="off" placeholder="-----BEGIN OPENSSH PRIVATE KEY-----" disabled={busy}></textarea>
    </label>
    {#if info}
      {#if info.error}<p class="note note-warn">{tr(info.error)}</p>
      {:else if info.needsPassphrase}<label class="field"><span>Passphrase of the key file</span><Password class="input" bind:value={passphrase} autocomplete="off" disabled={busy} /></label>
      {:else}<p class="hint {info.private ? 'text-ok' : 'text-warn'}">{info.algName} {info.private ? 'private key' : 'public key only: an SSH key needs its private key'}</p>{/if}
    {/if}
    <label class="field"><span>Name</span><input class="input" bind:value={name} maxlength="64" placeholder="Name on the espvault" disabled={busy} /></label>
    <p class="hint">After this the key works from the espvault, with the same public key servers already trust. Delete the file afterwards if you no longer need it.</p>
  {:else if type === 'ssh-server'}
    {#if added}
      <p class="note text-ok">{added.already ? `${added.server} knew this key already.` : `The key is on ${added.server} now.`}{added.works ? ' Signing in with it works.' : ''}</p>
      {#if added.note}<p class="note note-warn">{tr(added.note)}</p>{/if}
    {:else}
      <p class="hint">espcrypt signs in, puts the public key in ~/.ssh/authorized_keys and tries it.{key.makeSSH ? ' The key is used for SSH from then on.' : ''}</p>
      {#if servers.length}
        <label class="field"><span>Server</span>
          <select class="input" bind:value={server} disabled={busy} onchange={() => (probe = null)}>
            {#each servers as s (s.id)}<option value={s.id}>{s.name} · {s.user}@{serverAddress(s)}</option>{/each}
            <option value="">Another server…</option>
          </select>
        </label>
      {/if}
      {#if !server}
        <div class="grid grid-cols-[1fr_1fr_76px] gap-2">
          <label class="field"><span>Address</span><input class="input" bind:value={to.host} placeholder="nas.local" autocapitalize="off" spellcheck="false" autocomplete="off" disabled={busy || !!probe} /></label>
          <label class="field"><span>User name</span><input class="input" bind:value={to.user} placeholder="root" autocapitalize="off" spellcheck="false" autocomplete="off" disabled={busy || !!probe} /></label>
          <label class="field"><span>Port</span><input class="input" type="number" min="1" max="65535" bind:value={to.port} disabled={busy || !!probe} /></label>
        </div>
        <div class="field"><span>Sign in this once with</span>
          <div class="seg">
            <button type="button" aria-pressed={to.method === 'password'} onclick={() => (to.method = 'password')}>Password</button>
            <button type="button" aria-pressed={to.method === 'keyfile'} onclick={() => (to.method = 'keyfile')}>A key file</button>
            {#if boardKeys.length}<button type="button" aria-pressed={to.method === 'board'} onclick={() => (to.method = 'board')}>Another key here</button>{/if}
          </div>
        </div>
        {#if to.method === 'password'}
          <label class="field"><span>Password (never saved)</span><Password class="input" bind:value={to.password} autocomplete="off" disabled={busy} /></label>
        {:else if to.method === 'keyfile'}
          <div class="flex items-center gap-2"><button type="button" class="btn" onclick={chooseKeyFile} disabled={busy}><Icon name="key" /> Choose key file…</button><span class="hint min-w-0 flex-1 truncate">{to.keyPath || 'For example ~/.ssh/id_ed25519'}</span></div>
          <label class="field"><span>Passphrase of the key file, if it has one</span><Password class="input" bind:value={to.keyPassphrase} autocomplete="off" disabled={busy} /></label>
        {:else}
          <label class="field"><span>SSH key that this server already knows</span>
            <select class="input" bind:value={to.useKey} disabled={busy}><option value="">Choose…</option>{#each boardKeys as k (k.line)}<option value={k.line}>{k.label} · {k.type}</option>{/each}</select>
          </label>
        {/if}
        {#if probe}
          <div class="space-y-1 well p-3 text-sm">
            <p><b>Is this your server?</b> It shows this host key:</p>
            <p class="font-mono text-[12px] break-all select-all">{probe.fingerprint}</p>
            <button type="button" class="btn btn-quiet" onclick={() => (probe = null)} disabled={busy}>Change the address</button>
          </div>
        {/if}
      {/if}
      <p class="hint">For GitHub and the like: copy the public key and paste it there. <button type="button" class="underline" onclick={() => copy(key.line)}>Copy public key</button></p>
    {/if}
  {:else if type === 'git-sign'}
    {#if !git}<p class="hint">Looking…</p>
    {:else if !git.git}<p class="note note-warn">Git is not installed.</p>
    {:else}
      <p class="hint">Git signs every commit and tag with this key through the espvault's SSH agent (BOOT press or confirm when asked). GitHub and GitLab show them as Verified once you add the key there as a signing key.</p>
      {#if git.sign && git.format === 'ssh'}<p class="note {gitKeyIsThis ? 'text-ok' : ''}">{gitKeyIsThis ? 'Git signs with this key now.' : 'Git signs with another SSH key now; this replaces it.'}</p>{/if}
      <label class="field"><span>E-mail of your commits</span><input class="input" bind:value={email} placeholder="you@example.com" autocomplete="off" disabled={busy} /></label>
      <p class="hint">Sets in your global Git settings: gpg.format ssh, user.signingkey, commit.gpgsign and tag.gpgsign true, and an allowed signers file so <span class="font-mono">git log --show-signature</span> checks them.</p>
      {#if !git.envSet}
        <p class="note">Signing reaches the agent through SSH_AUTH_SOCK. {git.os === 'windows' ? 'Set it once for your account (new programs see it):' : 'Add this line to ~/.profile or ~/.zshrc:'}</p>
        <button type="button" class="btn btn-cmd" onclick={() => copy(git.envLine)}><Icon name="copy" />{git.envLine}</button>
        {#if git.os === 'windows'}<button type="button" class="btn" onclick={() => run(() => Go.SetAgentEnvironment(), 'SSH_AUTH_SOCK set; restart your terminal')}>Set it for me</button>{/if}
      {/if}
      <p class="hint">The app's SSH agent must be on (Device → SSH agent).</p>
      {#if git.sign}<button type="button" class="btn btn-quiet" onclick={gitStop}>Stop signing commits</button>{/if}
    {/if}
  {:else if type === 'ssh-cert'}
    {#if !cert}
      <p class="hint">“{key.label}” acts as certificate authority: servers that trust it let in every key it certified, with no authorized_keys per key, and the certificate runs out by itself.</p>
      <label class="field"><span>Public key to certify</span>
        <textarea class="input !h-20 font-mono text-[10.5px]" bind:value={pub} spellcheck="false" placeholder="ssh-ed25519 AAAA… (from someone's .pub file)" disabled={busy}></textarea>
      </label>
      <div class="flex gap-2">
        <label class="flex items-center gap-2 text-[12.5px] text-ink"><input type="radio" name="certkind" value={false} bind:group={host} /> User</label>
        <label class="flex items-center gap-2 text-[12.5px] text-ink"><input type="radio" name="certkind" value={true} bind:group={host} /> Host (server)</label>
      </div>
      <label class="field"><span>{host ? 'Host names' : 'User names on the servers'}</span><input class="input" bind:value={principals} placeholder={host ? 'nuc.local, nuc' : 'jeff, root'} spellcheck="false" disabled={busy} /></label>
      <div class="flex gap-2">
        <label class="field w-28"><span>Valid (days)</span><input class="input" type="number" min="1" max="3650" bind:value={days} disabled={busy} /></label>
        <label class="field flex-1"><span>Name in logs (optional)</span><input class="input" bind:value={keyId} placeholder="jeff-laptop" disabled={busy} /></label>
      </div>
    {:else}
      <p class="note text-ok">{cert.summary}</p>
      <textarea class="input !h-24 font-mono text-[10px]" readonly value={cert.certificate}></textarea>
      <div class="flex gap-2">
        <button type="button" class="btn flex-1" onclick={() => copy(cert.certificate)}><Icon name="copy" /> Copy</button>
        <button type="button" class="btn flex-1" onclick={() => run(() => Go.SaveSSHCertificate(cert.certificate), 'Saved')}><Icon name="download" /> Save -cert.pub</button>
      </div>
      <p class="hint whitespace-pre-wrap">{cert.trustServer}</p>
      <p class="hint whitespace-pre-wrap break-all">{cert.trustClient}</p>
      <button type="button" class="btn btn-quiet" onclick={() => (cert = null)}>Certify another key</button>
    {/if}
  {/if}
  {#snippet footer()}
    <button type="button" class="btn" onclick={close} disabled={busy}>{submit && !(type === 'ssh-cert' && cert) && !added ? 'Cancel' : 'Close'}</button>
    {#if type === 'ssh'}<button type="submit" class="btn btn-primary" disabled={busy || !name.trim() || !picked?.available}>{#if busy}<Spinner class="h-3.5 w-3.5" />{/if}Generate</button>
    {:else if type === 'ssh-import'}<button type="submit" class="btn btn-primary" disabled={busy || !name.trim() || !info || !!info.error}>{#if busy}<Spinner class="h-3.5 w-3.5" />{/if}Store</button>
    {:else if type === 'ssh-server' && !added}<button type="submit" class="btn btn-primary" disabled={busy || !ready}>{#if busy}<Spinner class="h-3.5 w-3.5" />{/if}{server ? 'Add key' : probe ? 'Trust it and add key' : 'Connect'}</button>
    {:else if type === 'git-sign' && git?.git}<button type="submit" class="btn btn-primary" disabled={busy || !email.trim()}>{#if busy}<Spinner class="h-3.5 w-3.5" />{/if}Sign commits with this key</button>
    {:else if type === 'ssh-cert' && !cert}<button type="submit" class="btn btn-primary" disabled={busy || !pub.trim() || !principals.trim()}>{#if busy}<Spinner class="h-3.5 w-3.5" />Press BOOT…{:else}Sign certificate{/if}</button>{/if}
  {/snippet}
</Sheet>
