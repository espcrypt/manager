<script>
  import { onMount } from 'svelte'
  import { EventsOn, OnFileDrop, OnFileDropOff } from '../../wailsjs/runtime/runtime.js'
  import { app, Go, run, ask, toast, fmtBytes, fmtAgo, folderOf, go } from '../lib/store.svelte.js'
  import { send, loadCodes, checkCode, encrypt, addPaths, another, openText, makeCode } from '../lib/send.svelte.js'
  import { isSealed, nameOf, openSealed, openSealedFile, web } from '../lib/files.js'
  import Icon from '../lib/ui/Icon.svelte'
  import Menu from '../lib/ui/Menu.svelte'
  import Spinner from '../lib/ui/Spinner.svelte'
  import PageHead from '../lib/ui/PageHead.svelte'
  import Disclosure from '../lib/ui/Disclosure.svelte'
  import { tr } from '../lib/i18n.js'

  let name = $state('')
  let making = $state(false)
  let saving = $state(false)
  let how = $state(false)
  let old = $derived(app.status.connected && app.status.firmwareVersion && !app.status.send)
  let ready = $derived(!!send.to && !send.to.own && (send.kind === 'text' ? !!send.text.trim() : send.paths.length > 0))

  onMount(() => { loadCodes(); return EventsOn('receive:changed', loadCodes) })
  onMount(() => {
    if (web) return
    OnFileDrop((x, y, paths) => {
      const plain = paths.filter((p) => !isSealed(p))
      if (send.way === 'send') { send.kind = 'files'; addPaths(paths) }
      else if (plain.length) { send.way = 'send'; send.kind = 'files'; addPaths(plain) }
      else if (paths.length) openSealed(paths[0])
    }, true)
    return OnFileDropOff
  })

  async function copy(text, said) {
    if (await run(() => Go.CopyText(text))) toast(said)
  }
  async function add(folder) {
    const list = await run(() => Go.PickFilesToSeal(folder))
    if (Array.isArray(list)) addPaths(list)
  }
  async function codeFile() {
    const code = await run(() => Go.OpenReceiveCode())
    if (typeof code !== 'string' || !code) return
    send.code = code
    checkCode()
  }
  async function make() {
    if (making || !name.trim()) return
    making = true
    try { if (await makeCode(name)) name = '' } finally { making = false }
  }
  async function forget(c) {
    if (!(await ask({ title: `Remove the code of ${c.name}?`, confirmText: 'Remove', message: 'What was sent with it can still be opened. The app only forgets who the code was for.' }))) return
    if (send.made?.id === c.id) send.made = null
    await run(() => Go.ForgetReceiveCode(c.id))
  }
  async function save(elsewhere) {
    const got = send.got
    let dir = got.saveIn
    if (elsewhere) {
      dir = await run(() => Go.PickSaveFolder(got.saveIn))
      if (typeof dir !== 'string') return
    }
    saving = true
    try {
      const out = await run(() => Go.SaveReceived(got.path, dir))
      if (typeof out === 'string') send.saved = out
    } finally { saving = false }
  }
</script>

{#snippet step(n, title, done)}
  <h2 class="flex items-center gap-2.5 text-[14px] font-semibold text-ink">
    <span class="grid h-6 w-6 shrink-0 place-items-center rounded-full text-[12px] {done ? 'bg-ok/15 text-ok' : 'bg-accent/12 text-accent'}">{#if done}<Icon name="check" class="h-3.5 w-3.5" />{:else}{n}{/if}</span>{title}
  </h2>
{/snippet}

{#snippet number(check)}
  <p class="flex flex-wrap items-baseline gap-x-2.5"><span class="text-[12.5px] text-mute">Check number</span><span class="secret select-text">{check}</span></p>
{/snippet}

<PageHead title={send.way === 'send' ? 'Send something' : send.way === 'receive' ? 'Receive something' : 'Send'} sub="Files and messages that only the other person can open">
  {#if send.way}<button type="button" class="btn" onclick={() => { send.way = ''; send.got = null }}><Icon name="back" /> Back</button>{/if}
</PageHead>

<div class="page min-h-0 flex-1 space-y-4 overflow-y-auto px-6 pb-8" style="--wails-drop-target:drop">
  {#if !send.way}
    <div class="grid gap-3 sm:grid-cols-2">
      <button type="button" class="card card-press p-5 text-left" onclick={() => (send.way = 'send')}>
        <span class="mark mark-lg"><Icon name="upload" class="h-5 w-5" /></span>
        <span class="mt-3.5 block text-[15px] font-semibold text-ink">Send something</span>
        <span class="mt-1 block text-[13px] leading-relaxed text-mute">Encrypt files or a message for somebody who has an espvault too.</span>
      </button>
      <button type="button" class="card card-press p-5 text-left" onclick={() => (send.way = 'receive')}>
        <span class="mark mark-lg"><Icon name="download" class="h-5 w-5" /></span>
        <span class="mt-3.5 block text-[15px] font-semibold text-ink">Receive something</span>
        <span class="mt-1 block text-[13px] leading-relaxed text-mute">Make a receive code for somebody, or open what you got.</span>
      </button>
    </div>
    <div>
      <Disclosure label="How does it work?" bind:open={how} />
      {#if how}
        <div class="card space-y-2 p-4 text-[13px] leading-relaxed">
          <p>Think of an open padlock. Whoever wants to receive something gives the other an open padlock: the receive code. Everybody can close it, but only the espvault that made it has the key.</p>
          <ol class="ml-4 list-decimal space-y-1">
            <li>The receiver makes a receive code and sends it, by chat or mail.</li>
            <li>The sender pastes that code and chooses what to send.</li>
            <li>The sender sends the encrypted file or message, in any way. The receiver opens it with the espvault.</li>
          </ol>
          <p class="hint">Every receive code is new and is only made when you ask for one. The key that opens things never leaves the espvault. After encrypting, not even the sender can open the file. Two kinds of keys are used together, one of which a quantum computer cannot break either (X25519 and ML-KEM-1024, with AES-256).</p>
        </div>
      {/if}
    </div>
  {:else if send.way === 'send'}
    <section class="card space-y-3 p-4">
      {@render step(1, 'Paste the receive code of the other person', send.to && !send.to.own)}
      {#if send.to && !send.to.own}
        <div class="flex items-center gap-3">
          <div class="min-w-0 flex-1">{@render number(send.to.check)}
            <p class="hint">Want to be sure that nobody swapped the code? Call the other person: they must see the same number.</p></div>
          <button type="button" class="btn" disabled={send.busy} onclick={another}>Other code</button>
        </div>
      {:else}
        <textarea class="input h-20 resize-none font-mono text-[12px]" placeholder="ESPCODE-…" aria-label="Receive code" spellcheck="false" bind:value={send.code} oninput={checkCode}></textarea>
        {#if send.to?.own}<p class="note note-warn">This is a receive code you made yourself. You need the code of the person you want to send something to.</p>
        {:else if send.wrong}<p class="note note-warn">{tr(send.wrong)}</p>{/if}
        <div class="flex flex-wrap items-center gap-2.5">
          <button type="button" class="btn" onclick={() => copy('I want to send you something with espcrypt. Open espcrypt, choose Send, then Receive, make a receive code and send it to me.', 'Copied. Paste it in a chat or mail')}><Icon name="copy" /> Copy a message that asks for it</button>
          <button type="button" class="btn" onclick={codeFile}><Icon name="folder" /> Open code from a file</button>
          <span class="hint">No code yet? Send the message to the other person first.</span>
        </div>
      {/if}
    </section>

    <section class="card space-y-3 p-4 {send.to && !send.to.own ? '' : 'opacity-50'}">
      <div class="flex flex-wrap items-center gap-2">
        <div class="min-w-0 flex-1">{@render step(2, 'What do you want to send?', !!(send.message || send.done?.length))}</div>
        <div class="seg" role="group" aria-label="What to send">
          {#each [['files', 'Files'], ['text', 'Message']] as [id, label]}<button type="button" aria-pressed={send.kind === id} disabled={send.busy} onclick={() => (send.kind = id)}>{label}</button>{/each}
        </div>
      </div>
      {#if send.kind === 'text'}
        <textarea class="input h-32" placeholder="Type your message" aria-label="Message" bind:value={send.text} disabled={send.busy}></textarea>
      {:else}
        {#if send.paths.length}
          <div class="-mx-4 max-h-64 divide-y divide-line overflow-y-auto border-y border-line">
            {#each send.paths as p (p)}
              <div class="item !px-4">
                <span class="mark mark-dim"><Icon name="file" class="h-4 w-4" /></span>
                <span class="min-w-0 flex-1"><span class="title block">{nameOf(p)}</span><span class="sub block" title={p}>{folderOf(p)}</span></span>
                {#if !send.busy}<button type="button" class="btn btn-icon" title="Leave out" onclick={() => (send.paths = send.paths.filter((x) => x !== p))}><Icon name="x" /></button>{/if}
              </div>
            {/each}
          </div>
        {/if}
        <div class="flex flex-wrap items-center gap-2">
          <button type="button" class="btn" disabled={send.busy} onclick={() => add(false)}><Icon name="file" /> {send.paths.length ? 'More files' : 'Choose files'}</button>
          <button type="button" class="btn" disabled={send.busy} onclick={() => add(true)}><Icon name="folder" /> {send.paths.length ? 'Another folder' : 'Choose a folder'}</button>
          {#if !send.paths.length && !web}<span class="hint ml-1">or drop them here</span>{/if}
        </div>
      {/if}
      <div class="flex items-center gap-2.5">
        <button type="button" class="btn btn-primary" disabled={!ready || send.busy} onclick={encrypt}>{#if send.busy}<Spinner class="h-3.5 w-3.5" />{:else}<Icon name="lock" />{/if} {send.busy ? 'Encrypting…' : 'Encrypt'}</button>
        {#if send.busy && send.kind === 'files'}<button type="button" class="btn" onclick={() => Go.StopFiles()}>Stop</button>
        {:else if !send.to}<span class="hint">Paste the receive code first.</span>{/if}
      </div>
    </section>

    {#if send.message || send.done?.length}
      <section class="card space-y-3 p-4">
        {@render step(3, 'Now send it to the other person', false)}
        {#if send.message}
          <textarea class="input h-24 resize-none font-mono text-[12px]" readonly aria-label="Encrypted message" value={send.message}></textarea>
          <button type="button" class="btn btn-primary" onclick={() => copy(send.message, 'Copied. Paste it in a chat or mail')}><Icon name="copy" /> Copy the encrypted message</button>
        {/if}
        {#if send.done?.length}
          <div class="-mx-4 divide-y divide-line border-y border-line">
            {#each send.done as d (d.out)}
              <div class="item !px-4">
                <span class="mark"><Icon name="lock" class="h-4 w-4" /></span>
                <span class="min-w-0 flex-1"><span class="title block">{nameOf(d.out)}</span><span class="sub block" title={d.out}>{folderOf(d.out)}</span></span>
                {#if !web}<button type="button" class="btn" onclick={() => run(() => Go.RevealPath(d.out))}><Icon name="folder" /> Show in folder</button>{/if}
              </div>
            {/each}
          </div>
        {/if}
        <p class="hint">Use mail, chat, a USB stick, anything. Nobody else can open it, and you cannot either. Your originals stay as they are.</p>
      </section>
    {/if}
  {:else}
    {#if send.got}
      {@const got = send.got}
      <section class="card space-y-3 p-4">
        <div class="flex items-center gap-3">
          <span class="mark"><Icon name={got.text ? 'edit' : got.folder ? 'folder' : 'file'} class="h-4 w-4" /></span>
          <span class="min-w-0 flex-1">
            <span class="title block">{got.text ? 'Message' : got.name}</span>
            <span class="sub block">{got.known ? `Sent with the code you gave to ${got.from}` : 'Sent to your espvault, with a code that is not on your list'}{got.text ? '' : ` · ${fmtBytes(got.size)}`}</span>
          </span>
          <button type="button" class="btn btn-icon" title="Close" onclick={() => (send.got = null)}><Icon name="x" /></button>
        </div>
        {#if got.text}
          <p class="well max-h-80 overflow-y-auto p-3 text-[13.5px] break-words whitespace-pre-wrap text-ink select-text">{got.text}</p>
          <button type="button" class="btn" onclick={() => copy(got.text, 'Copied')}><Icon name="copy" /> Copy</button>
        {:else if send.saved}
          <div class="flex flex-wrap items-center gap-2.5">
            {#if !web}<button type="button" class="btn btn-primary" onclick={() => run(() => Go.RevealPath(send.saved))}><Icon name="folder" /> Show in folder</button>{/if}
            <span class="hint min-w-0 flex-1 truncate" title={send.saved}>Saved as {send.saved}</span>
          </div>
        {:else}
          <div class="flex flex-wrap items-center gap-2">
            <button type="button" class="btn btn-primary" disabled={saving} onclick={() => save(false)}>{#if saving}<Spinner class="h-3.5 w-3.5" />{:else}<Icon name="download" />{/if} Save in {nameOf(got.saveIn)}</button>
            {#if saving}<button type="button" class="btn" onclick={() => Go.StopFiles()}>Stop</button>
            {:else}<button type="button" class="btn" onclick={() => save(true)}><Icon name="folder" /> Another folder</button>{/if}
          </div>
        {/if}
        <p class="hint">Anybody who has the code can send you something with it. Do not open what you did not expect.</p>
      </section>
    {/if}

    {#if old}
      <div class="note note-warn flex items-center gap-2"><span class="min-w-0 flex-1">The firmware on your espvault cannot receive files yet. Update it first.</span><button type="button" class="btn h-7" onclick={() => go('esp32')}>Firmware</button></div>
    {/if}

    <section class="card space-y-3 p-4">
      {@render step(1, 'Give the other person a receive code', !!send.made)}
      {#if send.made}
        <textarea class="input h-20 resize-none font-mono text-[12px]" readonly aria-label="Receive code" value={send.made.code}></textarea>
        <div class="flex flex-wrap items-center gap-2">
          <button type="button" class="btn btn-primary" onclick={() => copy(`Send me files and messages safely with espcrypt: choose Send, then “Send something”, and paste this code: ${send.made.code}`, 'Copied. Paste it in a chat or mail')}><Icon name="copy" /> Copy for {send.made.name}</button>
          <button type="button" class="btn" title="For a chat that does not take such a long text" onclick={() => run(() => Go.SaveReceiveCode(send.made.id), 'Saved')}><Icon name="file" /> Save as file</button>
          <button type="button" class="btn" onclick={() => (send.made = null)}>Code for somebody else</button>
        </div>
        {@render number(send.made.check)}
        <p class="hint">This code can only lock things, not open them, so mail or chat is fine. The other person sees the same check number; compare it by phone when it matters.</p>
      {:else}
        <form class="flex flex-wrap items-end gap-2" onsubmit={(e) => { e.preventDefault(); make() }}>
          <label class="field min-w-48 flex-1"><span>Who will send you something?</span><input class="input" bind:value={name} maxlength="60" placeholder="e.g. Anna" disabled={making} /></label>
          <button type="submit" class="btn btn-primary" disabled={making || !name.trim() || !app.status.connected || old}>{#if making}<Spinner class="h-3.5 w-3.5" />{:else}<Icon name="plus" />{/if} Make receive code</button>
        </form>
        <p class="hint">{app.status.connected ? 'The name stays on this computer.' : 'Connect your espvault first.'}</p>
      {/if}
    </section>

    <section class="card space-y-3 p-4">
      {@render step(2, 'Open what you got', false)}
      <div class="flex flex-wrap items-center gap-2">
        <button type="button" class="btn" disabled={!app.status.connected} onclick={openSealedFile}><Icon name="folder" /> Open file</button>
        {#if !web}<span class="hint ml-1">an .ef32 file, or drop it here</span>{/if}
      </div>
      <textarea class="input h-20 resize-none font-mono text-[12px]" placeholder="Or paste a message: ESPTEXT-…" aria-label="Encrypted message" spellcheck="false" bind:value={send.pasted}></textarea>
      {#if send.pasted.trim()}<button type="button" class="btn btn-primary" disabled={send.busy || !app.status.connected} onclick={() => openText(send.pasted)}>{#if send.busy}<Spinner class="h-3.5 w-3.5" />{:else}<Icon name="unlock" />{/if} Open message</button>{/if}
    </section>

    {#if send.codes?.length}
      <section>
        <h2 class="pb-1.5 text-[11.5px] font-semibold text-mute">Your receive codes</h2>
        <div class="card divide-y divide-line">
          {#each send.codes as c (c.id)}
            <div class="item">
              <span class="mark mark-dim"><Icon name="download" class="h-4 w-4" /></span>
              <span class="min-w-0 flex-1"><span class="title block">{c.name}</span><span class="sub block">{c.used ? `Last used ${fmtAgo(c.used)}` : `Made ${fmtAgo(c.made)}, not used yet`}</span></span>
              <button type="button" class="btn" onclick={() => (send.made = c)}>Show</button>
              <Menu items={[{ icon: 'copy', label: 'Copy code', run: () => copy(c.code, 'Copied') }, { icon: 'x', label: 'Remove from list', run: () => forget(c) }]} />
            </div>
          {/each}
        </div>
      </section>
    {/if}
  {/if}
</div>
