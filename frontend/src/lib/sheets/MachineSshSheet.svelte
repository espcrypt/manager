<script>
  import { onMount } from 'svelte'
  import { EventsOn } from '../../../wailsjs/runtime/runtime.js'
  import { app, Go, run, withVaultPIN, toast } from '../store.svelte.js'
  import Sheet from '../ui/Sheet.svelte'
  import Spinner from '../ui/Spinner.svelte'
  import Icon from '../ui/Icon.svelte'
  import SshChoice from '../ui/SshChoice.svelte'
  import Password from '../ui/Password.svelte'

  const { machine: m, done } = app.sheet
  let mode = $state(m.ssh || 'key')
  let user = $state(m.user ?? '')
  let password = $state('')
  let busy = $state(false)
  let command = $state('')
  let line = $state('')
  let running = $state(m.running)
  const copy = (text) => run(() => Go.CopyText(text), 'Copied')

  onMount(() => {
    const off = EventsOn('machine:ssh', (e) => { if (e.id === m.id) command = e.command })
    return () => { off(); if (busy) Go.StopMachineSSH() }
  })
  function close() { app.sheet = null }

  async function save() {
    if (busy || line) return
    busy = true
    command = ''
    try {
      if (!running) {
        const ok = await withVaultPIN(() => (m.server ? Go.StartServerMachine(m.server, m.id, false) : Go.StartMachine(m.id)).then(() => true), null, `Unlock your espvault to start ${m.name}.`)
        if (!ok) return
        running = true
        done?.()
        // Give the system in the machine time to start.
        await new Promise((r) => setTimeout(r, 25000))
      }
      const got = await withVaultPIN(() => Go.SetupMachineSSH(m.server ?? '', m.id, { mode, user, password: mode === 'password' ? password : '', key: '' }).then((x) => x || 'off'), null, 'Unlock your espvault to set up SSH.')
      if (!got) return
      done?.()
      if (got === 'off') { toast(`SSH is off in ${m.name}`); busy = false; close() } else line = got
    } catch { /* shown already */ } finally { busy = false; command = '' }
  }
</script>

<Sheet title="SSH in {m.name}" onclose={close} onsubmit={save}>
  {#if line}
    <p>SSH works: espcrypt just signed in to check it. Use this in a terminal on this computer:</p>
    <div class="well flex items-center gap-2 p-2.5"><code class="min-w-0 flex-1 font-mono text-[12px] break-all select-text">{line}</code><button type="button" class="btn h-7" onclick={() => copy(line)}><Icon name="copy" /> Copy</button></div>
    {#if mode === 'key'}<p class="hint">Keep espcrypt open and your espvault unlocked: that is where the key is.</p>{/if}
  {:else}
    <SshChoice bind:value={mode} disabled={busy} account={user || 'Your account'} />
    {#if mode !== 'off'}
      <label class="field"><span>User name in the machine</span><input class="input" bind:value={user} autocapitalize="off" spellcheck="false" placeholder="found automatically" disabled={busy} /></label>
    {/if}
    {#if mode === 'password'}
      <label class="field"><span>New password (empty keeps the one it has)</span><Password class="input" autocomplete="new-password" bind:value={password} disabled={busy} /></label>
    {/if}
    {#if command}
      <div class="space-y-2 well p-3">
        <p class="font-semibold">One step in the machine</p>
        <p class="hint">espcrypt cannot get into this system by itself. Open a terminal in the machine, run this line there and type your password when it asks. This page goes on by itself.</p>
        <code class="block font-mono text-[12px] break-all select-text">{command}</code>
        <div class="flex gap-2"><button type="button" class="btn h-7" onclick={() => copy(command)}><Icon name="copy" /> Copy</button>{#if m.screen || !m.running}<button type="button" class="btn h-7" onclick={() => run(() => Go.OpenMachineScreen(m.id))}><Icon name="vm" /> Open its screen</button>{/if}</div>
        <p class="hint">In the screen of the machine, “Type clipboard” types the copied line for you.</p>
      </div>
    {/if}
    {#if busy}<p class="flex items-center gap-2 text-[12px]" role="status"><Spinner class="h-3 w-3" />{command ? 'Waiting for the machine…' : running ? 'Setting up SSH in the machine… This can take a minute.' : 'Starting the machine…'}</p>
    {:else if !running}<p class="hint">The machine is started first.</p>{/if}
  {/if}
  {#snippet footer()}
    {#if line}<button type="button" class="btn btn-primary" onclick={close}>Done</button>
    {:else}<button type="button" class="btn" onclick={close}>Cancel</button>
      <button type="submit" class="btn btn-primary" disabled={busy}>{mode === 'off' ? 'Turn SSH off' : 'Set up SSH'}</button>{/if}
  {/snippet}
</Sheet>
