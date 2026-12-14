<script>
  import { onMount } from 'svelte'
  import { app, Go, run, refreshStatus, copyVia } from '../../lib/store.svelte.js'
  import Screen from '../../lib/ui/Screen.svelte'
  import Toggle from '../../lib/ui/Toggle.svelte'
  import Icon from '../../lib/ui/Icon.svelte'

  import { remember, remembered } from '../../lib/resource.svelte.js'
  let { back } = $props()
  let settings = $state(remembered('settings') ?? {})
  let busy = $state(false)
  let ag = $derived(app.status.agent ?? {})
  let ready = $derived(ag.running && ag.configInstalled)
  onMount(async () => { settings = remember('settings', await Go.GetSettings()) })

  async function save() { await Go.SaveSettings($state.snapshot(settings)) }
  async function set(key, value) {
    settings[key] = value
    await run(save)
  }
  async function toggle(on) {
    busy = true
    await run(async () => {
      if (on) {
        await Go.StartAgent()
        if (!ag.configInstalled) await Go.SetSSHConfig(true)
      } else {
        await Go.StopAgent()
        await Go.SetSSHConfig(false)
      }
      settings.agentAutostart = on
      await save()
      await refreshStatus()
    }, on ? 'SSH now uses your espvault' : 'SSH agent is off')
    busy = false
  }
  const commands = $derived([
    ['Use it in one terminal', `export SSH_AUTH_SOCK="${ag.socket ?? ''}"`],
    ['Sign git commits', 'git config --global gpg.format ssh\ngit config --global user.signingkey "key::<public key>"\ngit config --global commit.gpgsign true'],
  ])
</script>

<Screen title="SSH agent" {back} {busy}>
  <div class="group mt-3">
    <Toggle label="Sign in with the espvault" hint={ready ? 'ssh, git and VS Code use it' : ag.running ? 'Running, but ssh does not use it yet' : 'Off'} checked={ready} disabled={busy} onchange={toggle} />
    <Toggle label="Ask before every sign-in" checked={!!settings.confirmSign} onchange={(v) => set('confirmSign', v)} />
    <Toggle label="Start with espcrypt" checked={!!settings.agentAutostart} onchange={(v) => set('agentAutostart', v)} />
  </div>
  {#each commands as [title, command]}
    <div class="flex items-center pr-3"><h2 class="head flex-1">{title}</h2><button type="button" class="btn mt-2 h-8" onclick={() => copyVia(() => Go.CopyText(command), 'Copied')}><Icon name="copy" /> Copy</button></div>
    <p class="selectable mx-3 rounded-sm bg-surface p-3 text-[11.5px] break-all whitespace-pre-wrap">{command}</p>
  {/each}
</Screen>
