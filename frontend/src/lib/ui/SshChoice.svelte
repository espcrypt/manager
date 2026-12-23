<script>
  let { value = $bindable('key'), disabled = false, account = 'the account' } = $props()
  const choices = [
    ['key', 'Key', 'espcrypt makes an SSH key on your espvault, only for this machine. Nothing to type, and nobody gets in without your espvault. Safest.'],
    ['password', 'Password', 'You sign in with the password of your account in the machine.'],
    ['open', 'No password', ''],
    ['off', 'Off', 'No SSH. You can still turn it on later, in the menu of the machine.'],
  ]
</script>

<div class="field"><span>Signing in with SSH</span>
  <div class="seg">{#each choices as [id, label] (id)}<button type="button" {disabled} aria-pressed={value === id} onclick={() => (value = id)}>{label}</button>{/each}</div>
  {#if value === 'open'}<p class="note note-warn mt-1.5">Every program on this computer can sign in to the machine. {account} gets no password at all, so the login screen of the machine does not ask for one either. Other computers cannot sign in this way.</p>
  {:else}<p class="hint mt-1.5">{choices.find((x) => x[0] === value)?.[2]}</p>{/if}
</div>
