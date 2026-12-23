<script>
  // A password field with an eye to show or hide what is typed.
  import Icon from './Icon.svelte'
  let { value = $bindable(''), class: extra = 'input', disabled = false, show = $bindable(false), ...rest } = $props()
  let box
  $effect(() => { if (!value) show = false })
  function toggle() {
    const at = box.selectionStart
    show = !show
    requestAnimationFrame(() => { box.focus(); try { box.setSelectionRange(at, at) } catch {} })
  }
</script>

<div class="relative w-full min-w-0">
  <input bind:this={box} class="{extra} {extra.includes('text-center') ? '!px-10' : '!pr-10'}" type={show ? 'text' : 'password'} bind:value {disabled} spellcheck="false" {...rest} />
  <button type="button" class="absolute inset-y-0 right-0 grid w-10 place-items-center text-mute transition-colors hover:text-ink disabled:opacity-40" {disabled} tabindex="-1" aria-label={show ? 'Hide' : 'Show'} title={show ? 'Hide' : 'Show'} aria-pressed={show} onclick={(e) => { e.preventDefault(); toggle() }}><Icon name={show ? 'eyeoff' : 'eye'} class="h-4 w-4" /></button>
</div>
