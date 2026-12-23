<script>
  // A text field with a dropdown of earlier values: pick one or type a new one.
  import Icon from './Icon.svelte'
  let { value = $bindable(''), options = [], label, placeholder = '', maxlength = 64 } = $props()
  let open = $state(false)
  let typed = $state(false)
  let at = $state(-1)
  let box
  let list = $derived.by(() => {
    const q = value.trim().toLowerCase()
    return typed && q ? options.filter((o) => o.toLowerCase().includes(q)) : options
  })
  function show() { typed = false; at = -1; open = true }
  function pick(option) { value = option; open = false; box.focus() }
  function key(e) {
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      if (!list.length) return
      e.preventDefault()
      if (!open) return show()
      at = (at + (e.key === 'ArrowDown' ? 1 : at < 0 ? 0 : -1) + list.length) % list.length
    } else if (e.key === 'Enter' && open && list[at]) { e.preventDefault(); pick(list[at]) }
    else if (e.key === 'Escape' && open && list.length) { e.preventDefault(); e.stopPropagation(); open = false }
  }
</script>

<div class="relative" onfocusout={(e) => { if (!e.currentTarget.contains(e.relatedTarget)) open = false }}>
  <input bind:this={box} class="input {options.length ? '!pr-9' : ''}" bind:value {maxlength} {placeholder} autocomplete="off" role="combobox" aria-label={label} aria-expanded={open && !!list.length} aria-controls="combo-list"
    onclick={show} oninput={() => { typed = true; at = -1; open = true }} onkeydown={key} />
  {#if options.length}
    <button type="button" class="absolute inset-y-0 right-0 grid w-9 place-items-center text-mute hover:text-ink" tabindex="-1" aria-label="Show {label.toLowerCase()}s" onclick={() => { if (open) open = false; else { show(); box.focus() } }}><Icon name="chevron" class="h-3.5 w-3.5 transition-transform {open ? '-rotate-90' : 'rotate-90'}" /></button>
  {/if}
  {#if open && list.length}
    <div id="combo-list" role="listbox" class="absolute inset-x-0 top-full z-10 mt-1 max-h-[118px] overflow-y-auto rounded-[10px] border border-edge bg-surface p-1 shadow-xl shadow-black/60">
      {#each list as option, i (option)}
        <button type="button" role="option" tabindex="-1" aria-selected={option === value} class="flex w-full items-center gap-2 rounded-[7px] px-2.5 py-1.5 text-left text-[13px] text-ink hover:bg-[#ffffff12] {i === at ? 'bg-[#ffffff12]' : ''}" onclick={() => pick(option)}>
          <span class="min-w-0 flex-1 truncate">{option}</span>{#if option === value}<Icon name="check" class="h-3.5 w-3.5 text-accent" />{/if}
        </button>
      {/each}
    </div>
  {/if}
</div>
