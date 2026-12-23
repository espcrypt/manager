// Types text as the keys of a US keyboard: a machine has no clipboard that
// works in every system and at every login screen.
const keys = {}
const add = (chars, codes) => [...chars].forEach((c, i) => (keys[c] = [codes[i], false]))
const shifted = (chars, plain) => [...chars].forEach((c, i) => (keys[c] = [keys[plain[i]][0], true]))
const letters = 'abcdefghijklmnopqrstuvwxyz'
add(letters, [...letters.toUpperCase()].map((c) => 'Key' + c))
add('0123456789', [...'0123456789'].map((c) => 'Digit' + c))
add("-=[]\\;'`,./ \n\t", ['Minus', 'Equal', 'BracketLeft', 'BracketRight', 'Backslash', 'Semicolon', 'Quote', 'Backquote', 'Comma', 'Period', 'Slash', 'Space', 'Enter', 'Tab'])
shifted(letters.toUpperCase(), letters)
shifted(')!@#$%^&*(_+{}|:"~<>?', "0123456789-=[]\\;'`,./")

const keysym = (c) => (c === '\n' ? 0xff0d : c === '\t' ? 0xff09 : c.charCodeAt(0))

export async function typeText(rfb, text) {
  const chars = [...text.replace(/\r\n?/g, '\n')]
  const missing = chars.filter((c) => !keys[c]).length
  if (missing) return missing
  for (const c of chars) {
    const [code, shift] = keys[c]
    if (shift) rfb.sendKey(0xffe1, 'ShiftLeft', true)
    rfb.sendKey(keysym(c), code)
    if (shift) rfb.sendKey(0xffe1, 'ShiftLeft', false)
    await new Promise((done) => setTimeout(done, 12))
  }
  return 0
}
