// Native dialog supplies focus containment, keyboard navigation and background inertness.
export function createModal(dialog, onClose = () => {}) {
  let opener = null, busy = false
  function close(force = false, restore = true) {
    if (busy && !force) return false
    if (!dialog.open) return true
    dialog.close()
    dialog.replaceChildren()
    const previous = opener
    opener = null
    busy = false
    dialog.removeAttribute('aria-busy')
    onClose()
    if (restore && previous?.isConnected) previous.focus()
    return true
  }
  function cancel(event) { event.preventDefault(); close() }
  dialog.addEventListener('cancel', cancel)
  return {
    open(html, trigger = document.activeElement) {
      if (dialog.open || busy) return false
      opener = trigger
      dialog.innerHTML = html
      dialog.showModal()
      dialog.querySelector('[data-modal-focus]')?.focus()
      return true
    },
    close,
    setBusy(value) {
      busy = value
      dialog.querySelectorAll('button, input, select, textarea').forEach(control => {
        if (value && !control.disabled) { control.dataset.modalBusy = '1'; control.disabled = true }
        if (!value && control.dataset.modalBusy === '1') { delete control.dataset.modalBusy; control.disabled = false }
      })
      dialog.setAttribute('aria-busy', String(value))
    },
    destroy() { close(true,false); dialog.removeEventListener('cancel',cancel) },
  }
}
