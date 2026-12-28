// Reusable non-blocking status notification; callers own presentation and live-region markup.
export function createToast(element, errorClass) {
  let timer
  function clear() {
    clearTimeout(timer)
    element.hidden = true
    element.textContent = ''
    element.classList.remove(errorClass)
  }
  return {
    show(message, error = false) {
      clearTimeout(timer)
      element.classList.toggle(errorClass,error)
      element.hidden = false
      element.textContent = message
      timer = setTimeout(clear,error ? 8000 : 3500)
    },
    clear,
  }
}
