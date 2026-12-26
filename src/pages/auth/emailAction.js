import { applyActionCode, checkActionCode, confirmPasswordReset, verifyPasswordResetCode } from 'firebase/auth'
import { auth, firebaseConfig } from '../../firebase.js'
import { parseEmailAction } from '../../app/emailActionConfig.js'
import { escapeHtml } from '../../utils/escapeHtml.js'

export async function mountEmailAction(root) {
  const action = parseEmailAction(window.location.search, firebaseConfig.apiKey)
  // Keep the bearer code only in memory; never persist or forward it.
  window.history.replaceState(null, '', window.location.pathname)
  document.title = 'Seguridad | KYLE'
  const screen = (title, description, content = '', symbol = 'fa-shield-halved') => {
    root.innerHTML = `<div class="email-action-layout"><header class="topbar"><a class="wordmark" href="/">KYLE<span>®</span></a></header><main class="email-action-main"><section class="auth-card email-action-card" aria-labelledby="email-action-title"><div class="verify-symbol"><i class="fa-solid ${symbol}" aria-hidden="true"></i></div><p class="eyebrow">SEGURIDAD KYLE</p><h2 id="email-action-title" tabindex="-1">${title}</h2><p class="sub">${description}</p>${content}</section></main><footer class="email-action-footer">KYLE · Acceso seguro</footer></div>`
    root.querySelector('h2').focus()
  }
  const login = '<a class="primary full email-action-link" href="/login">Iniciar sesión</a>'
  const recover = '<a class="primary full email-action-link" href="/recuperar">Solicitar otro enlace</a><p class="switch"><a href="/login">Volver al acceso</a></p>'
  const invalid = () => screen('Enlace no válido.', 'El enlace puede haber vencido, haber sido utilizado o no corresponder a este entorno. Solicita uno nuevo desde KYLE.', action?.mode === 'resetPassword' ? recover : login, 'fa-link-slash')
  const failure = (error) => {
    if (['auth/invalid-action-code', 'auth/expired-action-code', 'auth/user-disabled', 'auth/user-not-found'].includes(error?.code)) invalid()
    else screen('No pudimos completar la acción.', 'Comprueba tu conexión y solicita un enlace nuevo si es necesario. No se ha confirmado el resultado de esta operación.', action?.mode === 'resetPassword' ? recover : login, 'fa-circle-exclamation')
  }
  if (!action) { invalid(); return }
  screen('Validando tu enlace.', 'Estamos comprobando que la solicitud sea válida.', '<p role="status" class="email-action-status">Un momento…</p>')
  try {
    if (action.mode === 'resetPassword') {
      const email = await verifyPasswordResetCode(auth, action.code)
      screen('Nueva contraseña.', 'Establece una nueva contraseña para recuperar el acceso a tu cuenta KYLE.', `<p class="verify-address">${escapeHtml(email)}</p><form id="email-reset-form"><label class="field"><span>Nueva contraseña</span><input name="password" type="password" autocomplete="new-password" minlength="6" required></label><label class="field"><span>Confirmar contraseña</span><input name="confirm" type="password" autocomplete="new-password" minlength="6" required></label><label class="email-action-toggle"><input type="checkbox" id="show-password"> Mostrar contraseñas</label><p role="alert" id="email-action-error" class="email-action-error" hidden></p><button class="primary full" type="submit">Restablecer contraseña</button></form><p class="switch"><a href="/login">Cancelar y volver al acceso</a></p>`, 'fa-lock')
      const form = root.querySelector('#email-reset-form')
      const errorText = root.querySelector('#email-action-error')
      const submit = form.querySelector('button')
      root.querySelector('#show-password').addEventListener('change', (event) => {
        for (const name of ['password', 'confirm']) form.elements.namedItem(name).type = event.target.checked ? 'text' : 'password'
      })
      form.addEventListener('submit', async (event) => {
        event.preventDefault()
        if (submit.disabled) return
        errorText.hidden = true
        const password = form.elements.namedItem('password').value
        if (password !== form.elements.namedItem('confirm').value) {
          errorText.textContent = 'Las contraseñas no coinciden.'; errorText.hidden = false; return
        }
        submit.disabled = true; submit.textContent = 'Actualizando…'
        try {
          await confirmPasswordReset(auth, action.code, password)
          form.reset()
          screen('Contraseña actualizada.', 'Tu contraseña se restableció correctamente. Ingresa con tu nueva contraseña.', login, 'fa-circle-check')
        } catch (error) {
          if (['auth/weak-password', 'auth/password-does-not-meet-requirements'].includes(error?.code)) {
            errorText.textContent = 'La contraseña no cumple los requisitos de seguridad. Elige otra.'; errorText.hidden = false
          } else { failure(error) }
        } finally { submit.disabled = false; submit.textContent = 'Restablecer contraseña' }
      })
      return
    }
    const info = await checkActionCode(auth, action.code)
    if (info.operation !== action.operation) { invalid(); return }
    const verify = action.mode === 'verifyEmail'
    const restore = action.mode === 'recoverEmail'
    const title = verify ? 'Confirma tu correo.' : restore ? 'Recupera tu correo.' : 'Confirma el cambio de correo.'
    const description = verify ? 'Confirma tu dirección para continuar con tu cuenta comercial.' : restore ? 'Confirma que deseas restaurar la dirección anterior de tu cuenta.' : 'Confirma la nueva dirección de correo de tu cuenta.'
    screen(title, description, `<p class="verify-address">${escapeHtml(info.data.email || '')}</p><button id="apply-email-action" class="primary full" type="button">${verify ? 'Verificar correo' : restore ? 'Restaurar correo' : 'Confirmar cambio'}</button><p class="switch"><a href="/login">Volver al acceso</a></p>`, 'fa-envelope-open-text')
    const button = root.querySelector('#apply-email-action')
    button.addEventListener('click', async () => {
      if (button.disabled) return
      button.disabled = true; button.textContent = 'Confirmando…'
      try { await applyActionCode(auth, action.code) } catch (error) { failure(error); return }
      // The action is complete even when refreshing a local session fails.
      try {
        await auth.authStateReady()
        if (auth.currentUser) { await auth.currentUser.reload(); await auth.currentUser.getIdToken(true) }
      } catch { /* The next sign-in can obtain a fresh token. */ }
      if (verify) screen('Correo verificado.', 'Tu correo ha sido confirmado. Ingresa a KYLE con la cuenta correspondiente para continuar con la activación comercial, si todavía está pendiente.', login, 'fa-circle-check')
      else if (restore) screen('Correo restaurado.', 'Si no solicitaste el cambio, restablece tu contraseña para proteger tu cuenta.', recover, 'fa-circle-check')
      else screen('Correo actualizado.', 'Ya puedes ingresar con tu nueva dirección de correo.', login, 'fa-circle-check')
    })
  } catch (error) { failure(error) }
}
