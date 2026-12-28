import { onIdTokenChanged, getIdTokenResult, signInWithEmailAndPassword, signOut, sendEmailVerification } from 'firebase/auth'
import { doc, onSnapshot } from 'firebase/firestore'
import { auth, db, appEnvironment } from '../firebase.js'
import { canEnterOrganization, validRole } from '../app/adminAccessPolicy.js'
import { mountAdminOrganization } from './adminOrganization.js'
import { escapeHtml } from '../utils/escapeHtml.js'

export function mountAdminAccess(root) {
  let stopDocument = () => {}, stopRole = () => {}, stopPanel = () => {}, generation = 0, busy = false
  const clearPanel = () => { stopPanel(); stopPanel = () => {} }
  const clearRole = () => { stopRole(); stopRole = () => {}; clearPanel() }
  const frame = (content) => { clearPanel(); root.innerHTML = `<main class="k-admin-access"><section class="k-admin-card"><div class="k-admin-brand">KYLE<sup>®</sup> <small>ADMIN</small></div>${content}</section></main>` }
  const denied = () => frame('<h1>Acceso no autorizado</h1><p>Se requiere una identidad interna activa y verificada. Si necesitas acceso, contacta a administración.</p><button data-admin-logout>Cerrar sesión</button>')
  const login = (message = '') => frame(`<h1>Iniciar sesión</h1><form data-admin-login><label>Correo electrónico<input type="email" name="email" autocomplete="username" required></label><label>Contraseña<input type="password" name="password" autocomplete="current-password" required></label><p role="status">${escapeHtml(message)}</p><button type="submit">Ingresar</button></form>`)
  if (appEnvironment !== 'development') {
    frame('<h1>Acceso no disponible</h1>')
    return
  }
  frame('<p role="status">Comprobando sesión…</p>')
  root.addEventListener('submit', async event => {
    if (!event.target.matches('[data-admin-login]')) return
    event.preventDefault()
    if (busy) return
    busy = true
    const form = event.target, data = new FormData(form)
    form.querySelector('button').disabled = true
    try { await signInWithEmailAndPassword(auth, String(data.get('email')).trim(), String(data.get('password'))) }
    catch { login('No se pudo iniciar sesión. Comprueba tus credenciales.') }
    finally { busy = false; if (form.isConnected) form.querySelector('button').disabled = false }
  })
  root.addEventListener('click', async event => {
    const verify = event.target.closest('[data-admin-verify]')
    if (verify && auth.currentUser && !auth.currentUser.emailVerified) {
      verify.disabled = true
      try { await sendEmailVerification(auth.currentUser); root.querySelector('[data-admin-message]')?.replaceChildren('Correo solicitado. Verifica tu dirección y vuelve a iniciar sesión.') }
      catch { root.querySelector('[data-admin-message]')?.replaceChildren('No se pudo enviar el correo. Intenta más tarde.') }
      finally { verify.disabled = false }
      return
    }
    if (!event.target.closest('[data-admin-logout]')) return
    try { await signOut(auth) } catch { denied() }
  })
  onIdTokenChanged(auth, async user => {
    const version = ++generation
    stopDocument(); clearRole()
    if (!user) { login(); return }
    if (!user.emailVerified) { frame('<h1>Verifica tu correo</h1><p>La verificación no concede privilegios internos. Después, cierra sesión y vuelve a ingresar.</p><p data-admin-message role="status"></p><button data-admin-verify>Enviar verificación</button><button data-admin-logout>Cerrar sesión</button>'); return }
    frame('<p role="status">Comprobando autorización interna…</p><button data-admin-logout>Cerrar sesión</button>')
    let provider
    try { provider = (await getIdTokenResult(user)).signInProvider } catch { if (version === generation) denied(); return }
    if (version !== generation) return
    let revision = 0
    stopDocument = onSnapshot(doc(db, 'employees', user.uid), { includeMetadataChanges: true }, snapshot => {
      if (version !== generation) return
      const employee = snapshot.data(), ticket = ++revision
      clearRole()
      if (!canEnterOrganization(user, employee, !snapshot.metadata.fromCache && !snapshot.metadata.hasPendingWrites, appEnvironment, provider)) { denied(); return }
      if (employee.role === 'owner') { stopPanel = mountAdminOrganization(root,user,employee,null); return }
      frame('<p role="status">Comprobando autorización…</p><button data-admin-logout>Cerrar sesión</button>')
      stopRole = onSnapshot(doc(db,'adminRoles',employee.role), { includeMetadataChanges:true }, roleSnapshot => {
        if (version !== generation || ticket !== revision) return
        clearPanel()
        const role = roleSnapshot.data()
        if (roleSnapshot.metadata.fromCache || roleSnapshot.metadata.hasPendingWrites || !validRole(role)) { denied(); return }
        stopPanel = mountAdminOrganization(root,user,employee,role)
      }, () => { if (version === generation && ticket === revision) denied() })
    }, () => { if (version === generation) { revision++; clearRole(); denied() } })
  }, () => { generation++; stopDocument(); clearRole(); denied() })
}
