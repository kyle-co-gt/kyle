import { onIdTokenChanged, getIdTokenResult, signInWithEmailAndPassword, signOut, sendEmailVerification } from 'firebase/auth'
import { doc, onSnapshot } from 'firebase/firestore'
import { auth, db, appEnvironment } from '../firebase.js'
import { canEnterOrganization, validRole, PRIMARY_OWNER_UID } from '../app/adminAccessPolicy.js'
import { mountAdminOrganization } from './adminOrganization.js'
import { signInPayroll, changeInitialPassword, requestOwnerRecovery, bootstrapOwner } from '../services/adminEmployees.js'
import { escapeHtml } from '../utils/escapeHtml.js'

export function mountAdminAccess(root) {
  auth.languageCode = 'es'
  let stopDocument = () => {}, stopRole = () => {}, stopPanel = () => {}, generation = 0, busy = false, pendingPayroll = null
  let ownerPanel = null, tokenEvent = 0, recoveryView = false
  const clearPanel = () => { ownerPanel = null; stopPanel(); stopPanel = () => {} }
  const clearRole = () => { stopRole(); stopRole = () => {}; clearPanel() }
  const frame = (content) => { clearPanel(); root.innerHTML = `<main class="k-admin-access"><section class="k-admin-card"><div class="k-admin-brand">KYLE<sup>®</sup> <small>ADMIN</small></div>${content}</section></main>` }
  const denied = () => frame('<h1>Acceso no autorizado</h1><p>Contacta a Administración.</p><button data-admin-logout>Cerrar sesión</button>')
  const login = (message = '', identifier = '') => { pendingPayroll = null; recoveryView = false; frame(`<h1>Iniciar sesión</h1><form data-admin-login><label>Nómina o correo electrónico<input type="text" name="identifier" value="${escapeHtml(identifier)}" autocomplete="username" maxlength="254" required></label><label>Contraseña<input type="password" name="password" autocomplete="current-password" maxlength="128" required></label><p role="status">${escapeHtml(message)}</p><button type="submit">Ingresar</button><button class="k-admin-recovery" type="button" data-admin-reset>¿Olvidaste tu contraseña?</button></form>`) }
  const recovery = () => { recoveryView = true; frame('<h1>Recuperar contraseña</h1><div class="k-admin-recovery-section"><strong>Colaboradores</strong><p>Comunícate con Administración para solicitar el restablecimiento de tu contraseña.</p></div><div class="k-admin-recovery-section"><strong>Propietario</strong><p>Solicita un enlace de recuperación al correo administrativo autorizado.</p><div class="k-admin-recovery-address"><i class="fa-solid fa-lock" aria-hidden="true"></i> ky••••••@gmail.com</div></div><p role="status" data-admin-message></p><button type="button" data-admin-send-recovery>Enviar enlace de recuperación</button><button type="button" class="k-admin-recovery" data-admin-back>Volver a iniciar sesión</button>'); root.querySelector('h1').setAttribute('tabindex','-1'); root.querySelector('h1').focus() }
  const recoverySent = () => { recoveryView = true; frame('<div class="k-admin-recovery-sent"><i class="fa-solid fa-envelope-circle-check" aria-hidden="true"></i><h1>Revisa tu correo</h1><p>Si la solicitud es válida, recibirás un enlace para restablecer la contraseña en el correo administrativo autorizado.</p></div><button type="button" data-admin-back>Volver a iniciar sesión</button>'); root.querySelector('h1').setAttribute('tabindex','-1'); root.querySelector('h1').focus() }
  const change = employeeId => { pendingPayroll=employeeId; frame(`<h1>Cambiar contraseña</h1><form data-admin-change><label>Número de nómina<input readonly value="${escapeHtml(employeeId)}" autocomplete="username"></label><label>Contraseña temporal<input type="password" name="password" autocomplete="current-password" required maxlength="128"></label><label>Nueva contraseña<input type="password" name="newPassword" autocomplete="new-password" minlength="12" maxlength="128" required></label><label>Confirmar contraseña<input type="password" name="confirmPassword" autocomplete="new-password" minlength="12" maxlength="128" required></label><p role="status"></p><button type="submit">Guardar contraseña</button><button type="button" class="k-admin-recovery" data-admin-back>Volver</button></form>`) }
  const bootstrap = () => frame('<h1>Inicializar nómina</h1><p>Asigna el número de nómina a tu cuenta existente.</p><p role="status" data-admin-message></p><button data-admin-bootstrap>Inicializar</button><button class="k-admin-recovery" data-admin-logout>Cerrar sesión</button>')
  if (appEnvironment !== 'development') { frame('<h1>Acceso no disponible</h1>'); return }
  frame('<p role="status">Comprobando sesión…</p>')
  root.addEventListener('submit', async event => {
    const form=event.target
    if (!form.matches('[data-admin-login],[data-admin-change]')) return
    event.preventDefault()
    if (busy) return
    const data=new FormData(form), changing=form.matches('[data-admin-change]'), identifier=String(data.get('identifier') || '').trim()
    const message=form.querySelector('[role="status"]')
    if (changing && data.get('newPassword') !== data.get('confirmPassword')) { message.textContent='Las contraseñas no coinciden.'; return }
    busy=true; form.querySelector('button').disabled=true
    try {
      if (changing) {
        if (!pendingPayroll) throw new Error('Vuelve a iniciar sesión.')
        const payroll=pendingPayroll
        await changeInitialPassword(payroll,String(data.get('password')),String(data.get('newPassword')))
        login('Contraseña actualizada. Inicia sesión nuevamente.',payroll)
      } else if (/^[0-9]{5}$/.test(identifier)) {
        const result=await signInPayroll(identifier,String(data.get('password')))
        if (result.passwordChangeRequired) change(identifier)
      } else if (/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(identifier) && !identifier.toLowerCase().endsWith('@staff.kyle.invalid')) {
        // Firebase's native password provider remains for the owner. Rules and policy pin the UID.
        const result=await signInWithEmailAndPassword(auth,identifier,String(data.get('password')))
        if (result.user.uid !== PRIMARY_OWNER_UID) denied()
      } else { message.textContent='Introduce tu número de nómina o correo electrónico.' }
    } catch(error) {
      if (changing) { if (form.isConnected) message.textContent=error?.message || 'No se pudo confirmar el cambio. Contacta a Administración.' }
      else if (form.isConnected) { message.textContent='No se pudo iniciar sesión. Comprueba tus credenciales o contacta a Administración.'; form.elements.password.value='' }
    } finally { busy=false; if(form.isConnected) form.querySelector('button').disabled=false }
  })
  root.addEventListener('click',async event=>{
    if (busy) return
    if (event.target.closest('[data-admin-back]')) { login('',pendingPayroll || ''); return }
    if (event.target.closest('[data-admin-reset]')) { recovery(); return }
    const send=event.target.closest('[data-admin-send-recovery]')
    if (send) {
      busy=true; send.disabled=true
      const message=root.querySelector('[data-admin-message]')
      try { await requestOwnerRecovery(); if(send.isConnected) recoverySent() }
      catch { if(send.isConnected) message.textContent='No se pudo solicitar la recuperación. Intenta más tarde.' }
      finally { busy=false; if(send.isConnected) send.disabled=false }
      return
    }
    const initialize=event.target.closest('[data-admin-bootstrap]')
    if (initialize) {
      busy=true; initialize.disabled=true
      try { await bootstrapOwner() }
      catch(error) { root.querySelector('[data-admin-message]')?.replaceChildren(error?.message || 'No se pudo inicializar la nómina.') }
      finally { busy=false; if(initialize.isConnected) initialize.disabled=false }
      return
    }
    const verify=event.target.closest('[data-admin-verify]')
    if (verify && auth.currentUser?.uid === PRIMARY_OWNER_UID && !auth.currentUser.emailVerified) {
      busy=true; verify.disabled=true
      try { await sendEmailVerification(auth.currentUser); root.querySelector('[data-admin-message]')?.replaceChildren('Verifica tu correo y vuelve a iniciar sesión.') }
      catch { root.querySelector('[data-admin-message]')?.replaceChildren('No se pudo enviar el correo. Intenta más tarde.') }
      finally { busy=false; if(verify.isConnected) verify.disabled=false }
      return
    }
    if (!event.target.closest('[data-admin-logout]')) return
    try { await signOut(auth) } catch { denied() }
  })
  onIdTokenChanged(auth,async user=>{
    const eventId=++tokenEvent
    // Reauthentication and routine token renewal must not destroy the owner's pending form.
    // Preserve only the same owner User with a previously server-authorized document.
    // Account changes, invalid tokens, and revocation still follow the fail-closed path.
    const mounted = ownerPanel
    if (mounted && user && user === mounted.user && auth.currentUser === user && user.uid === PRIMARY_OWNER_UID) {
      let refreshed
      try { refreshed = await getIdTokenResult(user) } catch { /* handled below */ }
      if (eventId !== tokenEvent || ownerPanel !== mounted) return
      if (refreshed && auth.currentUser === user && canEnterOrganization(user,mounted.employee,true,appEnvironment,refreshed.signInProvider,refreshed.claims.auth_time,refreshed.claims.kyleEmployeeSession)) {
        mounted.tokenResult = refreshed
        return
      }
      generation++; stopDocument(); clearRole(); denied(); return
    }
    const version=++generation
    stopDocument(); clearRole()
    if (!user) { if (!pendingPayroll && !recoveryView) login(); return }
    pendingPayroll=null
    frame('<p role="status">Comprobando autorización…</p><button data-admin-logout>Cerrar sesión</button>')
    let tokenResult
    try { tokenResult=await getIdTokenResult(user) } catch { if(version===generation) denied(); return }
    if (version!==generation) return
    if (tokenResult.signInProvider === 'password' && user.uid !== PRIMARY_OWNER_UID) { denied(); return }
    if (user.uid === PRIMARY_OWNER_UID && tokenResult.signInProvider === 'password' && !user.emailVerified) {
      frame('<h1>Verifica tu correo</h1><p data-admin-message role="status"></p><button data-admin-verify>Enviar verificación</button><button class="k-admin-recovery" data-admin-logout>Cerrar sesión</button>'); return
    }
    let revision=0
    stopDocument=onSnapshot(doc(db,'employees',user.uid),{includeMetadataChanges:true},snapshot=>{
      if(version!==generation) return
      const employee=snapshot.data(),ticket=++revision
      const activeToken = ownerPanel?.user === user ? ownerPanel.tokenResult : tokenResult
      const serverConfirmed = !snapshot.metadata.fromCache && !snapshot.metadata.hasPendingWrites
      if(!canEnterOrganization(user,employee,serverConfirmed,appEnvironment,activeToken.signInProvider,activeToken.claims.auth_time,activeToken.claims.kyleEmployeeSession)) { clearRole(); denied(); return }
      if (ownerPanel?.user === user && employee.role === 'owner' && employee.employeeId === '00001') {
        ownerPanel.employee = employee
        root.querySelector('.k-org-account > span')?.replaceChildren(employee.displayName)
        return
      }
      clearRole()
      if(employee.role==='owner') {
        if(employee.employeeId !== '00001') { bootstrap(); return }
        stopPanel=mountAdminOrganization(root,user,employee,null)
        ownerPanel = {user,employee,tokenResult:activeToken}
        return
      }
      frame('<p role="status">Comprobando autorización…</p><button data-admin-logout>Cerrar sesión</button>')
      stopRole=onSnapshot(doc(db,'adminRoles',employee.role),{includeMetadataChanges:true},roleSnapshot=>{
        if(version!==generation || ticket!==revision) return
        clearPanel()
        const role=roleSnapshot.data()
        if(roleSnapshot.metadata.fromCache || roleSnapshot.metadata.hasPendingWrites || !validRole(role)) { denied(); return }
        stopPanel=mountAdminOrganization(root,user,employee,role)
      },()=>{ if(version===generation && ticket===revision) denied() })
    },()=>{ if(version===generation) { revision++; clearRole(); denied() } })
  },()=>{ tokenEvent++; generation++; stopDocument(); clearRole(); denied() })
}
