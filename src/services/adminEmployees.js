import { signInWithCustomToken, EmailAuthProvider, reauthenticateWithCredential, getIdTokenResult } from 'firebase/auth'
import { PRIMARY_OWNER_UID } from '../app/adminAccessPolicy.js'
import { isRecentOwnerAuthentication } from '../app/adminConfirmation.js'
import { auth, appEnvironment } from '../firebase.js'

// The Worker verifies payroll credentials and is the only issuer of payroll sessions.
const DEV_ORIGIN = 'https://kyle-identity-dev.kyle-co-gt-dev.workers.dev'
async function call(action, data, authenticated = true) {
  if (appEnvironment !== 'development') throw new Error('Acceso no disponible.')
  const base = new URL(import.meta.env.VITE_KYLE_API_URL || 'about:blank')
  if (base.origin !== DEV_ORIGIN || base.pathname !== '/' || base.username || base.password || base.search || base.hash) throw new Error('No se pudo validar el servicio de identidades.')
  const headers = {'Content-Type':'application/json'}
  if (authenticated) {
    const user = auth.currentUser
    if (!user || user.uid !== PRIMARY_OWNER_UID || !user.emailVerified) throw new Error('La sesión administrativa no está disponible.')
    headers.Authorization = `Bearer ${await user.getIdToken()}`
  }
  let response
  try { response = await fetch(`${DEV_ORIGIN}/admin/employees/${action}`,{method:'POST',headers,body:JSON.stringify(data),cache:'no-store',redirect:'error'}) }
  catch { throw new Error('No se pudo confirmar la operación. Revisa la conexión o contacta a Administración.') }
  const result = await response.json().catch(() => ({}))
  if (!response.ok) {
    const error = new Error(typeof result.error === 'string' ? result.error : 'No se pudo confirmar la operación.')
    if (authenticated && response.status === 401 && result.code === 'OWNER_REAUTH_REQUIRED') error.code = result.code
    throw error
  }
  return result
}
function currentOwner(expectedUid) {
  const user = auth.currentUser
  if (expectedUid !== PRIMARY_OWNER_UID || user?.uid !== expectedUid || user.emailVerified !== true || typeof user.email !== 'string' || !user.email) throw new Error('La sesión administrativa no está disponible.')
  return user
}
export async function ownerNeedsConfirmation(expectedUid) {
  const user = currentOwner(expectedUid), token = await getIdTokenResult(user)
  if (auth.currentUser !== user || token.signInProvider !== 'password') throw new Error('La sesión administrativa no está disponible.')
  // Leave time for the network and the Firestore commit, without relaxing server policy.
  return !isRecentOwnerAuthentication(token.claims.auth_time,Date.now()+10_000)
}
export async function confirmOwnerIdentity(expectedUid,password) {
  const user = currentOwner(expectedUid)
  if (typeof password !== 'string' || !password || password.length > 128) throw new Error('Introduce tu contraseña.')
  const result = await reauthenticateWithCredential(user,EmailAuthProvider.credential(user.email,password))
  if (result.user.uid !== expectedUid || auth.currentUser !== user) throw new Error('La sesión administrativa cambió.')
  const token = await getIdTokenResult(user,true)
  if (auth.currentUser !== user || token.signInProvider !== 'password' || !isRecentOwnerAuthentication(token.claims.auth_time)) throw new Error('No se pudo confirmar tu identidad.')
}
export async function signInPayroll(employeeId,password) {
  const result = await call('login',{employeeId,password},false)
  if (result.passwordChangeRequired === true && !result.customToken) return {passwordChangeRequired:true}
  if (result.passwordChangeRequired !== false || typeof result.customToken !== 'string') throw new Error('No se pudo validar el acceso.')
  await signInWithCustomToken(auth,result.customToken)
  return {passwordChangeRequired:false}
}
export async function changeInitialPassword(employeeId,password,newPassword) {
  const result=await call('change',{employeeId,password,newPassword},false)
  if (result.changed !== true) throw new Error('No se pudo confirmar el cambio. Contacta a Administración.')
}
export async function requestOwnerRecovery() {
  const result=await call('owner-recovery',{},false)
  if (result.accepted !== true) throw new Error('No se pudo confirmar la solicitud.')
}
export async function bootstrapOwner() {
  const result=await call('bootstrap',{})
  if (result.uid !== auth.currentUser?.uid || result.employeeId !== '00001') throw new Error('No se pudo confirmar la inicialización.')
}
function validateTemporary(result) {
  if (typeof result.uid !== 'string' || !/^[0-9]{5}$/.test(result.employeeId) || ['00000','00001'].includes(result.employeeId) || (result.alreadyCompleted !== true && (typeof result.temporaryPassword !== 'string' || result.temporaryPassword.length < 12))) throw new Error('No se pudo confirmar la credencial. Solicita revisión del colaborador.')
  return result
}
export async function createCollaborator(data) { return validateTemporary(await call('create',data)) }
export async function resetCollaborator(data) {
  const result = validateTemporary(await call('reset',data))
  if (result.uid !== data.uid) throw new Error('No se pudo confirmar la identidad.')
  return result
}
export async function updateCollaborator(data) {
  const result = await call('update',data)
  if (result.uid !== data.uid || typeof result.revoked !== 'boolean') throw new Error('No se pudo confirmar la operación. Reintenta con los mismos datos.')
  return result
}
