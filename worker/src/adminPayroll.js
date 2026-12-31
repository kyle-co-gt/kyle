import { SignJWT, importPKCS8 } from 'jose'
import { AdminError, SERVER_TIMESTAMP } from './adminIdentityStore.js'

export const PRIMARY_OWNER_UID = 'Vp7gmKj7RsQLWnThz1xgtuGMrxs1'
export const OWNER_RECOVERY_EMAIL = 'kyle.co.gt@gmail.com'
export const validOwnerRecoveryRequest = input => !!input && typeof input === 'object' && !Array.isArray(input) && Object.keys(input).length === 0
export const payrollValid = value => typeof value === 'string' && /^[0-9]{5}$/.test(value) && value !== '00000'
export const payrollPath = id => `employeePayroll/${id}`
export const credentialPath = uid => `employeeCredentials/${uid}`
export const employeePath = uid => `employees/${uid}`
export const internalEmail = email => typeof email === 'string' && /^[0-9a-f-]{36}@staff\.kyle\.invalid$/i.test(email)
const operationPath = id => `adminEmployeeOperations/${id}`
const denied = () => new AdminError(403,'Operación no autorizada.')
const blocked = () => new AdminError(503,'La operación requiere revisión. No repitas una escritura de contraseña pendiente.')
// DEV-only diagnostic: static labels, never request data, IDs, tokens, hashes or upstream bodies.
// Additional failure-only stages; keep REV03 labels for existing diagnostics.
async function observed(stage, run) {
  try { return await run() } catch (error) {
    if (!(error instanceof AdminError)) console.warn(`[ADMIN_AUTH_REV04] ${stage}_EXCEPTION`)
    throw error
  }
}
const diagnostic = stage => console.warn(`[ADMIN_AUTH_REV03] ${stage}`)
const credentialsError = stage => {
  diagnostic(stage)
  return new AdminError(401,'No se pudo iniciar sesión. Comprueba tus credenciales o contacta a Administración.')
}
const providerCodes = new Set(['INVALID_LOGIN_CREDENTIALS','INVALID_PASSWORD','EMAIL_NOT_FOUND','USER_DISABLED','INVALID_EMAIL','OPERATION_NOT_ALLOWED','TOO_MANY_ATTEMPTS_TRY_LATER','API_KEY_INVALID','API_KEY_SERVICE_BLOCKED','API_KEY_HTTP_REFERRER_BLOCKED','API_KEY_IP_ADDRESS_BLOCKED','INVALID_ID_TOKEN','TOKEN_EXPIRED','USER_NOT_FOUND','PROJECT_NOT_FOUND','CONFIGURATION_NOT_FOUND'])
async function providerFailure(stage,response) {
  // Only fixed allowlisted labels can leave the provider response. No raw body or error message.
  const body = await response.json().catch(()=>null)
  const candidate = body?.error?.message
  const reason = Array.isArray(body?.error?.details) ? body.error.details.find(item=>providerCodes.has(item?.reason))?.reason : undefined
  const code = providerCodes.has(reason) ? reason : providerCodes.has(candidate) ? candidate : 'OTHER'
  diagnostic(`${stage}_HTTP_${response.status}_${code}`)
}

const invalid = () => new AdminError(400,'Datos de acceso inválidos.')
const secretValid = value => typeof value === 'string' && value.length >= 12 && value.length <= 128 && value.trim().length >= 12 && !/[\u0000-\u001f\u007f]/.test(value)
const passwordInputValid = value => typeof value === 'string' && value.length > 0 && value.length <= 128
const digest = async value => [...new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(value)))].map(n=>n.toString(16).padStart(2,'0')).join('')
const temporary = () => `Aa1!${[...crypto.getRandomValues(new Uint8Array(24))].map(n=>n.toString(16).padStart(2,'0')).join('')}`
const equalHash = (a,b) => { if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false; let d=0; for(let i=0;i<a.length;i++) d |= a.charCodeAt(i)^b.charCodeAt(i); return d===0 }
const versionValid = v => Number.isSafeInteger(v) && v >= 1 && v < Number.MAX_SAFE_INTEGER
export function nextSessionVersion(employee) { if (!versionValid(employee?.sessionVersion)) throw blocked(); return employee.sessionVersion+1 }
const cutoff = (employee,now) => employee?.sessionRevokedAt instanceof Date && employee.sessionRevokedAt.getTime()>now().getTime() ? employee.sessionRevokedAt : SERVER_TIMESTAMP
const accountMatches = (account,uid,email) => account?.localId === uid && account.email === email && account.emailVerified !== true
function passwordStamp(account) {
  const value=Number(account?.passwordUpdatedAt)
  if (!Number.isFinite(value) || value <= 0) throw blocked()
  return String(value)
}
const mappingMatches = (mapping,uid,employee) => payrollValid(employee?.employeeId) && employee.employeeId !== '00001' && internalEmail(employee.email) && mapping?.uid === uid && mapping.email === employee.email
const audit = (actorUid,uid,event) => ({actorUid,targetCollection:'employees',targetId:uid,action:'update',at:SERVER_TIMESTAMP,event})

// Permanent namespace. The original owner is not recreated and does not acquire a synthetic email.
export async function bootstrapPayroll({store,claims,assertOwner}) {
  return store.transaction(async tx => {
    await assertOwner(tx,claims)
    if (claims.sub !== PRIMARY_OWNER_UID) throw denied()
    const owner = await tx.get(employeePath(claims.sub)), counter = await tx.get('adminCounters/employees'), mapping = await tx.get(payrollPath('00001'))
    if (owner.employeeId === '00001' && counter?.ownerUid === claims.sub && Number.isSafeInteger(counter.last) && counter.last >= 1 && counter.last <= 99999 && mapping?.uid === claims.sub && mapping.email === owner.email) return {uid:claims.sub,employeeId:'00001'}
    if ((owner.employeeId && owner.employeeId !== '00001') || counter || mapping) throw blocked()
    tx.create('adminCounters/employees',{last:1,ownerUid:claims.sub})
    tx.create(payrollPath('00001'),{uid:claims.sub,email:owner.email})
    tx.update(employeePath(claims.sub),{employeeId:'00001',updatedAt:SERVER_TIMESTAMP})
    tx.create('adminAudit/payroll_bootstrap',audit(claims.sub,claims.sub,'employee.payroll.initialize'))
    return {uid:claims.sub,employeeId:'00001'}
  })
}

// One external password writer per persistent operation. Only the random, expiring temporary
// secret has an extra digest; the personal password is handled by Firebase, never stored in KYLE.
export async function issueTemporary({store,identity,claims,uid,requestId,creation=false,signature='',assertOwner,validateAssignments,authorizePrepare=()=>{},now=()=>new Date()}) {
  if (uid === claims.sub) throw denied()
  const secret = temporary(), hash = await digest(secret), path = operationPath(requestId), action = creation ? 'create' : 'reset'
  const prepared = await store.transaction(async tx => {
    await assertOwner(tx,claims)
    await authorizePrepare(claims,now().getTime())
    const op = await tx.get(path), employee = await tx.get(employeePath(uid)), credential = await tx.get(credentialPath(uid))
    if (!employee || employee.role === 'owner' || !versionValid(employee.sessionVersion)) throw denied()
    const mapping = payrollValid(employee.employeeId) ? await tx.get(payrollPath(employee.employeeId)) : null
    if (!mappingMatches(mapping,uid,employee)) throw blocked()
    if (op && (op.action !== action || op.uid !== uid || op.actorUid !== claims.sub || (creation && op.signature !== signature))) throw denied()
    if (op?.state === 'complete') return {done:true,employeeId:employee.employeeId}
    if (creation ? op?.state !== 'provisioned' || employee.status !== 'provisioning' || !!credential : !!op || !['active','suspended'].includes(employee.status) || credential?.state !== 'ready') throw blocked()
    if (creation) await validateAssignments(tx,employee)
    const lock = {state:'issuing',operationId:requestId,temporaryHash:hash,expiresAt:new Date(now().getTime()+86400000)}
    const patch = {mustChangePassword:true,sessionVersion:nextSessionVersion(employee),sessionRevokedAt:cutoff(employee,now),updatedAt:SERVER_TIMESTAMP}
    tx.update(employeePath(uid),patch)
    if (credential) tx.update(credentialPath(uid),lock); else tx.create(credentialPath(uid),lock)
    if (creation) tx.update(path,{state:'issuing'})
    else tx.create(path,{actorUid:claims.sub,action,uid,state:'issuing',createdAt:SERVER_TIMESTAMP})
    tx.create(`adminAudit/credential_${requestId}`,audit(claims.sub,uid,creation?'employee.temporary.issue':'employee.password.reset'))
    return {employeeId:employee.employeeId,email:employee.email,sessionVersion:patch.sessionVersion}
  })
  if (prepared.done) return {uid,employeeId:prepared.employeeId,alreadyCompleted:true}
  // Never retry a possibly committed password write automatically. Old KYLE sessions are
  // already denied before touching Firebase. A lost response leaves a fail-closed lock.
  const account = await identity.byUid(uid)
  if (!accountMatches(account,uid,prepared.email) || (creation ? account.disabled !== true : account.disabled === true)) throw blocked()
  await identity.setPassword(uid,secret,creation)
  const changed = await identity.byUid(uid)
  if (!accountMatches(changed,uid,prepared.email) || changed.disabled === true) throw blocked()
  const stamp=passwordStamp(changed)
  if (stamp === passwordStamp(account)) throw blocked()
  await identity.revoke(uid,Math.floor(now().getTime()/1000),changed)
  await store.transaction(async tx => {
    await assertOwner(tx,claims)
    const op = await tx.get(path), employee = await tx.get(employeePath(uid)), credential = await tx.get(credentialPath(uid))
    if (op?.state !== 'issuing' || op.uid !== uid || credential?.state !== 'issuing' || credential.operationId !== requestId || employee?.mustChangePassword !== true || employee.email !== prepared.email || employee.sessionVersion !== prepared.sessionVersion) throw blocked()
    // Do not make an invalid role usable; if role was disabled during provisioning,
    // the employee can still be provisioned but the login/Firestore checks deny that role.
    tx.update(credentialPath(uid),{state:'ready',passwordStamp:stamp,expiresAt:new Date(now().getTime()+86400000)})
    tx.update(employeePath(uid),{...(creation?{status:'active'}:{}),sessionRevokedAt:cutoff(employee,now),updatedAt:SERVER_TIMESTAMP})
    tx.update(path,{state:'complete',completedAt:SERVER_TIMESTAMP})
  })
  return {uid,employeeId:prepared.employeeId,temporaryPassword:secret,alreadyCompleted:false}
}

async function loginContext(tx,employeeId,now) {
  if (!payrollValid(employeeId) || employeeId === '00001') throw credentialsError('PAYROLL_FORMAT_FAILED')
  const mapping = await tx.get(payrollPath(employeeId))
  const uid = mapping?.uid
  if (typeof uid !== 'string' || !/^emp_[0-9a-f-]{36}$/i.test(uid) || !internalEmail(mapping.email)) throw credentialsError('PAYROLL_LOOKUP_FAILED')
  const employee = await tx.get(employeePath(uid)), credential = await tx.get(credentialPath(uid))
  if (employee?.status !== 'active' || employee.role === 'owner' || employee.employeeId !== employeeId || !mappingMatches(mapping,uid,employee) || !versionValid(employee.sessionVersion) || typeof employee.mustChangePassword !== 'boolean' || typeof employee.role !== 'string' || !/^[A-Za-z0-9_-]{1,80}$/.test(employee.role)) throw credentialsError('EMPLOYEE_VALIDATION_FAILED')
  if (credential?.state !== 'ready' || typeof credential.passwordStamp !== 'string' || !credential.passwordStamp) throw credentialsError('CREDENTIAL_STATE_FAILED')
  const role = await tx.get(`adminRoles/${employee.role}`)
  if (role?.status !== 'active' || !Array.isArray(role.permissions)) throw credentialsError('ROLE_VALIDATION_FAILED')
  if (employee.mustChangePassword && (!(credential.expiresAt instanceof Date) || credential.expiresAt.getTime() <= now || typeof credential.temporaryHash !== 'string' || credential.temporaryHash.length !== 64)) throw credentialsError('TEMP_PASSWORD_STATE_FAILED')
  return {uid,email:mapping.email,employee,credential}
}

function sameLogin(a,b) { return a.uid === b.uid && a.email === b.email && a.employee.sessionVersion === b.employee.sessionVersion && a.employee.mustChangePassword === b.employee.mustChangePassword && a.credential.operationId === b.credential.operationId && a.credential.temporaryHash === b.credential.temporaryHash && a.credential.passwordStamp === b.credential.passwordStamp }
async function verifiedContext({store,input,verify,now}) {
  const snapshot = await observed('LOGIN_CONTEXT', () => store.transaction(tx => loginContext(tx,input.employeeId,now())))
  if (snapshot.employee.mustChangePassword && !equalHash(await digest(input.password),snapshot.credential.temporaryHash)) throw credentialsError('TEMP_PASSWORD_CHECK_FAILED')
  const stamp=await observed('PASSWORD_VERIFY', () => verify({uid:snapshot.uid,email:snapshot.email,password:input.password}))
  if (stamp !== snapshot.credential.passwordStamp) throw credentialsError('PASSWORD_STAMP_MISMATCH')
  return snapshot
}
export function parsePayrollAccess(action,input) {
  const expected = action === 'login' ? ['employeeId','password'] : action === 'change' ? ['employeeId','password','newPassword'] : []
  if (!expected.length || !input || typeof input !== 'object' || Array.isArray(input) || Object.keys(input).length !== expected.length || Object.keys(input).some(k=>!expected.includes(k)) || !payrollValid(input.employeeId) || input.employeeId === '00001' || !passwordInputValid(input.password)) throw invalid()
  if (action === 'change' && (!secretValid(input.newPassword) || input.newPassword === input.password)) throw new AdminError(400,'Elige una contraseña diferente de al menos 12 caracteres.')
  return input
}

export async function verifyPayrollPassword({apiKey,email,password,authenticate,uid,transport=(...args)=>globalThis.fetch(...args)}) {
  if (typeof apiKey !== 'string' || !/^[A-Za-z0-9_-]{20,100}$/.test(apiKey)) { diagnostic('FIREBASE_API_KEY_FORMAT_FAILED'); throw blocked() }
  const r=await observed('FIREBASE_SIGN_IN_TRANSPORT', () => transport(`https://identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key=${encodeURIComponent(apiKey)}`,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({email,password,returnSecureToken:true}),redirect:'manual'}))
  if (r.status >= 300 && r.status < 400 || r.type === 'opaqueredirect') { diagnostic('FIREBASE_SIGN_IN_REDIRECT_BLOCKED'); throw blocked() }
  if (!r.ok) { await providerFailure('FIREBASE_SIGN_IN',r); if (r.status === 429 || r.status >= 500) throw blocked(); throw credentialsError('FIREBASE_SIGN_IN_FAILED') }
  const result=await observed('FIREBASE_SIGN_IN_JSON', () => r.json())
  if (result.localId !== uid || typeof result.idToken !== 'string') throw credentialsError('FIREBASE_SIGN_IN_IDENTITY_FAILED')
  // Validate the provider's JWT, including its DEV issuer/audience, not only localId or API key.
  const claims=await observed('FIREBASE_TOKEN_VERIFY', () => authenticate(new Request('https://kyle.invalid',{headers:{Authorization:`Bearer ${result.idToken}`}}),false))
  if (claims?.sub !== uid || claims.email !== email || claims.firebase?.sign_in_provider !== 'password' || claims.email_verified === true) throw credentialsError('TOKEN_VALIDATION_FAILED')
  // A direct Firebase password reset/change is not a KYLE recovery path. Verify the
  // provider's password-update timestamp against our last authorized credential mutation.
  const lookup=await observed('FIREBASE_LOOKUP_TRANSPORT', () => transport(`https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=${encodeURIComponent(apiKey)}`,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({idToken:result.idToken}),redirect:'manual'}))
  if (lookup.status >= 300 && lookup.status < 400 || lookup.type === 'opaqueredirect') { diagnostic('FIREBASE_LOOKUP_REDIRECT_BLOCKED'); throw blocked() }
  if (!lookup.ok) { await providerFailure('FIREBASE_LOOKUP',lookup); throw credentialsError('FIREBASE_LOOKUP_FAILED') }
  const details=await observed('FIREBASE_LOOKUP_JSON', () => lookup.json()), account=details.users?.[0]
  if (!Array.isArray(details.users) || details.users.length !== 1 || !accountMatches(account,uid,email) || account.disabled === true) throw credentialsError('FIREBASE_LOOKUP_IDENTITY_FAILED')
  // Neither the Firebase password ID token nor its refresh token leaves the Worker.
  try { return passwordStamp(account) } catch (error) { diagnostic('PASSWORD_STAMP_UNAVAILABLE'); throw error }
}

export async function signPayrollToken(env,{uid,sessionVersion},now=Date.now()) {
  const email=env.GOOGLE_AUTH_CLIENT_EMAIL, privateKey=env.GOOGLE_AUTH_PRIVATE_KEY
  if (env.FIREBASE_PROJECT_ID !== 'kyle-dev-c7f69' || typeof email !== 'string' || !email.endsWith('@kyle-dev-c7f69.iam.gserviceaccount.com') || typeof privateKey !== 'string' || !/^emp_[0-9a-f-]{36}$/i.test(uid) || !versionValid(sessionVersion)) throw blocked()
  const key=await importPKCS8(privateKey.replace(/\\n/g,'\n'),'RS256')
  const seconds=Math.floor(now/1000)
  return new SignJWT({uid,claims:{kyleEmployeeSession:sessionVersion}}).setProtectedHeader({alg:'RS256',typ:'JWT'}).setIssuer(email).setSubject(email).setAudience('https://identitytoolkit.googleapis.com/google.identity.identitytoolkit.v1.IdentityToolkit').setIssuedAt(seconds).setExpirationTime(seconds+300).sign(key)
}

export async function loginPayroll({store,input,verify,sign,now=Date.now}) {
  parsePayrollAccess('login',input)
  const snapshot=await verifiedContext({store,input,verify,now})
  const current=await observed('LOGIN_CONTEXT_RECHECK', () => store.transaction(tx=>loginContext(tx,input.employeeId,now())))
  if (!sameLogin(snapshot,current)) throw credentialsError('CONCURRENT_LOGIN_CHANGE')
  // A temporary password NEVER yields a Firebase custom token, even if raw password auth works.
  if (current.employee.mustChangePassword) { diagnostic('PASSWORD_CHANGE_REQUIRED'); return {passwordChangeRequired:true} }
  const token=await observed('CUSTOM_TOKEN_SIGN', () => sign({uid:current.uid,sessionVersion:current.employee.sessionVersion}))
  diagnostic('SESSION_ISSUED')
  return {passwordChangeRequired:false,customToken:token}
}

export async function changeInitialPassword({store,identity,input,verify,now=Date.now}) {
  parsePayrollAccess('change',input)
  const snapshot=await verifiedContext({store,input,verify,now})
  if (!snapshot.employee.mustChangePassword) throw denied()
  const operationId=crypto.randomUUID(), uid=snapshot.uid
  const prepared=await store.transaction(async tx=>{
    const current=await loginContext(tx,input.employeeId,now())
    if (!sameLogin(snapshot,current) || !current.employee.mustChangePassword) throw denied()
    const sessionVersion=nextSessionVersion(current.employee)
    tx.update(credentialPath(uid),{state:'changing',operationId})
    tx.update(employeePath(uid),{sessionVersion,sessionRevokedAt:SERVER_TIMESTAMP,updatedAt:SERVER_TIMESTAMP})
    tx.create(`adminAudit/credential_${operationId}`,audit(uid,uid,'employee.password.change'))
    return {email:current.email,sessionVersion,passwordStamp:current.credential.passwordStamp}
  })
  const account=await identity.byUid(uid)
  if (!accountMatches(account,uid,prepared.email) || account.disabled === true || passwordStamp(account) !== prepared.passwordStamp) throw blocked()
  await identity.setPassword(uid,input.newPassword)
  const changed=await identity.byUid(uid)
  if (!accountMatches(changed,uid,prepared.email) || changed.disabled === true) throw blocked()
  const stamp=passwordStamp(changed)
  if (stamp === prepared.passwordStamp) throw blocked()
  await identity.revoke(uid,Math.floor(now()/1000),changed)
  await store.transaction(async tx=>{
    const employee=await tx.get(employeePath(uid)), credential=await tx.get(credentialPath(uid))
    if (employee?.mustChangePassword !== true || employee.email !== prepared.email || employee.sessionVersion !== prepared.sessionVersion || credential?.state !== 'changing' || credential.operationId !== operationId) throw blocked()
    tx.update(credentialPath(uid),{state:'ready',temporaryHash:'',passwordStamp:stamp,expiresAt:new Date(0)})
    tx.update(employeePath(uid),{mustChangePassword:false,sessionRevokedAt:SERVER_TIMESTAMP,updatedAt:SERVER_TIMESTAMP})
  })
  // No auto-login: the collaborator signs in with the chosen personal password.
  return {changed:true}
}

export async function recoverOwner({store,identity,input,ip,ownerUid}) {
  if (!validOwnerRecoveryRequest(input)) throw invalid()
  if (ownerUid !== PRIMARY_OWNER_UID) throw blocked()
  const {owner,mapping}=await store.transaction(async tx=>({owner:await tx.get(employeePath(ownerUid)),mapping:await tx.get(payrollPath('00001'))}))
  if (owner?.role !== 'owner' || owner.status !== 'active' || owner.employeeId !== '00001' || owner.email !== OWNER_RECOVERY_EMAIL || mapping?.uid !== ownerUid || mapping.email !== OWNER_RECOVERY_EMAIL) return {accepted:true}
  const account=await identity.byUid(ownerUid)
  if (account?.localId !== ownerUid || account.email !== owner.email || account.emailVerified !== true || account.disabled === true) return {accepted:true}
  // The only address sent to Firebase is the verified address of the pinned owner UID.
  await identity.sendOwnerRecovery(OWNER_RECOVERY_EMAIL,ip)
  return {accepted:true}
}
