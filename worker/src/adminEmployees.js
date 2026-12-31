import { issueTemporary, changeInitialPassword, loginPayroll, payrollValid, credentialPath, payrollPath, bootstrapPayroll, PRIMARY_OWNER_UID, nextSessionVersion, parsePayrollAccess, verifyPayrollPassword, signPayrollToken, recoverOwner, validOwnerRecoveryRequest } from './adminPayroll.js'
import { AdminError, SERVER_TIMESTAMP, firestoreAdminStore, firebaseIdentityAdmin } from './adminIdentityStore.js'

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/
const ID = /^[A-Za-z0-9_-]{1,80}$/
const UID = /^[A-Za-z0-9_-]{1,128}$/
const statusOk = value => value === 'active' || value === 'suspended'
const own = (obj,key) => Object.hasOwn(obj,key)
const invalid = () => new AdminError(400,'Datos del colaborador inválidos.')
const forbidden = () => new AdminError(403,'Operación no autorizada.')
const conflict = message => new AdminError(409,message)
const pending = () => new AdminError(503,'La solicitud requiere revisión o reintento con los mismos datos.')
const employeePath = uid => `employees/${uid}`
const operationPath = id => `adminEmployeeOperations/${id}`
const auditPath = id => `adminAudit/staff_${id}`
const normalizedEmail = email => typeof email === 'string' ? email.trim().toLowerCase() : ''

export function parseEmployeeOperation(action, input) {
  if (!input || typeof input !== 'object' || Array.isArray(input) || (typeof input.requestId !== 'string' || !UUID.test(input.requestId))) throw invalid()
  const allowed = action === 'create' ? ['requestId','displayName','role','areaId','teamId'] : action === 'update' ? ['requestId','uid','role','areaId','teamId','status','revoke'] : []
  if (!allowed.length || Object.keys(input).some(key => !allowed.includes(key))) throw invalid()
  const hasAssignments = ['role','areaId','teamId'].some(key => own(input,key))
  const assignments = {}
  if (action === 'create' || hasAssignments) {
    const {role,areaId,teamId} = input
    if (typeof role !== 'string' || !ID.test(role) || role === 'owner' || typeof areaId !== 'string' || typeof teamId !== 'string' || (areaId !== '' && !ID.test(areaId)) || (teamId !== '' && (!ID.test(teamId) || !areaId))) throw invalid()
    Object.assign(assignments,{role,areaId,teamId})
  }
  if (action === 'create') {
    const displayName = typeof input.displayName === 'string' ? input.displayName.trim() : ''
    if (!displayName || displayName.length > 100 || /[\u0000-\u001f\u007f]/.test(displayName)) throw invalid()
    return {requestId:input.requestId,displayName,...assignments}
  }
  if (typeof input.uid !== 'string' || !UID.test(input.uid) || !statusOk(input.status) || typeof input.revoke !== 'boolean') throw invalid()
  return {requestId:input.requestId,uid:input.uid,status:input.status,revoke:input.revoke,...assignments}
}

export const OWNER_CONFIRMATION_MAX_AGE_MS = 30 * 60 * 1000
export function requireOwnerClaims(claims, now = Date.now()) {
  if (!claims || claims.sub !== PRIMARY_OWNER_UID || typeof claims.email !== 'string' || claims.email_verified !== true || claims.firebase?.sign_in_provider !== 'password') throw forbidden()
  if (!Number.isSafeInteger(claims.auth_time) || claims.auth_time <= 0 || claims.auth_time * 1000 > now + 30_000) throw forbidden()
}
export function requireRecentOwnerClaims(claims, now = Date.now()) {
  requireOwnerClaims(claims,now)
  if (now - claims.auth_time * 1000 > OWNER_CONFIRMATION_MAX_AGE_MS) {
    const error = new AdminError(401,'Confirma tu identidad para autorizar esta operación.')
    error.code = 'OWNER_REAUTH_REQUIRED'
    throw error
  }
}
function assertAuthAccount(claims, account) {
  const cutoff = Number(account?.validSince || 0)
  if (!account || account.localId !== claims.sub || account.disabled === true || account.emailVerified !== true || account.email !== claims.email || !Number.isSafeInteger(cutoff) || cutoff < 0 || claims.auth_time < cutoff) throw forbidden()
}
function validSession(employee, claims) {
  if (!own(employee,'sessionRevokedAt')) return true
  return employee.sessionRevokedAt instanceof Date && Number.isFinite(employee.sessionRevokedAt.getTime()) && claims.auth_time * 1000 > employee.sessionRevokedAt.getTime()
}
export async function assertOwner(tx, claims) {
  if (claims.sub !== PRIMARY_OWNER_UID) throw forbidden()
  const actor = await tx.get(employeePath(claims.sub))
  if (!actor || actor.role !== 'owner' || actor.status !== 'active' || actor.email !== claims.email || (actor.employeeId !== undefined && actor.employeeId !== '00001') || !validSession(actor,claims)) throw forbidden()
  if (actor.employeeId !== undefined) {
    const mapping = await tx.get(payrollPath(actor.employeeId))
    if (mapping?.uid !== claims.sub || mapping.email !== actor.email) throw forbidden()
  }
}
async function validateAssignments(tx, data, requireActive = true) {
  if (typeof data.role !== 'string' || !ID.test(data.role) || data.role === 'owner') throw invalid()
  const role = await tx.get(`adminRoles/${data.role}`)
  if (!role || (requireActive && role.status !== 'active')) throw conflict('Selecciona un rol activo.')
  if (data.areaId) {
    if (!ID.test(data.areaId)) throw invalid()
    const area = await tx.get(`adminAreas/${data.areaId}`)
    if (!area || (requireActive && area.status !== 'active')) throw conflict('Selecciona un área activa.')
  }
  if (data.teamId) {
    if (!ID.test(data.teamId) || !data.areaId) throw invalid()
    const team = await tx.get(`adminTeams/${data.teamId}`)
    if (!team || team.areaId !== data.areaId || (requireActive && team.status !== 'active')) throw conflict('Selecciona un equipo válido para el área.')
  }
}
function checkOperation(op, claims, action, signature) {
  if (!op || op.actorUid !== claims.sub || op.action !== action || op.signature !== signature) throw conflict('La solicitud pertenece a otra operación. No cambies los datos de un reintento.')
}
function audit(claims, uid, action, at, event) {
  return {actorUid:claims.sub,targetCollection:'employees',targetId:uid,action,at,event}
}
function sameIdentity(account, uid, email) { return !!account && account.localId === uid && normalizedEmail(account.email) === normalizedEmail(email) }

// All operations use a reserved request identifier. No implicit adoption of an existing Firebase account.
export async function createEmployee({store, identity, customerExists, claims, input, now = () => new Date(), newUid = () => `emp_${crypto.randomUUID()}`}) {
  const {requestId,displayName,role,areaId,teamId} = input
  const signature = JSON.stringify(input), path = operationPath(requestId)
  let op = await store.transaction(async tx => {
    await assertOwner(tx,claims)
    const prior = await tx.get(path)
    if (prior) { checkOperation(prior,claims,'create',signature); return prior }
    await validateAssignments(tx,input)
    const uid = newUid()
    if (!/^emp_[0-9a-f-]{36}$/i.test(uid) || await tx.get(employeePath(uid)) || await tx.get(`customerAccounts/${uid}`) || await customerExists(uid)) throw pending()
    const counter = await tx.get('adminCounters/employees')
    if (counter?.ownerUid !== claims.sub || !Number.isSafeInteger(counter.last) || counter.last < 1 || counter.last >= 99999) throw conflict('Numeración de nómina no disponible.')
    const employeeId = String(counter.last + 1).padStart(5,'0'), email = `${crypto.randomUUID()}@staff.kyle.invalid`
    if (await tx.get(payrollPath(employeeId))) throw pending()
    const reserved = {actorUid:claims.sub,action:'create',signature,uid,employeeId,email,state:'reserved',createdAt:now()}
    tx.update('adminCounters/employees',{last:counter.last+1})
    tx.create(payrollPath(employeeId),{uid,email})
    const at=now()
    tx.create(employeePath(uid),{email,employeeId,mustChangePassword:true,sessionVersion:1,displayName,role,areaId,teamId,status:'provisioning',createdAt:at,updatedAt:at,lastAuditId:`staff_${requestId}`,provisioningRequestId:requestId})
    tx.create(auditPath(requestId),audit(claims,uid,'create',at,'employee.provision'))
    tx.create(path,reserved)
    return reserved
  })
  const {uid,email,employeeId} = op
  if (op.state === 'complete') return {uid,employeeId,alreadyCompleted:true}
  if (!['reserved','provisioned'].includes(op.state)) throw pending()
  if (op.state === 'reserved') {
    // Disabled before any employee document exists; no usable credential or customer registration window.
    let account = await identity.byUid(uid)
    if (!account) {
      if (await identity.byEmail(email)) throw conflict('El correo ya está registrado. No se vinculará una cuenta existente.')
      try { await identity.createDisabled({uid,email,displayName}) }
      catch (error) { // A lost response or concurrent retry may have created the same reserved UID.
        account = await identity.byUid(uid)
        if (!account) throw error
      }
      account = await identity.byUid(uid)
    }
    if (!sameIdentity(account,uid,email) || account.disabled !== true || account.emailVerified === true) throw pending()
    if (await customerExists(uid)) throw conflict('La identidad tiene registros comerciales. Requiere revisión.')
    op = await store.transaction(async tx => {
      await assertOwner(tx,claims)
      const current = await tx.get(path)
      checkOperation(current,claims,'create',signature)
      if (current.state !== 'reserved') return current
      const employee=await tx.get(employeePath(uid))
      if (employee?.status !== 'provisioning' || employee.provisioningRequestId !== requestId || employee.email !== email || employee.employeeId !== employeeId || await tx.get(`customerAccounts/${uid}`)) throw pending()
      tx.update(path,{state:'provisioned'})
      return {...current,state:'provisioned'}
    })
  }
  if (op.state === 'complete') return {uid,employeeId,alreadyCompleted:true}
  if (op.state !== 'provisioned') throw pending()
  return issueTemporary({store,identity,claims,uid,requestId,creation:true,signature,now,assertOwner,validateAssignments})
}

export async function updateEmployee({store,identity,claims,input,now = () => new Date()}) {
  const {requestId,uid,status,revoke} = input, signature = JSON.stringify(input), path = operationPath(requestId)
  if (uid === claims.sub) throw forbidden()
  let op = await store.transaction(async tx => {
    await assertOwner(tx,claims)
    const prior = await tx.get(path)
    if (prior) {
      checkOperation(prior,claims,'update',signature)
      // Legacy records without classification are handled conservatively.
      if (prior.requiresRecentIdentity !== false) requireRecentOwnerClaims(claims,now().getTime())
      return prior
    }
    const employee = await tx.get(employeePath(uid))
    const credential = await tx.get(credentialPath(uid))
    if (credential?.state !== 'ready') throw pending()
    if (!employee || employee.role === 'owner' || !statusOk(employee.status) || typeof employee.email !== 'string' || !payrollValid(employee.employeeId)) throw forbidden()
    const mapping = await tx.get(payrollPath(employee.employeeId))
    if (mapping?.uid !== uid || mapping.email !== employee.email) throw forbidden()
    const data = {role:employee.role,areaId:employee.areaId || '',teamId:employee.teamId || ''}
    if (own(input,'role')) Object.assign(data,{role:input.role,areaId:input.areaId,teamId:input.teamId})
    const assignmentChanged = data.role !== employee.role || data.areaId !== (employee.areaId || '') || data.teamId !== (employee.teamId || '')
    const statusChanged = status !== employee.status
    // Decide sensitivity from the authoritative employee document, inside the transaction.
    const requiresRecentIdentity = statusChanged || data.role !== employee.role || revoke === true
    if (requiresRecentIdentity) requireRecentOwnerClaims(claims,now().getTime())
    // Suspension and explicit revocation remain available if an assignment is no longer active.
    if (assignmentChanged || (statusChanged && status === 'active')) await validateAssignments(tx,data,status === 'active')
    if (!statusChanged && !assignmentChanged && !revoke) throw conflict('No hay cambios que guardar.')
    const at = now()
    // Firestore supplies the same authoritative commit timestamp for the identity and operation.
    // A manually configured future cutoff must not be decreased.
    const cutoff = employee.sessionRevokedAt instanceof Date && employee.sessionRevokedAt.getTime() > at.getTime() ? employee.sessionRevokedAt : SERVER_TIMESTAMP
    const patch = {status,updatedAt:at,lastAuditId:`staff_${requestId}`,sessionRevokedAt:cutoff,sessionVersion:nextSessionVersion(employee)}
    if (assignmentChanged) Object.assign(patch,data)
    tx.update(employeePath(uid),patch)
    tx.create(auditPath(requestId),audit(claims,uid,'update',at,statusChanged ? `employee.${status}` : assignmentChanged ? 'employee.assignment' : 'employee.revoke'))
    const committed = {actorUid:claims.sub,action:'update',signature,uid,email:employee.email,state:'committed',cutoff,createdAt:at,requiresRecentIdentity}
    tx.create(path,committed)
    return committed
  })
  if (op.cutoff === SERVER_TIMESTAMP) op = await store.transaction(async tx => { await assertOwner(tx,claims); const saved = await tx.get(path); checkOperation(saved,claims,'update',signature); return saved })
  if (op.state === 'complete') return {uid,revoked:true,alreadyCompleted:true}
  if (op.state !== 'committed' || !(op.cutoff instanceof Date)) throw pending()
  // Firestore cutoff already blocks old KYLE sessions. Firebase refresh revocation is a second step.
  try {
    const account = await identity.byUid(uid)
    if (!sameIdentity(account,uid,op.email)) throw pending()
    await identity.revoke(uid,Math.ceil(op.cutoff.getTime()/1000),account)
    await store.transaction(async tx => {
      await assertOwner(tx,claims)
      const current = await tx.get(path)
      checkOperation(current,claims,'update',signature)
      if (current.state !== 'complete') tx.update(path,{state:'complete',completedAt:now()})
    })
    return {uid,revoked:true,alreadyCompleted:false}
  } catch { return {uid,revoked:false,alreadyCompleted:false} }
}

export async function handleAdminEmployees(request,env,action,{project,authenticate,getAccessToken,checkRegistrationRateLimit,json,fail}) {
  if (env.FIREBASE_PROJECT_ID !== project || project !== 'kyle-dev-c7f69' || env.ADMIN_OWNER_UID !== PRIMARY_OWNER_UID) return fail('Entorno incorrecto',503)
  if (env.ADMIN_EMPLOYEES_ENABLED !== 'true') return fail('La gestión de identidades aún no está habilitada.',503)
  let stage = 'REQUEST'
  const safeAction = ['login','change','owner-recovery','bootstrap','reset','create','update'].includes(action) ? action : 'unknown'
  const report = error => console.warn(`[ADMIN_AUTH_REV04] ROUTE_${safeAction} ${stage} ${error instanceof AdminError ? 'ADMIN_ERROR' : error instanceof TypeError ? 'TYPE_ERROR' : error instanceof SyntaxError ? 'SYNTAX_ERROR' : 'UNEXPECTED_ERROR'}`)
  try {
    const anonymous = ['login','change','owner-recovery'].includes(action)
    const ip = request.headers.get('CF-Connecting-IP') || 'unknown'
    stage = 'RATE_LIMIT_IP'
    if (anonymous) {
      const limited = await checkRegistrationRateLimit(env,`admin-auth-ip:${ip}`)
      if (limited) return limited
    }
    stage = 'OWNER_AUTH'
    let claims
    if (!anonymous) {
      claims = await authenticate(request,true)
      requireOwnerClaims(claims)
      const limited = await checkRegistrationRateLimit(env,`admin:${claims.sub}`)
      if (limited) return limited
    }
    stage = 'REQUEST_JSON'
    let raw
    try { raw = await request.json() } catch { throw invalid() }
    if (action === 'login' || action === 'change') {
      stage = 'PAYROLL_INPUT'
      const input=parsePayrollAccess(action,raw)
      stage = 'RATE_LIMIT_PAYROLL'
      const limited=await checkRegistrationRateLimit(env,`admin-auth-payroll:${input.employeeId}`)
      if (limited) return limited
      stage = 'DATASTORE_TOKEN'
      const store=firestoreAdminStore(project,await getAccessToken(env))
      const verify=values=>verifyPayrollPassword({...values,apiKey:env.FIREBASE_AUTH_API_KEY,authenticate})
      stage = 'PAYROLL_LOGIN'
      if (action === 'login') return json(await loginPayroll({store,input,verify,sign:values=>signPayrollToken(env,values)}))
      stage = 'AUTH_SERVICE_TOKEN'
      const identity=firebaseIdentityAdmin(project,await getAccessToken(env,'https://www.googleapis.com/auth/identitytoolkit'))
      stage = 'PAYROLL_CHANGE'
      return json(await changeInitialPassword({store,identity,input,verify}))
    }
    stage = 'OWNER_RECOVERY'
    if (action === 'owner-recovery') {
      const limited=await checkRegistrationRateLimit(env,'admin-owner-recovery')
      if (limited) return limited
      // No caller-supplied recipient; preserve a generic response for valid requests.
      if (!validOwnerRecoveryRequest(raw)) throw invalid()
      try {
        const store=firestoreAdminStore(project,await getAccessToken(env))
        const identity=firebaseIdentityAdmin(project,await getAccessToken(env,'https://www.googleapis.com/auth/identitytoolkit'))
        await recoverOwner({store,identity,input:raw,ip,ownerUid:env.ADMIN_OWNER_UID})
      } catch (error) { report(error) /* Preserve generic public response. */ }
      return json({accepted:true})
    }
    stage = 'ADMIN_INPUT'
    const input = ['reset','bootstrap'].includes(action) ? raw : parseEmployeeOperation(action,raw)
    stage = 'DATASTORE_TOKEN'
    const store = firestoreAdminStore(project,await getAccessToken(env))
    stage = 'AUTH_SERVICE_TOKEN'
    const identity = firebaseIdentityAdmin(project,await getAccessToken(env,'https://www.googleapis.com/auth/identitytoolkit'))
    stage = 'OWNER_ACCOUNT'
    assertAuthAccount(claims,await identity.byUid(claims.sub))
    stage = 'ADMIN_OPERATION'
    if (action === 'bootstrap') {
      if (!input || typeof input !== 'object' || Array.isArray(input) || Object.keys(input).length !== 0) throw invalid()
      return json(await bootstrapPayroll({store,claims,assertOwner}))
    }
    if (action === 'reset') {
      if (!input || typeof input !== 'object' || Array.isArray(input) || Object.keys(input).length !== 2 || typeof input.uid !== 'string' || !UID.test(input.uid) || typeof input.requestId !== 'string' || !UUID.test(input.requestId)) throw invalid()
      // Authorize inside the credential-lock transaction, never after a password write.
      return json(await issueTemporary({store,identity,claims,uid:input.uid,requestId:input.requestId,assertOwner,authorizePrepare:requireRecentOwnerClaims}))
    }
    const customerExists = async uid => {
      const a = await env.DB.prepare('SELECT firebase_uid FROM customer_ids WHERE firebase_uid = ?').bind(uid).first()
      const b = await env.DB.prepare('SELECT firebase_uid FROM pending_registrations WHERE firebase_uid = ?').bind(uid).first()
      return !!(a || b)
    }
    const result = action === 'create' ? await createEmployee({store,identity,customerExists,claims,input}) : await updateEmployee({store,identity,claims,input})
    return json(result,action === 'create' && !result.alreadyCompleted ? 201 : 200)
  } catch (error) {
    report(error)
    if (error instanceof AdminError && error.code === 'OWNER_REAUTH_REQUIRED') return json({error:error.message,code:error.code},401)
    if (error instanceof AdminError) return fail(error.message,error.status)
    return fail('No se pudo completar la operación. Conserva la solicitud y contacta a Administración.',503)
  }
}
