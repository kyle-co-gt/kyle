// Privileged adapters. No token, password or upstream response is returned to the browser.
export class AdminError extends Error {
  constructor(status, message) { super(message); this.status = status }
}
const unavailable = () => new AdminError(503, 'No se pudo completar la operación. Conserva la solicitud y vuelve a intentar.')
export const SERVER_TIMESTAMP = Symbol('server timestamp')
// Only fixed operation labels and numeric HTTP status are logged, never URLs or bodies.
async function observedCall(stage, run) {
  try { return await run() } catch (error) {
    console.warn(`[ADMIN_AUTH_REV04] ${stage}_EXCEPTION`)
    throw error
  }
}
function providerStatus(stage, status) {
  console.warn(`[ADMIN_AUTH_REV04] ${stage}_HTTP_${Number.isInteger(status) && status >= 100 && status <= 599 ? status : 'UNKNOWN'}`)
}
const validPath = path => /^[A-Za-z0-9_-]{1,80}\/[A-Za-z0-9_-]{1,128}$/.test(path)
function encode(value) {
  if (value instanceof Date) return { timestampValue: value.toISOString() }
  if (typeof value === 'string') return { stringValue: value }
  if (typeof value === 'boolean') return { booleanValue: value }
  if (Number.isSafeInteger(value)) return { integerValue: String(value) }
  if (Array.isArray(value)) return { arrayValue: { values: value.map(encode) } }
  throw new TypeError('Unsupported Firestore value')
}
function decode(value) {
  if (Object.hasOwn(value,'stringValue')) return value.stringValue
  if (Object.hasOwn(value,'timestampValue')) return new Date(value.timestampValue)
  if (Object.hasOwn(value,'booleanValue')) return value.booleanValue
  if (Object.hasOwn(value,'integerValue')) return Number(value.integerValue)
  if (Object.hasOwn(value,'arrayValue')) return (value.arrayValue.values || []).map(decode)
  return null
}
const fields = data => Object.fromEntries(Object.entries(data).filter(([,value]) => value !== SERVER_TIMESTAMP).map(([key,value]) => [key,encode(value)]))
function writeDocument(name,data,exists) {
  const normal = Object.keys(data).filter(key => data[key] !== SERVER_TIMESTAMP)
  const transforms = Object.keys(data).filter(key => data[key] === SERVER_TIMESTAMP).map(fieldPath => ({fieldPath,setToServerValue:'REQUEST_TIME'}))
  return {update:{name,fields:fields(data)},...(exists ? {updateMask:{fieldPaths:normal}} : {}),...(transforms.length ? {updateTransforms:transforms} : {}),currentDocument:{exists}}
}
const unpack = doc => Object.fromEntries(Object.entries(doc.fields || {}).map(([key,value]) => [key,decode(value)]))

export function firestoreAdminStore(project, token, transport = fetch) {
  const database = `projects/${project}/databases/(default)`
  const base = `https://firestore.googleapis.com/v1/${database}/documents`
  const headers = {Authorization:`Bearer ${token}`,'Content-Type':'application/json'}
  async function call(suffix, body, missing = false) {
    const stage = suffix === ':beginTransaction' ? 'FIRESTORE_BEGIN' : suffix === ':commit' ? 'FIRESTORE_COMMIT' : suffix === ':rollback' ? 'FIRESTORE_ROLLBACK' : 'FIRESTORE_READ'
    const response = await observedCall(stage, () => transport(`${base}${suffix}`, {headers, ...(body === undefined ? {} : {method:'POST',body:JSON.stringify(body)})}))
    if (missing && response.status === 404) return null
    if (!response.ok) providerStatus(stage,response.status)
    if (response.status === 409) throw new AdminError(409, 'La información cambió. Vuelve a intentar la misma solicitud.')
    if (!response.ok) throw unavailable()
    return observedCall(`${stage}_JSON`, () => response.json())
  }
  function documentName(path) { if (!validPath(path)) throw new TypeError('Invalid document path'); return `${database}/documents/${path}` }
  return {
    async transaction(run) {
      const {transaction} = await call(':beginTransaction',{})
      if (typeof transaction !== 'string' || !transaction) throw unavailable()
      const writes = []
      let committed = false
      const tx = {
        async get(path) {
          documentName(path)
          if (writes.length) throw new TypeError('Reads must precede writes')
          const doc = await call(`/${path}?transaction=${encodeURIComponent(transaction)}`,undefined,true)
          return doc ? unpack(doc) : null
        },
        create(path,data) { writes.push(writeDocument(documentName(path),data,false)) },
        update(path,data) { writes.push(writeDocument(documentName(path),data,true)) },
      }
      try {
        const result = await run(tx)
        if (writes.length) { await call(':commit',{transaction,writes}); committed = true }
        return result
      } finally {
        if (!committed) { try { await call(':rollback',{transaction}) } catch { /* timeout/aborted transaction; never retry writes automatically */ } }
      }
    },
  }
}

export function firebaseIdentityAdmin(project, token, transport = fetch) {
  const base = `https://identitytoolkit.googleapis.com/v1/projects/${project}/accounts`
  const headers = {Authorization:`Bearer ${token}`,'Content-Type':'application/json'}
  async function call(suffix, body) {
    const stage = suffix === ':lookup' ? 'AUTH_ADMIN_LOOKUP' : suffix === ':update' ? 'AUTH_ADMIN_UPDATE' : suffix === ':sendOobCode' ? 'AUTH_ADMIN_RECOVERY' : 'AUTH_ADMIN_CREATE'
    const response = await observedCall(stage, () => transport(`${base}${suffix}`,{method:'POST',headers,body:JSON.stringify(body)}))
    if (!response.ok) {
      providerStatus(stage,response.status)
      const detail = await response.json().catch(() => ({}))
      if (response.status === 400 && ['EMAIL_EXISTS','DUPLICATE_LOCAL_ID'].includes(detail?.error?.message)) throw new AdminError(409,'El correo o identificador ya existe. No se vinculará una cuenta existente.')
      throw unavailable()
    }
    return observedCall(`${stage}_JSON`, () => response.json())
  }
  async function lookup(body) {
    const result = await call(':lookup',body)
    if (result.users != null && (!Array.isArray(result.users) || result.users.length > 1)) throw unavailable()
    return result.users?.[0] || null
  }
  return {
    byUid: uid => lookup({localId:[uid]}),
    byEmail: email => lookup({email:[email]}),
    async createDisabled({uid,email,displayName}) {
      const result = await call('',{localId:uid,email,displayName,password:`${crypto.randomUUID()}${crypto.randomUUID()}aA1!`,disabled:true,emailVerified:false})
      if (result.localId !== uid) throw unavailable()
    },
    async setPassword(uid,password,enable = false) {
      const result = await call(':update',{localId:uid,password,...(enable ? {disableUser:false} : {})})
      if (result.localId !== uid) throw unavailable()
    },
    async sendOwnerRecovery(email, ip) {
      // Explicit target project and privileged permission; never return an OOB link.
      if (typeof ip !== 'string' || !ip || ip.length > 64) throw unavailable()
      await call(':sendOobCode',{requestType:'PASSWORD_RESET',email,userIp:ip,returnOobLink:false})
    },
    async enable(uid) {
      const result = await call(':update',{localId:uid,disableUser:false})
      if (result.localId !== uid) throw unavailable()
    },
    async revoke(uid, minimumSeconds, account) {
      // Never intentionally move Firebase's cutoff backwards. Firestore remains the authoritative KYLE cutoff.
      const previous = Number(account.validSince || 0)
      if (!Number.isSafeInteger(previous) || previous < 0) throw unavailable()
      const result = await call(':update',{localId:uid,validSince:String(Math.max(previous,minimumSeconds))})
      if (result.localId !== uid) throw unavailable()
    },
  }
}
