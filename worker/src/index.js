import { createRemoteJWKSet, jwtVerify, SignJWT, importPKCS8 } from 'jose'
import { handleAdminEmployees } from './adminEmployees.js'

const PROJECT = 'kyle-dev-c7f69'
const MAX_BODY_BYTES = 16_000
const jwks = createRemoteJWKSet(new URL('https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com'))
const types = {
  POD: ['businessName','businessType','socialLink','productDescription'],
  MAY: ['businessName','buyerType','productInterest','estimatedVolume'],
  DRP: ['businessName','salesChannel','experience','categoryInterest'],
}
const optional = new Set(['socialLink','experience','phone'])
const json = (body, status=200) => new Response(JSON.stringify(body), {status,headers:{'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store'}})
const fail = (message,status=400) => json({error:message},status)
function normalize(input,keys,limits={}) {
  if (!input || typeof input !== 'object' || Array.isArray(input) || Object.keys(input).some(k=>!keys.includes(k))) throw new Error('Campos inválidos')
  const out={}
  for (const key of keys) {
    if (input[key] != null && typeof input[key] !== 'string') throw new Error('Tipo de campo inválido')
    const value=(input[key]||'').trim()
    if (value.length>(limits[key]||120) || (!optional.has(key)&&!value)) throw new Error('Campo requerido o demasiado largo')
    out[key]=value
  }
  return out
}
const sv = value => ({stringValue:value})
const ts = () => ({timestampValue:new Date().toISOString()})
function documentFields(data) {return Object.fromEntries(Object.entries(data).map(([k,v])=>[k,sv(v)]))}
async function getAccessToken(env, scope = 'https://www.googleapis.com/auth/datastore') {
  if (!['https://www.googleapis.com/auth/datastore','https://www.googleapis.com/auth/identitytoolkit'].includes(scope)) throw new Error('Scope inválido')
  const forAuth = scope === 'https://www.googleapis.com/auth/identitytoolkit'
  const clientEmail = forAuth ? env.GOOGLE_AUTH_CLIENT_EMAIL : env.GOOGLE_CLIENT_EMAIL
  const privateKey = forAuth ? env.GOOGLE_AUTH_PRIVATE_KEY : env.GOOGLE_PRIVATE_KEY
  const label = forAuth ? 'AUTH_OAUTH' : 'DATASTORE_OAUTH'
  let stage = 'SECRET_CHECK'
  try {
  if (!clientEmail || !privateKey) throw new Error('Faltan secretos de servicio')
  stage = 'KEY_IMPORT'
  const key=await importPKCS8(privateKey.replace(/\\n/g,'\n'),'RS256')
  const now=Math.floor(Date.now()/1000)
  stage = 'ASSERTION_SIGN'
  const assertion=await new SignJWT({scope})
    .setProtectedHeader({alg:'RS256',typ:'JWT'}).setIssuer(clientEmail)
    .setSubject(clientEmail).setAudience('https://oauth2.googleapis.com/token')
    .setIssuedAt(now).setExpirationTime(now+3600).sign(key)
  stage = 'TOKEN_TRANSPORT'
  const response=await fetch('https://oauth2.googleapis.com/token',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:new URLSearchParams({grant_type:'urn:ietf:params:oauth:grant-type:jwt-bearer',assertion})})
  stage = 'TOKEN_HTTP'
  if (!response.ok) { console.warn(`[ADMIN_AUTH_REV04] ${label}_HTTP_${response.status}`); throw new Error('No se pudo autenticar con Firestore') }
  stage = 'TOKEN_JSON'
  const token = (await response.json()).access_token
  if (typeof token !== 'string' || !token) throw new Error('Token de servicio no disponible')
  return token
  } catch (error) { console.warn(`[ADMIN_AUTH_REV04] ${label}_${stage}_FAILED`); throw error }
}
async function employeeExists(token, uid) {
  const url=`https://firestore.googleapis.com/v1/projects/${PROJECT}/databases/(default)/documents/employees/${encodeURIComponent(uid)}`
  const response=await fetch(url,{headers:{Authorization:`Bearer ${token}`}})
  if (response.status===404) return false
  if (!response.ok) throw new Error('No se pudo comprobar la identidad interna')
  return true
}
async function customerIdentityGate(env, uid) {
  try {
    return await employeeExists(await getAccessToken(env), uid)
      ? fail('Cuenta interna no admitida en el registro comercial',403) : null
  } catch { return fail('No se pudo comprobar la identidad',503) }
}
async function firestoreGet(env,token,uid) {
  const url=`https://firestore.googleapis.com/v1/projects/${PROJECT}/databases/(default)/documents/customerAccounts/${encodeURIComponent(uid)}`
  const r=await fetch(url,{headers:{Authorization:`Bearer ${token}`}})
  if(r.status===404) return null
  if(!r.ok) throw new Error('No se pudo consultar Firestore')
  return await r.json()
}
async function firestoreProfileGet(token,uid,type) {
  const url=`https://firestore.googleapis.com/v1/projects/${PROJECT}/databases/(default)/documents/customerAccounts/${encodeURIComponent(uid)}/commercialProfiles/${type}`
  const r=await fetch(url,{headers:{Authorization:`Bearer ${token}`}})
  if(r.status===404) return null
  if(!r.ok) throw new Error('No se pudo consultar el perfil comercial')
  return r.json()
}
async function firestoreCreateProfile(token,uid,type,commercial) {
  const name=`projects/${PROJECT}/databases/(default)/documents/customerAccounts/${uid}/commercialProfiles/${type}`
  const time=ts()
  const writes=[{update:{name,fields:{...documentFields({...commercial,type,status:'active'}),createdAt:time,updatedAt:time}},currentDocument:{exists:false}}]
  const r=await fetch(`https://firestore.googleapis.com/v1/projects/${PROJECT}/databases/(default)/documents:commit`,{method:'POST',headers:{Authorization:`Bearer ${token}`,'Content-Type':'application/json'},body:JSON.stringify({writes})})
  if (r.ok) return
  const detail=await r.json().catch(()=>({}))
  if (r.status===409 || detail?.error?.status==='ALREADY_EXISTS' || detail?.error?.status==='FAILED_PRECONDITION') return
  throw new Error(`Firestore rechazó la recuperación del perfil (${r.status})`)
}
async function firestoreCreate(env,token,uid,id,type,personal,commercial) {
  const base=`projects/${PROJECT}/databases/(default)/documents/customerAccounts/${uid}`
  const time=ts()
  const writes=[
    {update:{name:base,fields:{...documentFields({...personal,customerId:id,modality:type}),createdAt:time,updatedAt:time}},currentDocument:{exists:false}},
    {update:{name:`${base}/commercialProfiles/${type}`,fields:{...documentFields({...commercial,type,status:'active'}),createdAt:time,updatedAt:time}},currentDocument:{exists:false}},
  ]
  const r=await fetch(`https://firestore.googleapis.com/v1/projects/${PROJECT}/databases/(default)/documents:commit`,{method:'POST',headers:{Authorization:`Bearer ${token}`,'Content-Type':'application/json'},body:JSON.stringify({writes})})
  if(!r.ok) {
    const detail=await r.json().catch(()=>({}))
    if (r.status===409 || detail?.error?.status==='ALREADY_EXISTS' || detail?.error?.status==='FAILED_PRECONDITION') return {conflict:true}
    throw new Error(`Firestore rechazó la escritura (${r.status})`)
  }
  return {conflict:false}
}
function secureRandomInt(max) {
  const limit = Math.floor(0x100000000 / max) * max
  const bytes = new Uint32Array(1)
  do { crypto.getRandomValues(bytes) } while (bytes[0] >= limit)
  return bytes[0] % max
}
function isReservedEmployeeIdentity(claims) { return typeof claims?.sub === 'string' && claims.sub.startsWith('emp_') || typeof claims?.email === 'string' && claims.email.toLowerCase().endsWith('@staff.kyle.invalid') }
function isVerifiedCustomer(claims) { return !isReservedEmployeeIdentity(claims) && !!claims && typeof claims.sub === 'string' && !!claims.sub && typeof claims.email === 'string' && !!claims.email && claims.email_verified === true && claims.firebase?.sign_in_provider !== 'anonymous' }
async function checkRegistrationRateLimit(env, uid) {
  try {
    const result = await env.REGISTER_RATE_LIMIT.limit({key: uid})
    if (result.success !== true) {
      return json({error:'Demasiadas solicitudes. Intenta nuevamente en un minuto.'},429)
    }
    return null
  } catch (error) {
    console.error('Rate limit unavailable', error)
    return fail('Servicio temporalmente no disponible',503)
  }
}
async function authenticate(request, requireVerified = false) {
  const authorization = request.headers.get('Authorization') || ''
  if (!authorization.startsWith('Bearer ')) return null
  try {
    const {payload} = await jwtVerify(authorization.slice(7), jwks, {
      issuer: `https://securetoken.google.com/${PROJECT}`, audience: PROJECT, algorithms: ['RS256'],
    })
    if (!payload.sub || !payload.email || payload.firebase?.sign_in_provider === 'anonymous') return null
    if (requireVerified && !isVerifiedCustomer(payload)) return null
    return payload
  } catch { return null }
}
async function pendingRegistration(request, env, action) {
  if (env.FIREBASE_PROJECT_ID !== PROJECT) return fail('Entorno incorrecto', 500)
  const claims = await authenticate(request, action === 'activate')
  if (!claims) return fail(action === 'activate' ? 'Verifica tu correo e inicia sesión' : 'Inicia sesión', 401)
  if (isReservedEmployeeIdentity(claims)) return fail('Cuenta interna no admitida en el registro comercial',403)
  const limited = await checkRegistrationRateLimit(env, claims.sub)
  if (limited) return limited
  const uid = claims.sub
  const identityGate = await customerIdentityGate(env, uid)
  if (identityGate) return identityGate
  if (action === 'get') {
    const row = await env.DB.prepare('SELECT modality, personal_json, commercial_json, expires_at FROM pending_registrations WHERE firebase_uid = ?').bind(uid).first()
    if (!row) return fail('No hay una solicitud pendiente', 404)
    if (row.expires_at < Date.now()) return fail('La solicitud ha vencido; contacta soporte para recuperar tu cuenta', 410)
    return json({type: row.modality, personal: JSON.parse(row.personal_json), commercial: JSON.parse(row.commercial_json)})
  }
  if (action === 'create') {
    if (claims.email_verified) return fail('Esta ruta es solo para registros nuevos pendientes', 409)
    let data
    try { data = await request.json() } catch { return fail('JSON inválido') }
    if (!data || !Object.hasOwn(types, data.type)) return fail('Modalidad inválida')
    let personal, commercial
    try {
      personal = normalize(data.personal, ['firstName','lastName','phone'], {firstName:80,lastName:80,phone:24})
      commercial = normalize(data.commercial, types[data.type])
    } catch (error) { return fail(error.message) }
    const existing = await env.DB.prepare('SELECT modality FROM customer_ids WHERE firebase_uid = ?').bind(uid).first()
    if (existing) return fail('Esta cuenta ya tiene modalidad', 409)
    const pending = await env.DB.prepare('SELECT modality FROM pending_registrations WHERE firebase_uid = ?').bind(uid).first()
    if (pending && pending.modality !== data.type) return fail('La modalidad elegida no puede cambiarse', 409)
    await env.DB.prepare(`INSERT INTO pending_registrations (firebase_uid, modality, personal_json, commercial_json, expires_at)
      VALUES (?, ?, ?, ?, ?) ON CONFLICT(firebase_uid) DO UPDATE SET
      personal_json=excluded.personal_json, commercial_json=excluded.commercial_json,
      expires_at=excluded.expires_at`).bind(uid, data.type, JSON.stringify(personal), JSON.stringify(commercial), Date.now()+30*86400000).run()
    return json({status:'pending', modality:data.type}, 201)
  }
  const row = await env.DB.prepare('SELECT modality, personal_json, commercial_json, expires_at FROM pending_registrations WHERE firebase_uid = ?').bind(uid).first()
  if (!row) return fail('No existe una solicitud pendiente; contacta soporte', 404)
  if (row.expires_at < Date.now()) return fail('Solicitud vencida; contacta soporte', 410)
  const synthetic = new Request(request.url, {method:'POST',headers:request.headers,
    body:JSON.stringify({type:row.modality,personal:JSON.parse(row.personal_json),commercial:JSON.parse(row.commercial_json)})})
  const result = await register(synthetic, env, true)
  if (result.ok) await env.DB.prepare('DELETE FROM pending_registrations WHERE firebase_uid = ?').bind(uid).run()
  return result
}

async function register(request,env, skipRateLimit = false) {
  if(env.FIREBASE_PROJECT_ID!==PROJECT) return fail('Configuración de entorno inválida',500)
  const authorization=request.headers.get('Authorization')||''
  if(!authorization.startsWith('Bearer ')) return fail('Inicia sesión',401)
  let claims
  try {
    const verified=await jwtVerify(authorization.slice(7),jwks,{issuer:`https://securetoken.google.com/${PROJECT}`,audience:PROJECT,algorithms:['RS256']})
    claims=verified.payload
    if (!isVerifiedCustomer(claims)) throw Error('Invalid user')
  } catch {return fail('Sesión inválida o expirada',401)}
  if (!skipRateLimit) {
    const rateLimitResponse = await checkRegistrationRateLimit(env, claims.sub)
    if (rateLimitResponse) return rateLimitResponse
  }
  let payload
  try {payload=await request.json()} catch {return fail('JSON inválido')}
  const type=payload?.type
  if(!Object.hasOwn(types,type)) return fail('Modalidad inválida')
  let personal,commercial
  try {
    personal=normalize(payload.personal,['firstName','lastName','phone'],{firstName:80,lastName:80,phone:24})
    commercial=normalize(payload.commercial,types[type])
  } catch(e) {return fail(e.message)}
  const uid=claims.sub
  const identityGate=await customerIdentityGate(env, uid)
  if (identityGate) return identityGate
  // D1's UNIQUE(firebase_uid) makes repeated calls idempotent, even if Firestore failed previously.
  let existing=await env.DB.prepare('SELECT customer_id, modality, status FROM customer_ids WHERE firebase_uid = ?').bind(uid).first()
  if(existing && existing.modality!==type) return fail('La modalidad de esta cuenta es permanente',409)
  let id=existing?.customer_id
  if(!id) {
    for(let i=0;i<200;i++) {
      const candidate=String(secureRandomInt(100000)).padStart(5,'0')
      const result=await env.DB.prepare('INSERT OR IGNORE INTO customer_ids (customer_id,firebase_uid,modality,status) VALUES (?,?,?,?)').bind(candidate,uid,type,'reserved').run()
      if(result.meta.changes===1) {id=candidate;break}
      existing=await env.DB.prepare('SELECT customer_id, modality FROM customer_ids WHERE firebase_uid = ?').bind(uid).first()
      if(existing) {if(existing.modality!==type) return fail('Modalidad fija',409);id=existing.customer_id;break}
    }
  }
  if(!id) return fail('No hay identificadores disponibles',503)
  // No D1/Firestore distributed transaction exists: keep reservation permanently and reconcile on retries.
  try {
    const token=await getAccessToken(env)
    const found=await firestoreGet(env,token,uid)
    if(found) {
      if(found.fields?.customerId?.stringValue!==id || found.fields?.modality?.stringValue!==type) return fail('La cuenta ya tiene datos incompatibles; requiere revisión',409)
      const oldProfile = await firestoreProfileGet(token,uid,type)
      if (!oldProfile) await firestoreCreateProfile(token,uid,type,commercial)
    } else {
      const result=await firestoreCreate(env,token,uid,id,type,personal,commercial)
      if(result.conflict) {
        const again=await firestoreGet(env,token,uid)
        if(again?.fields?.customerId?.stringValue!==id || again?.fields?.modality?.stringValue!==type) return fail('Conflicto al registrar la cuenta',409)
      }
    }
    const profile = await firestoreProfileGet(token,uid,type)
    if (!profile || profile.fields?.type?.stringValue !== type || profile.fields?.status?.stringValue !== 'active') {
      throw new Error('Perfil comercial incompleto o incompatible; requiere revisión')
    }
    await env.DB.prepare("UPDATE customer_ids SET status = 'active' WHERE firebase_uid = ? AND customer_id = ?").bind(uid,id).run()
    return json({customerId:id,modality:type,alreadyRegistered:!!existing})
  } catch(e) {console.error('Registration pending',e.message);return fail('Registro pendiente de completar. Conserva tu cuenta y contacta soporte.',503)}
}
export default {
  async fetch(request,env) {
    const url=new URL(request.url)
    const origin=request.headers.get('Origin')
    const allowed=new Set(['http://localhost:5173','http://127.0.0.1:5173',...(env.ALLOWED_ORIGINS||'').split(',').map(s=>s.trim()).filter(Boolean)])
    const cors=origin && allowed.has(origin) ? {'Access-Control-Allow-Origin':origin,'Vary':'Origin','Access-Control-Allow-Methods':'GET,POST,OPTIONS','Access-Control-Allow-Headers':'Authorization,Content-Type'} : {}
    const adminAction = ['/admin/employees/create','/admin/employees/update','/admin/employees/reset','/admin/employees/bootstrap','/admin/employees/login','/admin/employees/change','/admin/employees/owner-recovery'].includes(url.pathname) ? url.pathname.split('/').at(-1) : null
    if(adminAction && origin && !allowed.has(origin)) return fail('Origen no autorizado',403)
    if(request.method==='OPTIONS' && (adminAction || ['/register','/registration/pending','/registration/activate'].includes(url.pathname))) return new Response(null,{status:204,headers:cors})
    if(request.method==='GET' && url.pathname==='/health') return json({status:'ok',environment:'dev'})
    const isPending = url.pathname === '/registration/pending'
    const isActivate = url.pathname === '/registration/activate'
    if (!((adminAction && request.method === 'POST') || (url.pathname === '/register' && request.method === 'POST') ||
      (isPending && ['GET','POST'].includes(request.method)) ||
      (isActivate && request.method === 'POST'))) return fail('Ruta no disponible',404)
    const length = Number(request.headers.get('content-length') || 0)
    if (!Number.isFinite(length) || length > MAX_BODY_BYTES) return fail('Solicitud demasiado grande',413)
    if (request.body) {
      const bytes = new Uint8Array(await request.arrayBuffer())
      if (bytes.byteLength > MAX_BODY_BYTES) return fail('Solicitud demasiado grande',413)
      request = new Request(request, {body: bytes})
    }
    const response = adminAction ? await handleAdminEmployees(request,env,adminAction,{project:PROJECT,authenticate,getAccessToken,checkRegistrationRateLimit,json,fail}) : isPending ? await pendingRegistration(request,env,request.method === 'GET' ? 'get' : 'create') : isActivate ? await pendingRegistration(request,env,'activate') : await register(request,env)
    const headers=new Headers(response.headers)
    for(const [key,value] of Object.entries(cors)) headers.set(key,value)
    return new Response(response.body,{status:response.status,headers})
  }
}

export const __test = { employeeExists, checkRegistrationRateLimit, isVerifiedCustomer, secureRandomInt, normalize, firestoreCreate, firestoreProfileGet, firestoreCreateProfile }
