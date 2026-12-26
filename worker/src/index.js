import { createRemoteJWKSet, jwtVerify, SignJWT, importPKCS8 } from 'jose'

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
async function getAccessToken(env) {
  if (!env.GOOGLE_CLIENT_EMAIL || !env.GOOGLE_PRIVATE_KEY) throw new Error('Faltan secretos de servicio')
  const key=await importPKCS8(env.GOOGLE_PRIVATE_KEY.replace(/\\n/g,'\n'),'RS256')
  const now=Math.floor(Date.now()/1000)
  const assertion=await new SignJWT({scope:'https://www.googleapis.com/auth/datastore'})
    .setProtectedHeader({alg:'RS256',typ:'JWT'}).setIssuer(env.GOOGLE_CLIENT_EMAIL)
    .setSubject(env.GOOGLE_CLIENT_EMAIL).setAudience('https://oauth2.googleapis.com/token')
    .setIssuedAt(now).setExpirationTime(now+3600).sign(key)
  const response=await fetch('https://oauth2.googleapis.com/token',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:new URLSearchParams({grant_type:'urn:ietf:params:oauth:grant-type:jwt-bearer',assertion})})
  if (!response.ok) throw new Error('No se pudo autenticar con Firestore')
  return (await response.json()).access_token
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
function isVerifiedCustomer(claims) { return !!claims && typeof claims.sub === 'string' && !!claims.sub && typeof claims.email === 'string' && !!claims.email && claims.email_verified === true && claims.firebase?.sign_in_provider !== 'anonymous' }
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
async function register(request,env) {
  if(env.FIREBASE_PROJECT_ID!==PROJECT) return fail('Configuración de entorno inválida',500)
  const authorization=request.headers.get('Authorization')||''
  if(!authorization.startsWith('Bearer ')) return fail('Inicia sesión',401)
  let claims
  try {
    const verified=await jwtVerify(authorization.slice(7),jwks,{issuer:`https://securetoken.google.com/${PROJECT}`,audience:PROJECT,algorithms:['RS256']})
    claims=verified.payload
    if (!isVerifiedCustomer(claims)) throw Error('Invalid user')
  } catch {return fail('Sesión inválida o expirada',401)}
  const rateLimitResponse = await checkRegistrationRateLimit(env, claims.sub)
  if (rateLimitResponse) return rateLimitResponse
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
    const cors=origin && allowed.has(origin) ? {'Access-Control-Allow-Origin':origin,'Vary':'Origin','Access-Control-Allow-Methods':'POST,OPTIONS','Access-Control-Allow-Headers':'Authorization,Content-Type'} : {}
    if(request.method==='OPTIONS' && url.pathname==='/register') return new Response(null,{status:204,headers:cors})
    if(request.method==='GET' && url.pathname==='/health') return json({status:'ok',environment:'dev'})
    if(url.pathname!=='/register' || request.method!=='POST') return fail('Ruta no disponible',404)
    const length = Number(request.headers.get('content-length') || 0)
    if (!Number.isFinite(length) || length > MAX_BODY_BYTES) return fail('Solicitud demasiado grande',413)
    if (request.body) {
      const bytes = new Uint8Array(await request.arrayBuffer())
      if (bytes.byteLength > MAX_BODY_BYTES) return fail('Solicitud demasiado grande',413)
      request = new Request(request, {body: bytes})
    }
    const response=await register(request,env)
    const headers=new Headers(response.headers)
    for(const [key,value] of Object.entries(cors)) headers.set(key,value)
    return new Response(response.body,{status:response.status,headers})
  }
}

export const __test = { checkRegistrationRateLimit, isVerifiedCustomer, secureRandomInt, normalize, firestoreCreate, firestoreProfileGet, firestoreCreateProfile }
