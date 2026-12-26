import './styles/main.scss'
import '@fortawesome/fontawesome-free/css/all.min.css'
import { auth } from './firebase.js'
import { escapeHtml } from './utils/escapeHtml.js'
import { errorMessages } from './app/authErrors.js'
import { registrationType, slugByType, isPublicRoute, profileLabels, profileDescriptions, profileIcons, profileFields, optionalFields } from './app/registrationConfig.js'
import {
  onAuthStateChanged, createUserWithEmailAndPassword,
  signInWithEmailAndPassword, signInWithPopup, GoogleAuthProvider,
  sendPasswordResetEmail, signOut, sendEmailVerification, applyActionCode, checkActionCode,
} from 'firebase/auth'
import { loadCustomerAccount, saveCustomerAccount } from './services/customerAccount.js'
import { PROFILE_TYPES, loadCommercialProfiles } from './services/commercialProfiles.js'
import { createPendingRegistration, getPendingRegistration, activatePendingRegistration } from './services/registration.js'

const root = document.querySelector('#app')
const googleProvider = new GoogleAuthProvider()
let currentUser = null
let authReady = false
let busy = false
let notice = ''
let noticeType = 'info'
let account = null
let accountLoading = false
let accountError = ''
let accountRequest = 0
let profiles = {}
let profilesLoading = false
let profilesError = ''
let wizardStep = 0
let wizardType = null
let wizardData = {}
let wizardErrors = {}

const route = () => window.location.pathname || '/'
const navigate = (path, { preserveNotice = false } = {}) => {
  if (path !== route() && !path.startsWith('/registro/')) { wizardStep = 0; wizardType = null; wizardData = {}; wizardErrors = {} }
  if (window.location.pathname !== path) window.history.pushState({}, '', path)
  if (!preserveNotice) notice = ''
  render()
}

function showError(error) {
  noticeType = 'error'
  notice = errorMessages[error?.code] || (error?.message && !String(error.message).includes('Firebase:') ? error.message : 'No se pudo completar la operación. Intenta de nuevo.')
  console.error('[KYLE Auth]', error?.code || 'unknown')
  render()
}
function setNotice(message, type = 'info') { notice = message; noticeType = type; render() }
function input(name, label, type = 'text', autocomplete = '') {
  return `<label class="field"><span>${label}</span><input name="${name}" type="${type}" autocomplete="${autocomplete}" required ${type === 'password' ? 'minlength="6"' : ''} /></label>`
}
function shell(content, compact = false) {
  root.innerHTML = `<div class="layout"><aside class="brand-panel"><div class="brand-mark">KYLE</div><div class="brand-message"><h1>Una nueva forma de crear y operar.</h1><p>Producción textil, marcas y comercio en un mismo lugar.</p></div></aside><main class="main-panel"><header class="topbar"><a class="wordmark" href="/" aria-label="KYLE inicio">KYLE<span>®</span></a></header><div class="content ${compact ? 'content-wide' : ''}">${content}</div></main></div>`
}
function message() { return notice ? `<div role="status" class="alert ${noticeType}">${escapeHtml(notice)}</div>` : '' }
function render() {
  if (!authReady) { shell('<div class="loading">Comprobando sesión…</div>'); return }
  const path = route()
  if (!currentUser && !isPublicRoute(path)) { navigate('/login'); return }
  if (currentUser && path.startsWith('/registro/')) { navigate('/verificacion-pendiente'); return }
  if (path === '/verificar') {
    shell(`<div class="auth-card verify-card"><p class="eyebrow">SEGURIDAD KYLE</p><h2>Confirma tu correo.</h2><p class="sub">Estamos validando tu enlace de forma segura.</p>${message()}<div class="loading" id="verification-status">Procesando verificación…</div><p class="switch"><a href="/login">Volver a KYLE</a></p></div>`)
    return
  }
  if (path === '/verificacion-pendiente' || (path === '/panel' && currentUser && !account?.customerId && !accountLoading)) {
    const verified = Boolean(currentUser?.emailVerified)
    shell(`<div class="auth-card verify-card"><div class="verify-symbol"><i class="fa-solid ${verified ? 'fa-circle-check' : 'fa-envelope-open-text'}"></i></div><p class="eyebrow">REGISTRO KYLE · ${verified ? 'ACTIVACIÓN' : 'VERIFICACIÓN'}</p><h2>${verified ? 'Tu correo está confirmado.' : 'Revisa tu correo.'}</h2><p class="sub">${verified ? 'Ya podemos activar tu cuenta comercial con la modalidad que elegiste.' : 'Enviamos un enlace de verificación a tu correo. Revisa también Spam o Promociones.'}</p><p class="verify-address">${escapeHtml(currentUser?.email || '')}</p>${message()}<button type="button" class="primary full" data-action="${verified ? 'activate-pending' : 'refresh-verification'}" ${busy ? 'disabled' : ''}>${verified ? 'Activar mi cuenta KYLE' : 'Ya verifiqué mi correo'}</button>${!verified ? '<button type="button" class="secondary full" data-action="verify">Reenviar correo</button>' : ''}<p class="switch"><a href="/login">Ingresar con otra cuenta</a> · <a href="/clientes">Conocer modalidades</a></p></div>`, true)
    return
  }
  if (path === '/clientes' || path === '/modalidades') {
    const cards = PROFILE_TYPES.map((type, index) => `<article class="client-card"><div class="client-card-top"><i class="fa-solid ${profileIcons[type]}" aria-hidden="true"></i></div><div class="client-card-bottom"><h3>${profileLabels[type]}</h3><p>${profileDescriptions[type]}</p>${currentUser ? (profiles[type]?.status === 'active' ? '<span class="client-card-active">Tu modalidad</span>' : '<span class="client-card-active">Requiere otra cuenta</span>') : `<a class="client-card-link" href="/registro/${slugByType[type]}">Crear cuenta <i class="fa-solid fa-arrow-up-right-from-square" aria-hidden="true"></i></a>`}</div></article>`).join('')
    root.innerHTML = `<div class="commercial-site clients-site"><header class="commercial-header"><a class="commercial-logo" href="/">KYLE</a><nav aria-label="Navegación principal"><a href="/">Inicio</a><a href="${currentUser ? '/panel' : '/login'}">${currentUser ? 'Mi portal' : 'Ingresar'}</a></nav></header><main class="clients-main"><div class="clients-intro"><h1>Tu siguiente paso<br>comienza aquí.</h1><p>Elige la modalidad que mejor se adapte a tu negocio.</p></div>${message()}${currentUser && profilesError ? `<div class="alert error">${escapeHtml(profilesError)}</div>` : ''}${currentUser && profilesLoading ? '<div class="loading">Consultando perfiles…</div>' : `<section class="client-cards" aria-label="Modalidades comerciales">${cards}</section>`}<div class="clients-outro"><a href="/">Volver al inicio <i class="fa-solid fa-arrow-right" aria-hidden="true"></i></a></div></main></div>`
    return
  }
  if (path.startsWith('/modalidad/')) { navigate('/panel'); return }
  if (path === '/cuenta' && currentUser) {
    const a = account || {}
    shell(`<div class="dashboard"><p class="eyebrow">MI CUENTA</p><h2>Información personal.</h2><p class="sub">Actualiza tus datos de contacto.</p>${message()}${accountError ? `<div class="alert error">${escapeHtml(accountError)}</div>` : ''}${accountLoading ? '<div class="loading">Cargando cuenta…</div>' : `<form data-form="account"><label class="field"><span>Nombre</span><input name="firstName" autocomplete="given-name" maxlength="80" value="${escapeHtml(a.firstName || '')}" required></label><label class="field"><span>Apellido</span><input name="lastName" autocomplete="family-name" maxlength="80" value="${escapeHtml(a.lastName || '')}" required></label><label class="field"><span>Teléfono (opcional)</span><input name="phone" autocomplete="tel" inputmode="tel" maxlength="24" value="${escapeHtml(a.phone || '')}" placeholder="+502 1234 5678"></label><div class="account-email"><strong>ID de cliente</strong><span>${escapeHtml(a.customerId || "Pendiente de asignación")}</span></div><div class="account-email"><strong>Correo de acceso</strong><span>${escapeHtml(currentUser.email || 'Sin correo disponible')}</span></div><button class="primary full" ${busy ? 'disabled' : ''}><i class="fa-solid fa-floppy-disk" aria-hidden="true"></i> ${busy ? 'Guardando…' : 'Guardar cambios'}</button></form>`}<p class="switch"><a href="/panel">Volver al panel</a></p></div>`, true)
    return
  }
  if (path === '/panel' && currentUser) {
    shell(`<div class="dashboard"><p class="eyebrow">PORTAL KYLE</p><h2>Bienvenido a tu espacio.</h2><div class="profile"><div class="avatar">${escapeHtml((currentUser.email || 'K')[0].toUpperCase())}</div><div><strong>${escapeHtml(currentUser.displayName || 'Cuenta KYLE')}</strong><span>${escapeHtml(currentUser.email || 'Cuenta Google')}</span></div></div><div class="status-line"><span class="dot"></span>${currentUser.emailVerified ? 'Correo verificado' : 'Correo pendiente de verificación'}</div>${!currentUser.emailVerified ? '<button type="button" class="secondary full" data-action="verify"><i class="fa-regular fa-envelope" aria-hidden="true"></i> Enviar correo de verificación</button><button type="button" class="secondary full" data-action="refresh-verification">Ya verifiqué mi correo</button>' : ''}<a class="account-link" href="/cuenta"><i class="fa-regular fa-user" aria-hidden="true"></i> Administrar mi cuenta</a><div class="upcoming"><strong>ID de cliente: ${escapeHtml(account?.customerId || "Pendiente")}</strong><p>Modalidad: ${escapeHtml(profileLabels[account?.modality] || "Pendiente de registro")}. Cada cuenta mantiene una sola modalidad.</p></div>${message()}<button class="primary full" type="button" data-action="logout"><i class="fa-solid fa-right-from-bracket" aria-hidden="true"></i> Cerrar sesión</button></div>`, true)
    return
  }
  if (path === '/') {
    root.innerHTML = `<div class="commercial-site"><header class="commercial-header"><a class="commercial-logo" href="/">KYLE</a><nav aria-label="Navegación principal"><a href="/clientes">Clientes</a><a href="${currentUser ? '/panel' : '/login'}">${currentUser ? 'Mi portal' : 'Ingresar'}</a></nav></header><main><section class="commercial-hero"><div class="commercial-hero-copy"><h1>Tu marca. Tu visión.<br>Más posibilidades.</h1><p>Soluciones textiles, personalización y nuevas formas de comercializar. Todo comienza con una idea.</p><a class="commercial-cta" href="/clientes">Descubre cómo trabajar con KYLE <i class="fa-solid fa-arrow-up-right-from-square" aria-hidden="true"></i></a></div><div class="commercial-hero-art" role="img" aria-label="Prenda de moda streetwear"><div class="commercial-art-label">MADE TO CREATE </div></div></section><section class="commercial-teaser"><div><p class="commercial-kicker">UNA PLATAFORMA, VARIAS POSIBILIDADES</p><h2>Encuentra tu forma de crear.</h2></div><a href="/clientes">Explorar modalidades <i class="fa-solid fa-arrow-right" aria-hidden="true"></i></a></section></main></div>`
    return
  }
  if (path.startsWith('/registro/') && registrationType()) {
    const type = registrationType()
    if (wizardType !== type) { wizardType = type; wizardStep = 0; wizardData = {}; wizardErrors = {} }
    const steps = [
      { title: 'Comencemos contigo.', description: 'Cuéntanos quién eres para crear tu cuenta KYLE.' },
      { title: 'Protege tu acceso.', description: 'Configura tus credenciales para ingresar de forma segura.' },
      { title: 'Hablemos de tu negocio.', description: `Solo falta conocer un poco más sobre ${profileLabels[type]}.` },
    ]
    const field = (key, label, opts = {}) => {
      const value = escapeHtml(wizardData[key] || '')
      const optional = opts.optional || false
      const isPassword = opts.type === 'password'
      const invalid = Boolean(wizardErrors[key])
      return `<div class="wizard-field"><label for="reg-${key}">${escapeHtml(label)}${optional ? ' <span class="optional">· Opcional</span>' : ''}</label><div class="wizard-input-wrap"><input id="reg-${key}" name="${key}" type="${opts.type || 'text'}" value="${value}" ${isPassword ? '' : ''} autocomplete="${opts.autocomplete || 'off'}" ${optional ? '' : 'required'} ${opts.maxlength ? `maxlength="${opts.maxlength}"` : ''} ${invalid ? 'aria-invalid="true"' : ''} ${isPassword ? 'minlength="6"' : ''} placeholder="${escapeHtml(opts.placeholder || '')}" />${isPassword ? `<button class="password-toggle" type="button" data-action="toggle-password" aria-label="Mostrar contraseña" aria-pressed="false"><i class="fa-regular fa-eye" aria-hidden="true"></i></button>` : ''}</div>${invalid ? `<small class="wizard-error" role="alert">${escapeHtml(wizardErrors[key])}</small>` : ''}</div>`
    }
    const personal = `<div class="wizard-grid">${field('firstName','Nombre',{autocomplete:'given-name',maxlength:80,placeholder:'Tu nombre'})}${field('lastName','Apellido',{autocomplete:'family-name',maxlength:80,placeholder:'Tu apellido'})}</div>${field('phone','Teléfono',{type:'tel',autocomplete:'tel',optional:true,maxlength:24,placeholder:'+502 0000 0000'})}`
    const access = `${field('email','Correo electrónico',{type:'email',autocomplete:'email',maxlength:254,placeholder:'nombre@ejemplo.com'})}${field('password','Contraseña',{type:'password',autocomplete:'new-password',placeholder:'Mínimo 6 caracteres'})}${field('confirm','Confirmar contraseña',{type:'password',autocomplete:'new-password',placeholder:'Repite tu contraseña'})}`
    const commercial = `${profileFields[type].map(([key,label]) => field(key,label,{optional:optionalFields.has(key),maxlength:120})).join('')}<p class="wizard-hint">Después de crear tu acceso, verificaremos tu correo antes de activar tu modalidad.</p>`
    const step = steps[wizardStep]
    shell(`<section class="wizard dashboard" aria-labelledby="wizard-title"><div class="wizard-top"><span class="eyebrow">${escapeHtml(profileLabels[type].toUpperCase())}</span><span class="wizard-counter">PASO ${wizardStep + 1} DE 3</span></div><div class="wizard-progress" aria-label="Progreso del registro, paso ${wizardStep + 1} de 3">${steps.map((_,i)=>`<span class="${i<=wizardStep?'done':''}"></span>`).join('')}</div><h2 id="wizard-title">${step.title}</h2><p class="sub">${step.description}</p>${message()}<form data-form="register-wizard" data-profile="${type}" data-step="${wizardStep}" novalidate>${[personal,access,commercial][wizardStep]}<div class="wizard-actions">${wizardStep ? '<button type="button" class="wizard-back" data-action="wizard-back"><i class="fa-solid fa-arrow-left" aria-hidden="true"></i> Atrás</button>' : ''}<button class="primary wizard-next" type="submit" ${busy ? 'disabled' : ''}>${busy ? 'Creando cuenta…' : wizardStep === 2 ? 'Crear cuenta y verificar correo' : 'Continuar'} <i class="fa-solid fa-arrow-right" aria-hidden="true"></i></button></div></form><p class="switch"><a href="/clientes">Elegir otra modalidad</a> · <a href="/login">Ya tengo cuenta</a></p></section>`, true)
    return
  }
  if (path === '/recuperar') {
    shell(`<div class="auth-card"><p class="eyebrow">RECUPERAR ACCESO</p><h2>Restablece tu contraseña.</h2><p class="sub">Te enviaremos un enlace si el correo corresponde a una cuenta compatible.</p>${message()}<form data-form="reset">${input('email', 'Correo electrónico', 'email', 'email')}<button class="primary full" ${busy ? 'disabled' : ''}>${busy ? 'Procesando…' : 'Enviar enlace'}</button></form><p class="switch"><a href="/login">Volver al inicio de sesión</a></p></div>`)
    return
  }
  shell(`<div class="auth-card"><p class="eyebrow">ACCESO A LA PLATAFORMA</p><h2>Bienvenido de nuevo.</h2><p class="sub">Inicia sesión para continuar con KYLE.</p>${message()}<form data-form="login">${input('email', 'Correo electrónico', 'email', 'email')}${input('password', 'Contraseña', 'password', 'current-password')}<div class="form-extra"><a href="/recuperar">¿Olvidaste tu contraseña?</a></div><button class="primary full" ${busy ? 'disabled' : ''}>${busy ? 'Procesando…' : 'Iniciar sesión'}</button></form><div class="divider-text">o continúa con</div><button class="secondary full" data-action="google" ${busy ? 'disabled' : ''}><i class="fa-brands fa-google" aria-hidden="true"></i> Continuar con Google</button><p class="switch">¿No tienes cuenta? <a href="/clientes">Elige tu modalidad</a></p></div>`)
}
async function execute(action) {
  if (busy) return
  busy = true
  notice = ''
  // Keep the submitted form mounted while the asynchronous action runs.
  // Rendering here would erase email/password before Firebase responds.
  try { await action() } catch (error) { showError(error) } finally { busy = false; render() }
}
root.addEventListener('submit', (event) => {
  const form = event.target.closest('form[data-form]')
  if (!form) return
  event.preventDefault()
  const values = new FormData(form)
  const email = String(values.get('email') || '').trim()
  const password = String(values.get('password') || '')
  if (form.dataset.form === 'register-commercial' && password !== values.get('confirm')) {
    setNotice('Las contraseñas no coinciden.', 'error'); return
  }
  if (form.dataset.form === 'register-wizard') {
    const step = wizardStep
    const fields = step === 0 ? ['firstName','lastName','phone'] : step === 1 ? ['email','password','confirm'] : profileFields[wizardType].map(([key]) => key)
    wizardErrors = {}
    for (const key of fields) {
      const raw = String(values.get(key) || '')
      const val = key === 'password' || key === 'confirm' ? raw : raw.trim()
      wizardData[key] = val
      const element = form.elements.namedItem(key)
      if (!val && !['phone',...optionalFields].includes(key)) wizardErrors[key] = 'Este campo es obligatorio.'
      else if (val && element?.validity?.typeMismatch) wizardErrors[key] = 'Introduce un correo electrónico válido.'
      else if (key === 'password' && val.length < 6) wizardErrors[key] = 'Usa al menos 6 caracteres.'
      else if (key === 'confirm' && val !== wizardData.password) wizardErrors[key] = 'Las contraseñas no coinciden.'
    }
    if (Object.keys(wizardErrors).length) { render(); root.querySelector('[aria-invalid="true"]')?.focus(); return }
    if (step < 2) { wizardStep++; render(); root.querySelector('#wizard-title')?.focus(); window.scrollTo({top:0,behavior:'instant'}); return }
    execute(async () => {
      const type = wizardType
      const personal = {firstName:wizardData.firstName,lastName:wizardData.lastName,phone:wizardData.phone||''}
      const commercial = Object.fromEntries(profileFields[type].map(([key]) => [key,wizardData[key]||'']))
      await createUserWithEmailAndPassword(auth, wizardData.email, wizardData.password)
      // The chosen modality is stored server-side before any activation.
      // Passwords are never persisted in browser storage or in D1.
      await createPendingRegistration({type, personal, commercial})
      wizardStep = 0; wizardData = {}; wizardType = null
      try {
        await sendEmailVerification(auth.currentUser, {url: `${window.location.origin}/verificacion-pendiente`})
        notice = 'Enviamos un enlace de verificación a tu correo.'; noticeType = 'success'
      } catch (error) {
        notice = 'Tu solicitud está guardada. No pudimos enviar el correo; usa Reenviar correo.'; noticeType = 'error'
      }
      navigate('/verificacion-pendiente', {preserveNotice:true})
    })
    return
  }
  execute(async () => {
    if (form.dataset.form === 'account') {
      if (!currentUser) throw new Error('auth/requires-recent-login')
      const data = { firstName: String(values.get('firstName') || '').trim(), lastName: String(values.get('lastName') || '').trim(), phone: String(values.get('phone') || '').trim() }
      await saveCustomerAccount(currentUser.uid, data)
      account = { ...account, ...data }
      notice = 'Tus datos se guardaron correctamente.'
      noticeType = 'success'
      return
    }
    if (form.dataset.form === 'login') {
      await signInWithEmailAndPassword(auth, email, password)
      navigate('/panel')
      return
    }
    if (form.dataset.form === 'register') {
      const credential = await createUserWithEmailAndPassword(auth, email, password)
      try { await sendEmailVerification(credential.user) } catch (error) { console.warn('[KYLE] Verification email unavailable', error?.code) }
    }
    if (form.dataset.form === 'reset') {
      await sendPasswordResetEmail(auth, email)
      setNotice('Si la cuenta admite recuperación por correo, recibirás instrucciones.', 'success')
    }
  })
})
root.addEventListener('click', (event) => {
  const action = event.target.closest('[data-action]')?.dataset.action
  if (!action) return
  if (action === 'wizard-back') { wizardStep = Math.max(0,wizardStep-1); wizardErrors = {}; render(); return }
  if (action === 'toggle-password') {
    const input = event.target.closest('.wizard-input-wrap')?.querySelector('input')
    if (input) { const visible = input.type === 'password'; input.type = visible ? 'text' : 'password'; const button = event.target.closest('button'); button.setAttribute('aria-pressed',String(visible)); button.setAttribute('aria-label',visible?'Ocultar contraseña':'Mostrar contraseña'); button.querySelector('i').className = visible ? 'fa-regular fa-eye-slash' : 'fa-regular fa-eye' }
    return
  }
  if (action === 'google') execute(async () => { await signInWithPopup(auth, googleProvider); navigate('/panel') })
  if (action === 'logout') execute(async () => { await signOut(auth); navigate('/login') })
  if (action === 'refresh-verification' && currentUser) execute(async () => {
    await currentUser.reload()
    await currentUser.getIdToken(true)
    if (currentUser.emailVerified) { navigate('/verificacion-pendiente'); setNotice('Correo verificado. Activa tu cuenta.', 'success') } else setNotice('Tu correo todavía está pendiente de verificación.', 'info')
  })
  if (action === 'activate-pending' && currentUser) execute(async () => {
    const registration = await activatePendingRegistration()
    account = await loadCustomerAccount(currentUser.uid)
    profiles = await loadCommercialProfiles(currentUser.uid)
    navigate('/panel')
    setNotice(`Cuenta activada. Tu ID KYLE es ${registration.customerId}.`, 'success')
  })
  if (action === 'verify' && currentUser) execute(async () => {
    await sendEmailVerification(currentUser, {url: `${window.location.origin}/verificacion-pendiente`})
    setNotice('Correo de verificación enviado.', 'success')
  })
})
// SPA History API: intercept same-origin internal links, preserving modifier-clicks.
root.addEventListener('click', (event) => {
  const link = event.target.closest('a[href]')
  if (!link || event.defaultPrevented || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey || link.target === '_blank' || link.hasAttribute('download')) return
  const url = new URL(link.href, window.location.href)
  if (url.origin !== window.location.origin || !url.pathname.startsWith('/') || url.hash) return
  event.preventDefault()
  navigate(url.pathname)
})
window.addEventListener('popstate', () => { notice = ''; render() })
// Compatibility for previously shared hash URLs.
if (window.location.hash.startsWith('#/')) {
  const oldPath = window.location.hash.slice(1)
  window.history.replaceState({}, '', oldPath)
}
if ('serviceWorker' in navigator && import.meta.env.PROD) window.addEventListener('load', () => navigator.serviceWorker.register('/sw.js').catch((err) => console.warn('[KYLE PWA]', err)))
async function processEmailAction() {
  if (route() !== '/verificar') return
  const params = new URLSearchParams(window.location.search)
  const code = params.get('oobCode')
  if (params.get('mode') !== 'verifyEmail' || !code) {
    setNotice('El enlace no es válido. Solicita uno nuevo desde KYLE.', 'error'); return
  }
  try {
    await checkActionCode(auth, code)
    await applyActionCode(auth, code)
    window.history.replaceState({}, '', '/verificar')
    if (auth.currentUser) { await auth.currentUser.reload(); await auth.currentUser.getIdToken(true) }
    notice = 'Correo confirmado correctamente. Continúa para activar tu cuenta.'
    noticeType = 'success'
    navigate(auth.currentUser ? '/verificacion-pendiente' : '/login', {preserveNotice:true})
  } catch {
    window.history.replaceState({}, '', '/verificar')
    setNotice('El enlace venció o ya fue utilizado. Ingresa a KYLE para revisar tu cuenta.', 'error')
  }
}
onAuthStateChanged(auth, (user) => {
  const request = ++accountRequest
  currentUser = user
  authReady = true
  account = null
  accountError = ''
  accountLoading = Boolean(user)
  profiles = {}
  profilesLoading = Boolean(user)
  profilesError = ''
  render()
  if (route() === '/verificar') processEmailAction()
  if (user) loadCommercialProfiles(user.uid).then((data) => {
    if (request !== accountRequest) return
    profiles = data
    profilesLoading = false
    render()
  }).catch((error) => {
    if (request !== accountRequest) return
    profilesLoading = false
    profilesError = errorMessages[error?.code] || 'No se pudieron cargar los perfiles. Revisa las reglas de Firestore DEV.'
    render()
  })
  if (user) loadCustomerAccount(user.uid).then((data) => {
    if (request !== accountRequest) return
    account = data
    accountLoading = false
    render()
  }).catch((error) => {
    if (request !== accountRequest) return
    accountLoading = false
    accountError = errorMessages[error?.code] || 'No se pudo consultar tu cuenta. Comprueba la conexión y las reglas DEV.'
    render()
  })
}, showError)
render()
