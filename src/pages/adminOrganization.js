import { sections, canReadSection, canManageOrganization } from '../app/adminAccessPolicy.js'
import { visiblePermissions, filterOrganization, mergeVisiblePermissions } from '../app/adminOrganizationView.js'
import { loadOrganization, saveOrganization } from '../services/adminOrganization.js'
import { createCollaborator, updateCollaborator, resetCollaborator, ownerNeedsConfirmation, confirmOwnerIdentity } from '../services/adminEmployees.js'
import { withOwnerConfirmation } from '../app/adminConfirmation.js'
import { escapeHtml as h } from '../utils/escapeHtml.js'
import { createModal } from '../utils/modal.js'
import { createToast } from '../utils/toast.js'

const labels = { active: 'Activo', suspended: 'Suspendido', provisioning: 'Pendiente' }
const singular = { employees: 'colaborador', areas: 'área', teams: 'equipo', roles: 'rol' }
const icons = { home: 'house', employees: 'users', areas: 'building', teams: 'people-group', roles: 'shield-halved' }
const icon = name => `<i class="fa-solid fa-${name}" aria-hidden="true"></i>`
const stateOptions = (value, includePending = false) => ['active','suspended',...(includePending ? ['provisioning'] : [])].map(s => `<option value="${s}" ${s === value ? 'selected' : ''}>${labels[s]}</option>`).join('')
const choices = (rows, value, empty = false) => (empty ? '<option value="">Sin asignar</option>' : '') + rows.map(r => `<option value="${h(r.id)}" ${r.id === value ? 'selected' : ''}>${h(r.name)}</option>`).join('')
const newLabel = key => key === 'areas' ? 'Nueva área' : `Nuevo ${singular[key]}`
export function mountAdminOrganization(root, user, employee, role) {
  let disposed = false, sequence = 0, current = 'home', rows = [], refs = {}, editing = null, saving = false
  const owner = canManageOrganization(employee)
  const visible = sections.filter(s => canReadSection(employee, role, s.key))
  const allowed = key => key === 'home' || visible.some(s => s.key === key)
  root.innerHTML = `<div class="k-org"><aside class="k-org-sidebar"><div class="k-org-sidebar-top"><div class="k-admin-brand">KYLE<sup>®</sup> <small>ADMIN</small></div><button type="button" class="k-org-secondary k-org-menu-toggle" data-org-menu aria-label="Abrir menú" aria-expanded="false" aria-controls="k-org-navigation">${icon('bars')}</button></div><nav id="k-org-navigation" aria-label="Administración"><a href="/admin" data-org-nav="home">${icon(icons.home)}<span>Inicio</span></a>${visible.length ? `<span class="k-org-nav-group">Organización</span>${visible.map(s => `<a href="/admin/${s.key}" data-org-nav="${s.key}">${icon(icons[s.key])}<span>${s.label}</span></a>`).join('')}` : ''}</nav></aside><main class="k-org-main"><header class="k-org-header"><span class="k-org-location" data-org-location></span><div class="k-org-account"><span>${h(employee.displayName)}</span><button type="button" class="k-org-secondary k-org-logout" data-admin-logout aria-label="Cerrar sesión" title="Cerrar sesión">${icon('right-from-bracket')}<span>Cerrar sesión</span></button></div></header><section class="k-org-content" data-org-content></section></main><div class="k-org-toast" role="status" aria-live="polite" data-org-toast hidden></div><dialog class="k-modal" aria-labelledby="k-org-modal-title" data-org-dialog></dialog></div>`
  const content = root.querySelector('[data-org-content]')
  const sidebar = root.querySelector('.k-org-sidebar')
  const menuButton = sidebar.querySelector('[data-org-menu]')
  const navigation = sidebar.querySelector('nav')
  const menuOpen = () => menuButton.getAttribute('aria-expanded') === 'true'
  function setMenu(open, restoreFocus = false) {
    menuButton.setAttribute('aria-expanded', String(open))
    menuButton.setAttribute('aria-label', open ? 'Cerrar menú' : 'Abrir menú')
    menuButton.innerHTML = icon(open ? 'xmark' : 'bars')
    sidebar.classList.toggle('k-org-menu-open', open)
    if (!open && restoreFocus && getComputedStyle(menuButton).display !== 'none') menuButton.focus()
  }
  function outsideMenu(event) { if (menuOpen() && !event.composedPath().includes(sidebar)) setMenu(false) }
  function menuKey(event) {
    if (event.key === 'Escape' && menuOpen() && !root.querySelector('[data-org-dialog]').open) { event.preventDefault(); setMenu(false,true) }
  }
  function menuResize() { if (menuOpen() && getComputedStyle(menuButton).display === 'none') setMenu(false) }
  function menuFocus(event) { if (menuOpen() && !sidebar.contains(event.relatedTarget)) setMenu(false) }
  const toast = createToast(root.querySelector('[data-org-toast]'),'k-org-toast-error')
  const dialog = root.querySelector('[data-org-dialog]')
  let cancelConfirmation = null
  const modal = createModal(dialog, () => { cancelConfirmation?.(); editing = null })
  // Show a second step in the SAME dialog. Keep the original form and operation ID alive.
  function confirmIdentity(form) {
    if (!owner || disposed || !form.isConnected || !dialog.open || cancelConfirmation) return Promise.resolve(false)
    return new Promise(resolve => {
      const prompt = document.createElement('form')
      prompt.innerHTML = `<div class="k-modal-header"><h2 id="k-org-confirm-title">Confirmar identidad</h2><button class="k-org-icon-button" type="button" data-confirm-cancel aria-label="Cancelar">${icon('xmark')}</button></div><div class="k-modal-body"><p>Por seguridad, introduce tu contraseña para autorizar esta operación.</p><label>Contraseña<input type="password" name="password" autocomplete="current-password" maxlength="128" required></label><p role="alert" hidden></p></div><div class="k-modal-footer"><button class="k-org-secondary" type="button" data-confirm-cancel>Cancelar</button><button type="submit">Confirmar</button></div>`
      const priorDisplay = form.style.display
      const priorLabel = dialog.getAttribute('aria-labelledby')
      form.hidden = true; form.style.display = 'none'
      dialog.setAttribute('aria-labelledby','k-org-confirm-title')
      dialog.setAttribute('aria-busy','false')
      dialog.append(prompt)
      const password = prompt.elements.password, submitButton = prompt.querySelector('[type=submit]'), message = prompt.querySelector('[role=alert]')
      let settled = false, verifying = false
      function finish(accepted) {
        if (settled) return
        settled = true; password.value = ''
        dialog.removeEventListener('cancel',onEscape,true)
        cancelConfirmation = null
        prompt.remove()
        if (form.isConnected) { form.hidden = false; form.style.display = priorDisplay; dialog.setAttribute('aria-labelledby',priorLabel || 'k-org-modal-title'); dialog.setAttribute('aria-busy','true') }
        resolve(accepted)
      }
      function onEscape(event) { event.preventDefault(); event.stopImmediatePropagation(); finish(false) }
      cancelConfirmation = () => finish(false)
      dialog.addEventListener('cancel',onEscape,true)
      prompt.querySelectorAll('[data-confirm-cancel]').forEach(button=>button.addEventListener('click',()=>finish(false)))
      prompt.addEventListener('submit',async event=>{
        event.preventDefault(); event.stopPropagation()
        if (verifying || settled || disposed) return
        verifying = true; password.disabled = true; submitButton.disabled = true; message.hidden = true
        const value = password.value; password.value = ''
        try { await confirmOwnerIdentity(user.uid,value); finish(!disposed && form.isConnected) }
        catch (error) {
          if (settled) return
          message.hidden = false
          message.textContent = error?.code === 'auth/too-many-requests' ? 'Demasiados intentos. Intenta más tarde.' : 'No se pudo confirmar tu identidad. Comprueba tu contraseña o intenta más tarde.'
        } finally { verifying = false; if (!settled) { password.disabled = false; submitButton.disabled = false; password.focus() } }
      })
      password.focus()
    })
  }
  const authorizedOperation = (form,ticket,operation,roleWrite=false) => withOwnerConfirmation(operation,()=>confirmIdentity(form),{
    requiresConfirmation:roleWrite ? ()=>ownerNeedsConfirmation(user.uid) : ()=>false,
    stillCurrent:()=>!disposed && ticket===sequence && form.isConnected && dialog.open,
  })
  function showMessage(message, error = false) {
    if (disposed) return
    toast.show(message,error)
  }
  const route = () => { const path = location.pathname.replace(/\/$/, ''); return path === '/admin' ? 'home' : path.slice('/admin/'.length) }
  const name = (list,id) => list?.find(r => r.id === id)?.name || (id ? 'No disponible' : '—')
  const permissionLabels = r => (r.permissions || []).filter(p => Object.hasOwn(visiblePermissions,p)).map(p => visiblePermissions[p])
  function fields(key,r) {
    if (key === 'employees') return [r.displayName,r.employeeId || '—',r.role === 'owner' ? 'Propietario' : name(refs.roles,r.role),labels[r.status] || 'No disponible']
    if (key === 'teams') return [r.name,name(refs.areas,r.areaId),labels[r.status] || 'No disponible']
    if (key === 'roles') return [r.name,permissionLabels(r).join(', ') || 'Sin permisos visibles',labels[r.status] || 'No disponible']
    return [r.name,labels[r.status] || 'No disponible']
  }
  function table(key, filtered) {
    if (!filtered.length) return `<div class="k-org-empty">${rows.length ? 'No hay coincidencias.' : 'No hay registros.'}</div>`
    const header = key === 'employees' ? ['Nombre','Nómina','Rol','Estado'] : key === 'teams' ? ['Nombre','Área','Estado'] : key === 'roles' ? ['Nombre','Permisos','Estado'] : ['Nombre','Estado']
    return `<div class="k-org-scroll" tabindex="0" aria-label="Tabla de ${h(sections.find(s => s.key === key).label.toLowerCase())}"><table><thead><tr>${header.map(x => `<th scope="col">${x}</th>`).join('')}${owner ? '<th scope="col" class="k-org-action-cell"><span class="k-org-sr">Acciones</span></th>' : ''}</tr></thead><tbody>${filtered.map(r => {
      const values = fields(key,r)
      const cells = values.map((x,i) => i === values.length-1 ? `<td><span class="k-org-state ${r.status === 'active' ? 'k-org-state-active' : ''}">${h(x)}</span></td>` : `<td>${h(x)}</td>`).join('')
      return `<tr>${cells}${owner ? `<td class="k-org-action-cell">${key !== 'employees' || r.role !== 'owner' ? `<button class="k-org-icon-button" type="button" data-org-edit="${rows.indexOf(r)}" aria-label="${r.status === 'provisioning' && key === 'employees' ? 'Completar alta de' : 'Editar'} ${h(values[0])}" title="${r.status === 'provisioning' && key === 'employees' ? 'Completar alta' : 'Editar'}">${icon(r.status === 'provisioning' && key === 'employees' ? 'rotate-right' : 'pen')}</button>` : '—'}</td>` : ''}</tr>`
    }).join('')}</tbody></table></div>`
  }
  function refreshTable() {
    const target = content.querySelector('[data-org-table]')
    if (!target) return
    const query = content.querySelector('[data-org-search]').value
    const status = content.querySelector('[data-org-filter]').value
    const filtered = filterOrganization(rows,query,status,r => fields(current,r))
    target.innerHTML = table(current,filtered)
    content.querySelector('[data-org-count]').textContent = `${filtered.length} de ${rows.length} registros${rows.length === 100 ? ' cargados (máximo 100)' : ''}`
  }
  async function render({ preserve = false } = {}) {
    const ticket = ++sequence
    const previous = current
    const search = preserve ? content.querySelector('[data-org-search]')?.value || '' : ''
    const status = preserve ? content.querySelector('[data-org-filter]')?.value || '' : ''
    cancelConfirmation?.()
    modal.close(true,false)
    current = route(); rows = []; refs = {}
    root.querySelectorAll('[data-org-nav]').forEach(a => { if (a.dataset.orgNav === current) a.setAttribute('aria-current','page'); else a.removeAttribute('aria-current') })
    root.querySelector('[data-org-location]').textContent = current !== 'home' && allowed(current) ? 'Organización' : ''
    if (!allowed(current)) { content.innerHTML = '<h1>Acceso no autorizado</h1><a href="/admin" data-org-nav="home">Volver a inicio</a>'; return false }
    if (current === 'home') { content.innerHTML = '<h1>Inicio</h1>'; return true }
    const key = current, title = sections.find(s => s.key === key).label
    content.innerHTML = `<h1>${title}</h1><p role="status">Cargando…</p>`
    try {
      const keys = key === 'employees' ? ['roles','areas','teams'] : key === 'teams' ? ['areas'] : []
      const readable = keys.filter(k => allowed(k))
      const [data,...related] = await Promise.all([loadOrganization(key),...readable.map(loadOrganization)])
      if (disposed || ticket !== sequence) return false
      rows = data; refs = Object.fromEntries(readable.map((k,i) => [k,related[i]]))
      content.innerHTML = `<div class="k-org-title"><h1>${title}</h1>${owner ? `<button type="button" data-org-new>${icon('plus')} ${newLabel(key)}</button>` : ''}</div><div class="k-org-toolbar"><label class="k-org-search">${icon('magnifying-glass')}<span class="k-org-sr">Buscar en ${title.toLowerCase()}</span><input type="search" data-org-search placeholder="Buscar…"></label><label class="k-org-filter"><span class="k-org-sr">Filtrar por estado</span><select data-org-filter><option value="">Todos los estados</option>${stateOptions('',key === 'employees')}</select></label></div><div data-org-table></div><p class="k-org-count" role="status" data-org-count></p>`
      if (preserve && key === previous) { content.querySelector('[data-org-search]').value = search; content.querySelector('[data-org-filter]').value = status }
      refreshTable()
      return true
    } catch { if (!disposed && ticket === sequence) content.innerHTML = `<h1>${title}</h1><p role="alert">No se pudo cargar la información.</p><button type="button" data-org-retry>Reintentar</button>`; return false }
  }
  function editor(row,trigger) {
    if (saving || !owner || !allowed(current) || current === 'home' || (current === 'employees' && row?.role === 'owner')) return
    const e = row || {}, key = current, isEmployee = key === 'employees', resuming = isEmployee && e.status === 'provisioning', creating = !e.id || resuming
    const completeAssignments = !e.id || (refs.roles?.some(r => r.id === e.role) && (!e.areaId || refs.areas?.some(r => r.id === e.areaId)) && (!e.teamId || refs.teams?.some(r => r.id === e.teamId && r.areaId === e.areaId)))
    const activeOrCurrent = (list,value) => (list || []).filter(r => r.status === 'active' || r.id === value)
    let formFields
    if (isEmployee) {
      const roles = activeOrCurrent(refs.roles,e.role).filter(r => r.id !== 'owner')
      if (resuming) {
        if (!e.provisioningRequestId) { showMessage('No se pudo recuperar el alta pendiente.',true); return }
        formFields = `<p class="k-org-person">${h(e.displayName)}<small>${h(e.employeeId || '—')}</small></p><p>Completa el alta y genera la contraseña temporal.</p>`
      } else {
        if (creating && !roles.length) { showMessage('Crea un rol activo antes de incorporar colaboradores.',true); return }
        formFields = creating ? '<label>Nombre<input name="displayName" autocomplete="name" maxlength="100" required data-modal-focus></label>' : `<p class="k-org-person">${h(e.displayName)}<small>${h(e.employeeId || '—')}</small></p>`
        if (completeAssignments) {
          const selectedArea = e.areaId || ''
          formFields += `<label>Rol<select name="role" required ${creating ? '' : 'data-modal-focus'}>${creating ? '<option value="" selected disabled>Seleccionar rol</option>' : ''}${choices(roles,e.role)}</select></label><label>Área<select name="areaId">${choices(activeOrCurrent(refs.areas,e.areaId),selectedArea,true)}</select></label><label>Equipo<select name="teamId">${choices(activeOrCurrent(refs.teams,e.teamId).filter(t => t.areaId === selectedArea),e.teamId,true)}</select></label>`
        } else formFields += '<p>Las asignaciones no se cargaron. Puedes gestionar el acceso.</p>'
        if (!creating) formFields += `<label>Estado<select name="status">${stateOptions(e.status)}</select></label><label class="k-org-check"><input type="checkbox" name="revoke">Revocar sesiones</label><button type="button" class="k-org-secondary" data-org-reset-password>Restablecer contraseña</button>`
      }
    } else {
      formFields = `<label>Nombre<input name="name" maxlength="100" required value="${h(e.name || '')}" data-modal-focus></label>`
      if (key === 'teams') formFields += e.id ? `<p class="k-org-person">Área: ${h(name(refs.areas,e.areaId))}</p>` : `<label>Área<select name="areaId" required>${choices(refs.areas || [],'',true)}</select></label>`
      if (key === 'roles') formFields += `<fieldset><legend>Permisos de consulta</legend>${Object.entries(visiblePermissions).map(([p,label]) => `<label class="k-org-check"><input type="checkbox" name="permissions" value="${p}" ${e.permissions?.includes(p) ? 'checked' : ''}>${label}</label>`).join('')}</fieldset>`
      formFields += `<label>Estado<select name="status">${stateOptions(e.status || 'active')}</select></label>`
    }
    const submitLabel = resuming ? 'Completar alta' : isEmployee && creating ? 'Crear colaborador' : 'Guardar'
    if (modal.open(`<form data-org-form><div class="k-modal-header"><h2 id="k-org-modal-title">${resuming ? 'Completar alta' : e.id ? `Editar ${singular[key]}` : newLabel(key)}</h2><button class="k-org-icon-button" type="button" data-org-cancel aria-label="Cerrar">${icon('xmark')}</button></div><div class="k-modal-body">${formFields}<p role="alert" data-org-form-message hidden></p></div><div class="k-modal-footer"><button class="k-org-secondary" type="button" data-org-cancel>Cancelar</button><button type="submit">${submitLabel}</button></div></form>`,trigger)) editing = {...e,requestId: isEmployee ? (resuming ? e.provisioningRequestId : crypto.randomUUID()) : null}
  }
  async function submit(event) {
    if (event.target.matches('[data-org-reset-form]')) { await resetPassword(event); return }
    if (!event.target.matches('[data-org-form]')) return
    event.preventDefault(); if (saving || !owner || !editing || disposed) return
    const form = event.target, key = current, resuming = key === 'employees' && editing.status === 'provisioning', id = resuming ? undefined : editing.id, data = new FormData(form), ticket = sequence
    const fields = { status: String(data.get('status')) }
    const formMessage = message => { const node = form.querySelector('[data-org-form-message]'); node.hidden = false; node.textContent = message }
    if (key === 'employees') {
      if (resuming) Object.assign(fields,{role:editing.role,areaId:editing.areaId || '',teamId:editing.teamId || ''})
      else if (form.elements.role) Object.assign(fields,{role:String(data.get('role')),areaId:String(data.get('areaId')),teamId:String(data.get('teamId'))})
      if (id) Object.assign(fields,{uid:id,revoke:data.has('revoke'),requestId:editing.requestId})
      else { delete fields.status; Object.assign(fields,{displayName:resuming ? editing.displayName : String(data.get('displayName')).trim(),requestId:editing.requestId}) }
    } else { fields.name = String(data.get('name')).trim(); if (!fields.name) { formMessage('Introduce un nombre.'); form.elements.name.focus(); return } if (key === 'teams' && !id) fields.areaId = String(data.get('areaId')); if (key === 'roles') fields.permissions = mergeVisiblePermissions(editing.permissions,data.getAll('permissions')) }
    saving = true; modal.setBusy(true)
    try {
      let resultMessage = 'Cambios guardados.', warning = false, issued = null
      if (key === 'employees') {
        if (id) {
          const result = await authorizedOperation(form,ticket,()=>updateCollaborator(fields))
          if (!result.revoked) { if (!disposed && form.isConnected) formMessage('Cambios guardados y acceso anterior bloqueado en KYLE. Falta confirmar la revocación en Firebase. Reintenta sin cambiar los datos.'); return }
          resultMessage = 'Cambios guardados. Sesiones revocadas.'
        } else {
          const result = await createCollaborator(fields)
          issued = result
          warning = result.alreadyCompleted === true
          resultMessage = result.alreadyCompleted ? 'El colaborador ya estaba creado. Restablece su contraseña si no conservas la temporal.' : 'Colaborador creado.'
        }
      } else if (key === 'roles') await authorizedOperation(form,ticket,()=>saveOrganization(key,id,fields,user.uid),true)
      else await saveOrganization(key,id,fields,user.uid)
      if (!disposed && ticket === sequence) {
        modal.close(true,false)
        const nextTicket = sequence + 1
        const loaded = await render({ preserve:true })
        if (!disposed && nextTicket === sequence) {
          showMessage(loaded ? resultMessage : `${resultMessage} No se pudo actualizar la lista.`,warning || !loaded)
          const editedIndex = id ? rows.findIndex(row => row.id === id) : -1
          const focusTarget = (editedIndex >= 0 && content.querySelector(`[data-org-edit="${editedIndex}"]`)) || content.querySelector('[data-org-new]') || content.querySelector('[data-org-search]')
          focusTarget?.focus()
          if (issued?.temporaryPassword) showCredential(issued,focusTarget)
        }
      }
    } catch (error) { if (!disposed && form.isConnected) formMessage((key === 'employees' || key === 'roles') && error?.message && !error?.code ? error.message : 'No se pudo guardar. Comprueba los datos y los permisos.') }
    finally { saving = false; if (form.isConnected) { modal.setBusy(false); form.querySelector('[type=submit]')?.focus() } }
  }
  function showCredential(result,trigger) {
    modal.open(`<div class="k-modal-header"><h2 id="k-org-modal-title">Credenciales temporales</h2><button class="k-org-icon-button" type="button" data-org-cancel aria-label="Cerrar">${icon('xmark')}</button></div><div class="k-modal-body"><label>Número de nómina<input readonly value="${h(result.employeeId)}"></label><label>Contraseña temporal<input type="text" readonly autocomplete="off" spellcheck="false" value="${h(result.temporaryPassword)}"></label><p>Compártela de forma segura. Vence en 24 horas y no volverá a mostrarse.</p></div><div class="k-modal-footer"><button type="button" data-org-cancel data-modal-focus>Cerrar</button></div>`,trigger)
  }
  function confirmReset() {
    if (!owner || saving || current !== 'employees' || !editing?.id || editing.role === 'owner' || editing.status === 'provisioning') return
    const target={...editing,requestId:crypto.randomUUID()}
    modal.close(true,false)
    if (modal.open(`<form data-org-reset-form><div class="k-modal-header"><h2 id="k-org-modal-title">Restablecer contraseña</h2><button type="button" class="k-org-icon-button" data-org-cancel aria-label="Cerrar">${icon('xmark')}</button></div><div class="k-modal-body"><p class="k-org-person">${h(target.displayName)}<small>${h(target.employeeId)}</small></p><p>Se invalidará la contraseña anterior y se cerrarán sus sesiones. Deberá elegir una nueva contraseña.</p><p role="alert" data-org-form-message hidden></p></div><div class="k-modal-footer"><button type="button" class="k-org-secondary" data-org-cancel data-modal-focus>Cancelar</button><button type="submit">Restablecer</button></div></form>`)) editing=target
  }
  async function resetPassword(event) {
    event.preventDefault()
    if (!owner || saving || current !== 'employees' || !editing?.id || editing.role === 'owner' || disposed) return
    const form=event.target, ticket=sequence, target=editing
    saving=true; modal.setBusy(true)
    try {
      const result=await authorizedOperation(form,ticket,()=>resetCollaborator({uid:target.id,requestId:target.requestId}))
      if (!disposed && ticket===sequence) {
        modal.close(true,false)
        const nextTicket=sequence+1, loaded=await render({preserve:true})
        if(!disposed && sequence===nextTicket) {
          showMessage(result.alreadyCompleted?'El restablecimiento ya se había completado. Si no conservas la contraseña, solicita otro restablecimiento.':'Contraseña restablecida.',!loaded || result.alreadyCompleted)
          if(result.temporaryPassword) showCredential(result,content.querySelector('[data-org-new]'))
        }
      }
    } catch(error) { if(!disposed && form.isConnected) { const node=form.querySelector('[data-org-form-message]'); node.hidden=false; node.textContent=error?.message || 'No se pudo confirmar el restablecimiento.' } }
    finally { saving=false; if(form.isConnected) { modal.setBusy(false); form.querySelector('[type=submit]')?.focus() } }
  }
  function click(event) {
    if (event.target.closest('[data-org-menu]')) { setMenu(!menuOpen()); return }
    const nav = event.target.closest('[data-org-nav]')
    if (nav && !event.ctrlKey && !event.metaKey && !event.shiftKey && event.button === 0) { event.preventDefault(); if (menuOpen()) setMenu(false,navigation.contains(document.activeElement)); history.pushState(null,'',nav.href); render(); return }
    if (event.target.closest('[data-org-retry]')) render()
    const create = event.target.closest('[data-org-new]'); if (create) editor(null,create)
    const edit = event.target.closest('[data-org-edit]'); if (edit) editor(rows[Number(edit.dataset.orgEdit)],edit)
    if (event.target.closest('[data-org-reset-password]')) { confirmReset(); return }
    if (event.target.closest('[data-org-cancel]')) modal.close()
  }
  function change(event) {
    if (event.target.matches('[data-org-filter]')) refreshTable()
    if (current === 'employees' && event.target.matches('[data-org-form] select[name=areaId]')) event.target.form.elements.teamId.innerHTML = choices((refs.teams || []).filter(t => t.areaId === event.target.value && (t.status === 'active' || t.id === editing?.teamId)),'',true)
  }
  function input(event) { if (event.target.matches('[data-org-search]')) refreshTable() }
  const popstate = () => { if (menuOpen()) setMenu(false,navigation.contains(document.activeElement)); render() }
  root.addEventListener('click',click); root.addEventListener('submit',submit); root.addEventListener('change',change); root.addEventListener('input',input); window.addEventListener('popstate',popstate)
  document.addEventListener('click',outsideMenu); document.addEventListener('keydown',menuKey); window.addEventListener('resize',menuResize); sidebar.addEventListener('focusout',menuFocus)
  render()
  return () => { disposed = true; sequence++; cancelConfirmation?.(); toast.clear(); modal.destroy(); root.removeEventListener('click',click); root.removeEventListener('submit',submit); root.removeEventListener('change',change); root.removeEventListener('input',input); window.removeEventListener('popstate',popstate); document.removeEventListener('click',outsideMenu); document.removeEventListener('keydown',menuKey); window.removeEventListener('resize',menuResize); sidebar.removeEventListener('focusout',menuFocus) }
}
