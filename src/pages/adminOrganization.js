import { sections, canReadSection, canManageOrganization } from '../app/adminAccessPolicy.js'
import { visiblePermissions, filterOrganization, mergeVisiblePermissions } from '../app/adminOrganizationView.js'
import { loadOrganization, saveOrganization } from '../services/adminOrganization.js'
import { escapeHtml as h } from '../utils/escapeHtml.js'
import { createModal } from '../utils/modal.js'
import { createToast } from '../utils/toast.js'

const labels = { active: 'Activo', suspended: 'Suspendido' }
const singular = { employees: 'colaborador', areas: 'área', teams: 'equipo', roles: 'rol' }
const icons = { home: 'house', employees: 'users', areas: 'building', teams: 'people-group', roles: 'shield-halved' }
const icon = name => `<i class="fa-solid fa-${name}" aria-hidden="true"></i>`
const stateOptions = value => ['active','suspended'].map(s => `<option value="${s}" ${s === value ? 'selected' : ''}>${labels[s]}</option>`).join('')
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
  const modal = createModal(root.querySelector('[data-org-dialog]'), () => { editing = null })
  function showMessage(message, error = false) {
    if (disposed) return
    toast.show(message,error)
  }
  const route = () => { const path = location.pathname.replace(/\/$/, ''); return path === '/admin' ? 'home' : path.slice('/admin/'.length) }
  const name = (list,id) => list?.find(r => r.id === id)?.name || (id ? 'No disponible' : '—')
  const permissionLabels = r => (r.permissions || []).filter(p => Object.hasOwn(visiblePermissions,p)).map(p => visiblePermissions[p])
  function fields(key,r) {
    if (key === 'employees') return [r.displayName,r.email,r.role === 'owner' ? 'Propietario' : name(refs.roles,r.role),labels[r.status] || 'No disponible']
    if (key === 'teams') return [r.name,name(refs.areas,r.areaId),labels[r.status] || 'No disponible']
    if (key === 'roles') return [r.name,permissionLabels(r).join(', ') || 'Sin permisos visibles',labels[r.status] || 'No disponible']
    return [r.name,labels[r.status] || 'No disponible']
  }
  function table(key, filtered) {
    if (!filtered.length) return `<div class="k-org-empty">${rows.length ? 'No hay coincidencias.' : 'No hay registros.'}</div>`
    const header = key === 'employees' ? ['Nombre','Correo','Rol','Estado'] : key === 'teams' ? ['Nombre','Área','Estado'] : key === 'roles' ? ['Nombre','Permisos','Estado'] : ['Nombre','Estado']
    return `<div class="k-org-scroll" tabindex="0" aria-label="Tabla de ${h(sections.find(s => s.key === key).label.toLowerCase())}"><table><thead><tr>${header.map(x => `<th scope="col">${x}</th>`).join('')}${owner ? '<th scope="col" class="k-org-action-cell"><span class="k-org-sr">Acciones</span></th>' : ''}</tr></thead><tbody>${filtered.map(r => {
      const values = fields(key,r)
      const cells = values.map((x,i) => i === values.length-1 ? `<td><span class="k-org-state ${r.status === 'active' ? 'k-org-state-active' : ''}">${h(x)}</span></td>` : `<td>${h(x)}</td>`).join('')
      return `<tr>${cells}${owner ? `<td class="k-org-action-cell">${key !== 'employees' || r.role !== 'owner' ? `<button class="k-org-icon-button" type="button" data-org-edit="${rows.indexOf(r)}" aria-label="Editar ${h(values[0])}" title="Editar">${icon('pen')}</button>` : '—'}</td>` : ''}</tr>`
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
      content.innerHTML = `<div class="k-org-title"><h1>${title}</h1>${owner && key !== 'employees' ? `<button type="button" data-org-new>${icon('plus')} ${newLabel(key)}</button>` : ''}</div><div class="k-org-toolbar"><label class="k-org-search">${icon('magnifying-glass')}<span class="k-org-sr">Buscar en ${title.toLowerCase()}</span><input type="search" data-org-search placeholder="Buscar…"></label><label class="k-org-filter"><span class="k-org-sr">Filtrar por estado</span><select data-org-filter><option value="">Todos los estados</option>${stateOptions('')}</select></label></div><div data-org-table></div><p class="k-org-count" role="status" data-org-count></p>`
      if (preserve && key === previous) { content.querySelector('[data-org-search]').value = search; content.querySelector('[data-org-filter]').value = status }
      refreshTable()
      return true
    } catch { if (!disposed && ticket === sequence) content.innerHTML = `<h1>${title}</h1><p role="alert">No se pudo cargar la información.</p><button type="button" data-org-retry>Reintentar</button>`; return false }
  }
  function editor(row,trigger) {
    if (saving || !owner || !allowed(current) || current === 'home' || (current === 'employees' && (!row || row.role === 'owner'))) return
    const e = row || {}, key = current
    if (key === 'employees' && (!refs.roles?.some(r => r.id === e.role) || (e.areaId && !refs.areas?.some(r => r.id === e.areaId)) || (e.teamId && !refs.teams?.some(r => r.id === e.teamId && r.areaId === e.areaId)))) {
      showMessage('No se pueden cargar todas las asignaciones actuales.',true); return
    }
    let formFields = key === 'employees' ? `<p class="k-org-person">${h(e.displayName)}<small>${h(e.email)}</small></p><label>Rol<select name="role" required data-modal-focus>${choices(refs.roles || [],e.role)}</select></label><label>Área<select name="areaId">${choices(refs.areas || [],e.areaId,true)}</select></label><label>Equipo<select name="teamId">${choices((refs.teams || []).filter(t => t.areaId === e.areaId),e.teamId,true)}</select></label>` : `<label>Nombre<input name="name" maxlength="100" required value="${h(e.name || '')}" data-modal-focus></label>`
    if (key === 'teams') formFields += e.id ? `<p class="k-org-person">Área: ${h(name(refs.areas,e.areaId))}</p>` : `<label>Área<select name="areaId" required>${choices(refs.areas || [],'',true)}</select></label>`
    if (key === 'roles') formFields += `<fieldset><legend>Permisos de consulta</legend>${Object.entries(visiblePermissions).map(([p,label]) => `<label class="k-org-check"><input type="checkbox" name="permissions" value="${p}" ${e.permissions?.includes(p) ? 'checked' : ''}>${label}</label>`).join('')}</fieldset>`
    if (modal.open(`<form data-org-form><div class="k-modal-header"><h2 id="k-org-modal-title">${e.id ? `Editar ${singular[key]}` : newLabel(key)}</h2><button class="k-org-icon-button" type="button" data-org-cancel aria-label="Cerrar">${icon('xmark')}</button></div><div class="k-modal-body">${formFields}<label>Estado<select name="status">${stateOptions(e.status || 'active')}</select></label><p role="alert" data-org-form-message hidden></p></div><div class="k-modal-footer"><button class="k-org-secondary" type="button" data-org-cancel>Cancelar</button><button type="submit">Guardar</button></div></form>`,trigger)) editing = e
  }
  async function submit(event) {
    if (!event.target.matches('[data-org-form]')) return
    event.preventDefault(); if (saving || !owner || !editing || disposed) return
    const form = event.target, key = current, id = editing.id, data = new FormData(form), ticket = sequence
    const fields = { status: String(data.get('status')) }
    if (key === 'employees') Object.assign(fields,{role:String(data.get('role')),areaId:String(data.get('areaId')),teamId:String(data.get('teamId'))})
    else { fields.name = String(data.get('name')).trim(); if (!fields.name) { const message = form.querySelector('[data-org-form-message]'); message.hidden = false; message.textContent = 'Introduce un nombre.'; form.elements.name.focus(); return } if (key === 'teams' && !id) fields.areaId = String(data.get('areaId')); if (key === 'roles') fields.permissions = mergeVisiblePermissions(editing.permissions,data.getAll('permissions')) }
    saving = true; modal.setBusy(true)
    try {
      await saveOrganization(key,id,fields,user.uid)
      if (!disposed && ticket === sequence) {
        modal.close(true,false)
        const nextTicket = sequence + 1
        const loaded = await render({ preserve:true })
        if (!disposed && nextTicket === sequence) {
          showMessage(loaded ? 'Cambios guardados.' : 'Cambios guardados. No se pudo actualizar la lista.',!loaded)
          const editedIndex = id ? rows.findIndex(row => row.id === id) : -1
          const focusTarget = (editedIndex >= 0 && content.querySelector(`[data-org-edit="${editedIndex}"]`)) || content.querySelector('[data-org-new]') || content.querySelector('[data-org-search]')
          focusTarget?.focus()
        }
      }
    } catch { if (!disposed && form.isConnected) { const message = form.querySelector('[data-org-form-message]'); message.hidden = false; message.textContent = 'No se pudo guardar. Comprueba los datos y los permisos.' } }
    finally { saving = false; if (form.isConnected) modal.setBusy(false) }
  }
  function click(event) {
    if (event.target.closest('[data-org-menu]')) { setMenu(!menuOpen()); return }
    const nav = event.target.closest('[data-org-nav]')
    if (nav && !event.ctrlKey && !event.metaKey && !event.shiftKey && event.button === 0) { event.preventDefault(); if (menuOpen()) setMenu(false,navigation.contains(document.activeElement)); history.pushState(null,'',nav.href); render(); return }
    if (event.target.closest('[data-org-retry]')) render()
    const create = event.target.closest('[data-org-new]'); if (create) editor(null,create)
    const edit = event.target.closest('[data-org-edit]'); if (edit) editor(rows[Number(edit.dataset.orgEdit)],edit)
    if (event.target.closest('[data-org-cancel]')) modal.close()
  }
  function change(event) {
    if (event.target.matches('[data-org-filter]')) refreshTable()
    if (current === 'employees' && event.target.matches('[data-org-form] select[name=areaId]')) event.target.form.elements.teamId.innerHTML = choices((refs.teams || []).filter(t => t.areaId === event.target.value),'',true)
  }
  function input(event) { if (event.target.matches('[data-org-search]')) refreshTable() }
  const popstate = () => { if (menuOpen()) setMenu(false,navigation.contains(document.activeElement)); render() }
  root.addEventListener('click',click); root.addEventListener('submit',submit); root.addEventListener('change',change); root.addEventListener('input',input); window.addEventListener('popstate',popstate)
  document.addEventListener('click',outsideMenu); document.addEventListener('keydown',menuKey); window.addEventListener('resize',menuResize); sidebar.addEventListener('focusout',menuFocus)
  render()
  return () => { disposed = true; sequence++; toast.clear(); modal.destroy(); root.removeEventListener('click',click); root.removeEventListener('submit',submit); root.removeEventListener('change',change); root.removeEventListener('input',input); window.removeEventListener('popstate',popstate); document.removeEventListener('click',outsideMenu); document.removeEventListener('keydown',menuKey); window.removeEventListener('resize',menuResize); sidebar.removeEventListener('focusout',menuFocus) }
}
