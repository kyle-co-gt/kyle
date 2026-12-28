import { permissions, sections } from './adminAccessPolicy.js'

export const visiblePermissions = Object.freeze(Object.fromEntries(sections.map(({permission}) => [permission, permissions[permission]])))
const normalize = value => String(value ?? '').normalize('NFD').replace(/\p{Diacritic}/gu, '').toLocaleLowerCase('es-GT')
export function filterOrganization(rows, query, status, fields) {
  const terms = normalize(query).trim().split(/\s+/).filter(Boolean)
  return rows.filter(row => {
    if (status && row.status !== status) return false
    const text = normalize(fields(row).join(' '))
    return terms.every(term => text.includes(term))
  })
}
// Permissions for deferred screens are not silently removed when editing a role.
export function mergeVisiblePermissions(previous, selected) {
  return [...new Set([
    ...(previous || []).filter(p => Object.hasOwn(permissions,p) && !Object.hasOwn(visiblePermissions,p)),
    ...selected.filter(p => Object.hasOwn(visiblePermissions,p)),
  ])]
}
