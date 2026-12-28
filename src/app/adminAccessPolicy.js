export const permissions = Object.freeze({
  'employees.read': 'Consultar colaboradores',
  'areas.read': 'Consultar áreas',
  'teams.read': 'Consultar equipos',
  'roles.read': 'Consultar roles',
  'audit.read': 'Consultar auditoría',
})
export const sections = Object.freeze([
  { key: 'employees', label: 'Colaboradores', permission: 'employees.read' },
  { key: 'areas', label: 'Áreas', permission: 'areas.read' },
  { key: 'teams', label: 'Equipos', permission: 'teams.read' },
  { key: 'roles', label: 'Roles', permission: 'roles.read' },
])
export function validRoleId(id) { return typeof id === 'string' && /^[A-Za-z0-9_-]{1,80}$/.test(id) && id !== 'owner' }
export function canEnterOrganization(user, employee, fromServer, environment, provider) {
  return environment === 'development' && fromServer === true && provider === 'password' &&
    user?.emailVerified === true && employee?.status === 'active' &&
    typeof employee.email === 'string' && employee.email === user.email &&
    typeof employee.displayName === 'string' && employee.displayName.trim().length > 0 &&
    (employee.role === 'owner' || validRoleId(employee.role))
}
export function validRole(role) {
  return role?.status === 'active' && Array.isArray(role.permissions) &&
    role.permissions.every(p => Object.hasOwn(permissions, p))
}
export function canReadSection(employee, role, key) {
  const section = sections.find(s => s.key === key)
  return !!section && employee?.status === 'active' && (employee.role === 'owner' ||
    (validRoleId(employee.role) && validRole(role) && role.permissions.includes(section.permission)))
}
export function canManageOrganization(employee) { return employee?.status === 'active' && employee.role === 'owner' }
