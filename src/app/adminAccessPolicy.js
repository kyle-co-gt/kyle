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
export function hasValidEmployeeSession(employee, authTimeSeconds) {
  if (!employee) return false
  if (!Object.hasOwn(employee, 'sessionRevokedAt')) return true
  const cutoff = employee.sessionRevokedAt?.toMillis?.()
  return Number.isFinite(cutoff) && Number.isSafeInteger(authTimeSeconds) && authTimeSeconds > 0 && authTimeSeconds * 1000 > cutoff
}
export const PRIMARY_OWNER_UID = 'Vp7gmKj7RsQLWnThz1xgtuGMrxs1'
export function canEnterOrganization(user, employee, fromServer, environment, provider, authTimeSeconds, sessionVersion) {
  if (environment !== 'development' || fromServer !== true || employee?.status !== 'active' ||
    typeof employee.email !== 'string' || employee.email !== user?.email ||
    typeof employee.displayName !== 'string' || !employee.displayName.trim()) return false
  if (employee.role === 'owner') {
    return user.uid === PRIMARY_OWNER_UID && provider === 'password' && user.emailVerified === true &&
      (employee.employeeId === undefined || employee.employeeId === '00001') && hasValidEmployeeSession(employee,authTimeSeconds)
  }
  return user?.uid !== PRIMARY_OWNER_UID && validRoleId(employee.role) && provider === 'custom' &&
    typeof employee.employeeId === 'string' && /^[0-9]{5}$/.test(employee.employeeId) && !['00000','00001'].includes(employee.employeeId) &&
    employee.mustChangePassword === false && Number.isSafeInteger(employee.sessionVersion) && employee.sessionVersion > 0 &&
    Number.isSafeInteger(sessionVersion) && sessionVersion === employee.sessionVersion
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
