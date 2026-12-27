// Diagnostic access only; this is NOT authorization for business data.
export function canViewAdminFoundation(user, employee, fromServer, environment) {
  return environment === 'development' && fromServer === true &&
    user?.emailVerified === true && employee?.status === 'active' &&
    employee?.role === 'owner' && typeof employee?.email === 'string' &&
    typeof user?.email === 'string' && employee.email === user.email &&
    typeof employee?.displayName === 'string' && employee.displayName.trim().length > 0
}
