const modes = Object.freeze({ verifyEmail: 'VERIFY_EMAIL', resetPassword: 'PASSWORD_RESET', recoverEmail: 'RECOVER_EMAIL', verifyAndChangeEmail: 'VERIFY_AND_CHANGE_EMAIL' })

export function isEmailActionRoute(path) {
  return path === '/auth/action' || path === '/verificar'
}

export function parseEmailAction(search, expectedApiKey) {
  const params = new URLSearchParams(search)
  const mode = params.get('mode')
  const code = params.get('oobCode')
  const apiKey = params.get('apiKey')
  if (!Object.hasOwn(modes, mode) || !code || code.length > 4096 ||
      params.getAll('mode').length !== 1 || params.getAll('oobCode').length !== 1 ||
      params.getAll('apiKey').length !== 1 || apiKey !== expectedApiKey) return null
  return { mode, code, operation: modes[mode] }
}
