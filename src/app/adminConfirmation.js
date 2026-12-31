// Client-side coordination only. The Worker and Firestore rules enforce the real policy.
export const OWNER_CONFIRMATION_MS = 30 * 60 * 1000
export function isRecentOwnerAuthentication(authTime, now = Date.now()) {
  return Number.isSafeInteger(authTime) && authTime > 0 && authTime * 1000 <= now + 30_000 && now - authTime * 1000 <= OWNER_CONFIRMATION_MS
}
export function isOwnerConfirmationRequired(error) { return error?.code === 'OWNER_REAUTH_REQUIRED' }
export async function withOwnerConfirmation(operation, confirm, {requiresConfirmation = () => false, stillCurrent = () => true} = {}) {
  let confirmed = false
  const ensureCurrent = () => { if (!stillCurrent()) throw new Error('La operación fue cancelada.') }
  const prompt = async () => {
    ensureCurrent()
    if (!await confirm()) throw new Error('Operación cancelada. Puedes continuar editando.')
    ensureCurrent()
    confirmed = true
  }
  ensureCurrent()
  if (await requiresConfirmation()) await prompt()
  ensureCurrent()
  try { return await operation() }
  catch (error) {
    // Only an explicit pre-write authorization rejection permits an automatic retry.
    if (confirmed || !isOwnerConfirmationRequired(error)) throw error
    await prompt()
    return operation()
  }
}
