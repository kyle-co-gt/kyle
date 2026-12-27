import { auth } from '../firebase.js'
const endpoint = () => {
  const value = import.meta.env.VITE_KYLE_API_URL
  if (!value || !/^https:\/\//.test(value)) throw new Error('Falta configurar VITE_KYLE_API_URL (HTTPS)')
  return value.replace(/\/$/, '')
}
async function call(path, method = 'POST', data) {
  const user = auth.currentUser
  if (!user) throw new Error('Debes iniciar sesión')
  await user.reload()
  const token = await user.getIdToken(true)
  const response = await fetch(`${endpoint()}${path}`, {
    method, headers: {'Authorization':`Bearer ${token}`, ...(data ? {'Content-Type':'application/json'} : {})},
    ...(data ? {body:JSON.stringify(data)} : {}),
  })
  const result = await response.json().catch(() => ({}))
  if (!response.ok) throw new Error(result.error || 'No se pudo completar la operación')
  return result
}
export const createPendingRegistration = (data) => call('/registration/pending', 'POST', data)
export const getPendingRegistration = () => call('/registration/pending', 'GET')
export async function activatePendingRegistration() {
  const result = await call('/registration/activate')
  if (!/^[0-9]{5}$/.test(result.customerId || '')) throw new Error('ID de cliente inválido')
  return result
}
export async function completeCustomerRegistration(data) {
  return call('/register', 'POST', data)
}
