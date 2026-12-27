import { doc, getDoc, setDoc, serverTimestamp } from 'firebase/firestore'
import { db } from '../firebase.js'

const accountRef = (uid) => doc(db, 'customerAccounts', uid)

export async function loadCustomerAccount(uid) {
  if (!uid) throw new Error('Missing authenticated user')
  const snapshot = await getDoc(accountRef(uid))
  return snapshot.exists() ? snapshot.data() : null
}

export async function saveCustomerAccount(uid, input) {
  if (!uid) throw new Error('Missing authenticated user')
  const firstName = String(input.firstName || '').trim()
  const lastName = String(input.lastName || '').trim()
  const phone = String(input.phone || '').trim()
  if (!firstName || !lastName || firstName.length > 80 || lastName.length > 80 || phone.length > 24) {
    throw new Error('Invalid customer account fields')
  }
  // Merge preserves createdAt and future server-managed fields; rules reject unauthorized keys.
  const reference = accountRef(uid)
  const existing = await getDoc(reference)
  const data = { firstName, lastName, phone, updatedAt: serverTimestamp() }
  if (!existing.exists()) data.createdAt = serverTimestamp()
  await setDoc(reference, data, { merge: true })
}
