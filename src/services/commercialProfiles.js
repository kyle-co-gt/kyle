import { collection, doc, getDocs, setDoc, serverTimestamp } from 'firebase/firestore'
import { db } from '../firebase.js'

export const PROFILE_TYPES = Object.freeze(['POD', 'MAY', 'DRP'])
const MAX_LENGTH = 120
const fields = {
  POD: ['businessName', 'businessType', 'socialLink', 'productDescription'],
  MAY: ['businessName', 'buyerType', 'productInterest', 'estimatedVolume'],
  DRP: ['businessName', 'salesChannel', 'experience', 'categoryInterest'],
}
const required = {
  POD: ['businessName', 'businessType', 'productDescription'],
  MAY: ['businessName', 'buyerType', 'productInterest', 'estimatedVolume'],
  DRP: ['businessName', 'salesChannel', 'categoryInterest'],
}
function profilesCollection(uid) {
  if (!uid) throw new Error('Missing authenticated user')
  return collection(db, 'customerAccounts', uid, 'commercialProfiles')
}
export async function loadCommercialProfiles(uid) {
  const snapshot = await getDocs(profilesCollection(uid))
  const result = {}
  snapshot.forEach((item) => { if (PROFILE_TYPES.includes(item.id)) result[item.id] = item.data() })
  return result
}
export async function activateCommercialProfile(uid, type, values) {
  if (!PROFILE_TYPES.includes(type)) throw new Error('Invalid profile type')
  const payload = {}
  for (const key of fields[type]) {
    const value = String(values[key] ?? '').trim()
    if (value.length > MAX_LENGTH || (required[type].includes(key) && !value)) {
      throw new Error('Invalid profile field: ' + key)
    }
    payload[key] = value
  }
  const ref = doc(profilesCollection(uid), type)
  // Create only: existing profiles are not silently overwritten or reactivated.
  // Firestore security rules reject updates to these documents.
  await setDoc(ref, { ...payload, type, status: 'active', createdAt: serverTimestamp(), updatedAt: serverTimestamp() })
  return { ...payload, type, status: 'active' }
}
