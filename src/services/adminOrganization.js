import { collection, doc, getDocsFromServer, limit, orderBy, query, serverTimestamp, writeBatch } from 'firebase/firestore'
import { db } from '../firebase.js'

const names = { employees: 'employees', areas: 'adminAreas', teams: 'adminTeams', roles: 'adminRoles', audit: 'adminAudit' }
export async function loadOrganization(key) {
  if (!Object.hasOwn(names, key)) throw new Error('Sección inválida')
  const ref = collection(db, names[key])
  const snap = await getDocsFromServer(key === 'audit' ? query(ref, orderBy('at', 'desc'), limit(100)) : query(ref, limit(100)))
  return snap.docs.map(d => ({ ...d.data(), id: d.id }))
}
export async function saveOrganization(key, id, data, uid) {
  if (!['employees', 'areas', 'teams', 'roles'].includes(key) || (key === 'employees' && !id)) throw new Error('Operación inválida')
  const target = id ? doc(db, names[key], id) : doc(collection(db, names[key]))
  const audit = doc(collection(db, 'adminAudit'))
  const batch = writeBatch(db)
  const fields = { ...data, lastAuditId: audit.id, updatedAt: serverTimestamp() }
  if (id) batch.update(target, fields)
  else batch.set(target, fields)
  batch.set(audit, { actorUid: uid, targetCollection: names[key], targetId: target.id, action: id ? 'update' : 'create', at: serverTimestamp() })
  await batch.commit()
}
